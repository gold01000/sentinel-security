"""OSV offline matching, banner identification and Semgrep language coverage (synthetic data)."""
import atexit
import json
import os
import pathlib
import shutil
import tempfile
import threading
import unittest

TEST_ROOT = tempfile.TemporaryDirectory(prefix="sentinel-rules-test-")
atexit.register(TEST_ROOT.cleanup)
os.environ.setdefault("SECURITY_DATA_DIR", str(pathlib.Path(TEST_ROOT.name) / "data"))
os.environ.setdefault("SECURITY_SOURCE_ROOTS", TEST_ROOT.name)

from security_app import client_bundle as cb
from security_app.catalog import BY_ENGINE
from security_app.scanning import Scan
from security_app.storage import DEFAULT_SETTINGS, prepare

INDEX = {
    "source": {"built_at": "2026-12-01T00:00:00+00:00"},
    "vulns": {
        "GHSA-aaaa-0001": {"aliases": ["CVE-2099-0001"], "summary": "XSS in demo-widget", "severity": "high"},
        "GHSA-aaaa-0002": {"aliases": [], "summary": "Old issue", "severity": "low"},
        "GHSA-aaaa-0003": {"aliases": ["CVE-2099-0003"], "summary": "No npm fix", "severity": "medium"},
        "GHSA-4r6h-8v6p-xvw6": {"aliases": ["CVE-2023-30533"], "summary": "Prototype Pollution in sheetJS",
                                "severity": "high"},
    },
    "packages": {
        "demo-widget": [
            {"id": "GHSA-aaaa-0001", "ranges": [[["introduced", "2.0.0"], ["fixed", "2.4.1"]]], "versions": []},
            {"id": "GHSA-aaaa-0002", "ranges": [[["introduced", "0"], ["fixed", "1.0.0"]]], "versions": []},
            {"id": "GHSA-aaaa-0003", "ranges": [[["introduced", "2.3.0"]]], "versions": []},
        ],
        "xlsx": [{"id": "GHSA-4r6h-8v6p-xvw6", "ranges": [[["introduced", "0"]]], "versions": []}],
    },
}
SHEETJS = 'var XLSX={};function make_xlsx_lib(e){e.version="%s";var r=1200;}'
MINIFIED_LIB = "!function(){" + "var a=1;" * 600 + "}();"


class OsvTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.original = cb.OSV_INDEX
        cb.OSV_INDEX = pathlib.Path(self.tmp.name) / "npm-index.json"
        cb.OSV_INDEX.write_text(json.dumps(INDEX), encoding="utf-8")
        self.addCleanup(setattr, cb, "OSV_INDEX", self.original)

    def audit(self, html):
        found = []
        stats = cb.audit([("tool.html", html)], lambda **f: found.append(f))
        return found, stats

    def test_range_semantics(self):
        self.assertTrue(cb.in_range([["introduced", "0"], ["fixed", "1.0.0"]], "0.9.9"))
        self.assertFalse(cb.in_range([["introduced", "0"], ["fixed", "1.0.0"]], "1.0.0"))
        self.assertTrue(cb.in_range([["introduced", "1.0.0"], ["last_affected", "1.2.0"]], "1.2.0"))
        self.assertFalse(cb.in_range([["introduced", "1.0.0"], ["last_affected", "1.2.0"]], "1.2.1"))
        self.assertTrue(cb.in_range([["introduced", "0"], ["fixed", "1.0.0"], ["introduced", "2.0.0"],
                                     ["fixed", "2.1.0"]], "2.0.5"))
        self.assertFalse(cb.in_range([["introduced", "0"], ["fixed", "1.0.0"], ["introduced", "2.0.0"],
                                      ["fixed", "2.1.0"]], "1.5.0"))

    def test_banner_library_matched_against_osv(self):
        html = "<script>/*! Demo-Widget v2.3.5 | MIT */" + MINIFIED_LIB + "</script>"
        found, stats = self.audit(html)
        self.assertEqual(stats["banners"], 1)
        self.assertEqual(stats["osv"], "2026-12-01")
        hit = next(f for f in found if f["rule"] == "osv:demo-widget")
        self.assertEqual(hit["severity"], "high")
        self.assertIn("CVE-2099-0001", hit["evidence"])
        self.assertIn("CVE-2099-0003", hit["evidence"])
        self.assertNotIn("GHSA-aaaa-0002", hit["evidence"])
        self.assertIn("수정 버전이 없어", hit["evidence"])
        self.assertIn("2.4.1 이상", hit["recommendation"])
        self.assertIn("배너 주석", hit["evidence"])

    def test_fixed_banner_version_is_info(self):
        found, _ = self.audit("<script>/*!\n * demo-widget 1.5.0\n */" + MINIFIED_LIB + "</script>")
        hit = next(f for f in found if "demo-widget" in f["title"])
        self.assertEqual(hit["severity"], "info")

    def test_unknown_or_generic_banner_ignored(self):
        found, stats = self.audit("<script>/*! Version 2.3.5 */ /** made-up-lib-zzz v1.0.0 */" + MINIFIED_LIB + "</script>")
        self.assertEqual(stats["banners"], 0)

    def test_retire_ranges_override_open_ended_osv(self):
        # SheetJS publishes fixes outside npm; OSV lists no fixed version but retire.js data knows 0.19.3.
        found, stats = self.audit(f"<script>{SHEETJS % '0.20.3'}{MINIFIED_LIB}</script>")
        lib = next(f for f in found if "sheetjs" in f["title"])
        self.assertEqual(lib["severity"], "info")
        self.assertEqual(stats["osv_extra"], 0)

    def test_missing_index_reports_not_installed(self):
        cb.OSV_INDEX = pathlib.Path(self.tmp.name) / "absent.json"
        found, stats = self.audit(f"<script>{SHEETJS % '0.18.5'}{MINIFIED_LIB}</script>")
        self.assertIsNone(stats["osv"])
        self.assertTrue(any(f["rule"] == "retire:sheetjs" for f in found))


@unittest.skipUnless(shutil.which("semgrep") or (pathlib.Path(__file__).parents[1] / ".venv/bin/semgrep").exists(),
                     "semgrep not installed")
class SemgrepCoverageTests(unittest.TestCase):
    def test_unsupported_language_is_partial(self):
        prepare()
        bin_dir = pathlib.Path(__file__).parents[1] / ".venv" / "bin"
        os.environ["PATH"] = os.pathsep.join([str(bin_dir), os.environ.get("PATH", "")])
        root = pathlib.Path(os.environ["SECURITY_SOURCE_ROOTS"].split(os.pathsep)[0])
        source = root / "semgrep-langs"
        source.mkdir(parents=True, exist_ok=True)
        (source / "app.py").write_text("import subprocess\nsubprocess.run(cmd, shell=True)\n", encoding="utf-8")
        (source / "Main.cpp").write_text("int main(){return 0;}\n", encoding="utf-8")
        skill = BY_ENGINE["semgrep"]
        scan = Scan({}, {"kind": "source", "skills": [skill], "source_path": str(source)}, DEFAULT_SETTINGS,
                    lambda _: None, threading.Event())
        scan.run()
        check = next(c for c in scan.checks if c["skill"] == skill)
        self.assertEqual(check["status"], "partial", check["message"])
        self.assertIn("규칙 없는 언어(미검사): C++ 1개", check["message"])
        self.assertIn("Python 1", check["message"])
        hit = next(f for f in scan.findings if f["rule"].endswith("python.subprocess-shell"))
        self.assertIn("subprocess.run(cmd, shell=True)", hit["evidence"])


if __name__ == "__main__":
    unittest.main()
