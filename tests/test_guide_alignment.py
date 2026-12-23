"""Alignment with 보안점검 안내서.pdf: standards mapping, code overview, LLM archive, upload retention."""
import atexit
import json
import os
import pathlib
import tempfile
import threading
import time
import unittest
from unittest import mock

TEST_ROOT = tempfile.TemporaryDirectory(prefix="sentinel-guide-test-")
atexit.register(TEST_ROOT.cleanup)
os.environ.setdefault("SECURITY_DATA_DIR", str(pathlib.Path(TEST_ROOT.name) / "data"))
os.environ.setdefault("SECURITY_SOURCE_ROOTS", TEST_ROOT.name)

from security_app import code_overview, llm, llm_log, standards
from security_app.catalog import BY_ENGINE, CLIENT_BUNDLE, DEV_RULES, PRIVACY
from security_app.scanning import Scan
from security_app.server import merge_settings
from security_app.storage import DATA, DEFAULT_SETTINGS, cleanup_uploads, prepare, upload_folder_of


class StandardsTests(unittest.TestCase):
    def test_normalize(self):
        self.assertEqual(standards.cwe_list(["CWE-89: SQL Injection", "cwe-0079"]), ["CWE-89", "CWE-79"])
        self.assertEqual(standards.cwe_list(None), [])
        self.assertEqual(standards.owasp_list(["A03:2021 - Injection", "A05:2025 - Injection"]),
                         ["A03:2021 Injection", "A05:2025 Injection"])
        self.assertEqual(standards.owasp_for(["CWE-89", "CWE-798", "CWE-99999"]),
                         ["A03:2021 Injection", "A07:2021 Identification and Authentication Failures"])

    def test_builtin_rules(self):
        self.assertEqual(standards.classify(BY_ENGINE["gitleaks"], "aws-access-token")[0], ["CWE-798"])
        self.assertEqual(standards.classify(CLIENT_BUNDLE, "retire:jquery")[1], ["A06:2021 Vulnerable and Outdated Components"])
        self.assertEqual(standards.classify(DEV_RULES, "r2-assigned-secret")[0], ["CWE-798"])
        self.assertEqual(standards.classify(PRIVACY, "JWT 토큰")[0], ["CWE-798"])
        self.assertEqual(standards.classify(PRIVACY, "KR_ID")[0], ["CWE-359"])
        # Policy items without an established weakness stay unmapped instead of invented.
        self.assertEqual(standards.classify(DEV_RULES, "r4-keylogging"), ([], []))
        self.assertEqual(standards.classify(CLIENT_BUNDLE, "egress-call"), ([], []))

    def test_scan_finding_fields(self):
        scan = Scan({}, {"skills": []}, DEFAULT_SETTINGS, lambda _: None, threading.Event())
        scan.semgrep_findings({"results": [{
            "check_id": "rules.semgrep.python.sql", "path": "/src/app.py", "start": {"line": 3},
            "extra": {"message": "SQL", "severity": "ERROR", "lines": "x",
                      "metadata": {"cwe": ["CWE-89: SQL Injection"], "likelihood": "HIGH", "impact": "MEDIUM",
                                   "confidence": "LOW"}}}]}, pathlib.Path("/src"))
        scan.finding(DEV_RULES, "t", "low", "a.py", rule="r4-keylogging")
        semgrep, policy = scan.findings
        self.assertEqual((semgrep["cwe"], semgrep["owasp"]), (["CWE-89"], ["A03:2021 Injection"]))
        self.assertEqual(semgrep["severity_basis"], "악용 가능성 높음 · 영향 중간 · 규칙 신뢰도 낮음 (규칙 메타데이터)")
        self.assertEqual((policy["cwe"], policy["owasp"]), ([], []))
        self.assertIn("미확인", policy["severity_basis"])


class OverviewTests(unittest.TestCase):
    def test_build(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            (root / "app").mkdir()
            (root / "node_modules").mkdir()
            (root / "node_modules" / "x.js").write_text("app.get('/hidden', h)\n")
            (root / "requirements.txt").write_text("flask\n")
            (root / "app" / "views.py").write_text(
                "@app.route('/users/<id>')\n@login_required\ndef user(id):\n"
                "    cursor.execute('SELECT 1')\n    return redirect(url)\n"
                "if __name__ == '__main__':\n    app.run()\n")
            (root / "app" / "server.js").write_text("router.post(`/upload`, multer().single('f'), save)\n")
            data = code_overview.build(root)
        self.assertEqual(data["files"], 3)
        details = [e["detail"] for e in data["entrypoints"]]
        self.assertIn("ROUTE /users/<id>", details)
        self.assertIn("POST /upload", details)
        self.assertNotIn("GET /hidden", details)
        self.assertEqual([e["kind"] for e in data["entrypoints"]].count("cli"), 1)
        self.assertEqual(data["manifests"], ["requirements.txt"])
        self.assertEqual(data["sensitive_operations"]["DB 조회·저장"]["locations"], ["app/views.py:4"])
        self.assertIn("app/views.py:5", data["sensitive_operations"]["리다이렉트"]["locations"])
        self.assertIn("파일 업로드", data["sensitive_operations"])
        self.assertEqual(data["security_controls"]["인증·인가 검사"]["locations"], ["app/views.py:2"])


class LogTests(unittest.TestCase):
    def setUp(self):
        prepare()

    def test_send_archives_exchange_and_errors(self):
        job = "a" * 24
        settings = {**DEFAULT_SETTINGS, "model": "m", "api_key": "fixture-api-key-0000"}
        reply = {"choices": [{"message": {"content": "답", "reasoning_content": "생각"}}]}
        trace = {"job": job, "stage": "analysis", "secrets": ["hunter2-pass"]}
        with mock.patch.object(llm, "json_request", return_value=reply):
            llm.send(settings, [{"role": "system", "content": "규칙"}, {"role": "user", "content": "pw hunter2-pass"}], 100,
                     trace=trace)
            llm.send(settings, [{"role": "system", "content": "규칙"}, {"role": "user", "content": "둘째"}], 100, trace=trace)
        with mock.patch.object(llm, "json_request", side_effect=ValueError("연결 실패 fixture-api-key-0000")):
            with self.assertRaises(ValueError):
                llm.send(settings, [{"role": "user", "content": "셋째"}], 100, trace=trace)
        data = llm_log.load(job)
        self.assertEqual(len(data["systems"]), 1)
        first, _, failed = data["entries"]
        self.assertEqual(first["messages"][0]["role"], "system")
        self.assertIn("ref", first["messages"][0])
        self.assertEqual(first["response"], "<think>생각</think>\n답")
        self.assertNotIn("hunter2-pass", json.dumps(data, ensure_ascii=False))
        self.assertNotIn("fixture-api-key-0000", json.dumps(data, ensure_ascii=False))
        self.assertIsNone(failed["response"])
        self.assertIn("연결 실패", failed["error"])

    def test_no_trace_no_log(self):
        with mock.patch.object(llm, "json_request", return_value={"choices": [{"message": {"content": "x"}}]}):
            llm.send({**DEFAULT_SETTINGS, "model": "m"}, [{"role": "user", "content": "x"}], 10)
        with self.assertRaises(ValueError):
            llm_log.path("../../etc")

    def test_analyze_sends_overview_and_coverage(self):
        report = {"id": "b" * 24, "kind": "source", "checks": [], "warnings": [], "stats": {}, "findings": [],
                  "overview": {"entrypoints": [{"detail": "GET /x"}]},
                  "review": {"coverage": {"total": 3, "reviewed": 1, "unreviewed": 2}}}
        sent = {}

        def fake(url, key, payload, timeout, verify=True):
            sent.update(payload)
            return {"choices": [{"message": {"content": "보고"}}]}
        with mock.patch.object(llm, "json_request", fake):
            llm.analyze({**DEFAULT_SETTINGS, "model": "m"}, report)
        evidence = json.loads(sent["messages"][1]["content"].split("\n", 1)[1])
        self.assertEqual(evidence["code_overview"]["entrypoints"][0]["detail"], "GET /x")
        self.assertEqual(evidence["review_coverage"]["unreviewed"], 2)
        self.assertIn("code_overview", sent["messages"][0]["content"])
        self.assertEqual(llm_log.load("b" * 24)["entries"][0]["stage"], "analysis")


class RetentionTests(unittest.TestCase):
    def setUp(self):
        prepare()

    def test_cleanup_respects_age_keep_and_off(self):
        old, fresh, busy = (DATA / "uploads" / name for name in ("o" * 24, "f" * 24, "k" * 24))
        for folder in (old, fresh, busy):
            folder.mkdir(exist_ok=True)
            (folder / "a.py").write_text("x")
        past = time.time() - 10 * 86400
        for folder in (old, busy):
            os.utime(folder, (past, past))
        self.assertEqual(cleanup_uploads(-1), [])
        removed = cleanup_uploads(7, keep=[busy])
        self.assertIn(old.name, removed)
        self.assertFalse(old.exists())
        self.assertTrue(fresh.exists() and busy.exists())
        self.assertEqual(upload_folder_of(busy / "a.py"), busy)
        self.assertIsNone(upload_folder_of(DATA / "reports"))

    def test_setting_range(self):
        self.assertEqual(merge_settings({"upload_retention_days": 0}, DEFAULT_SETTINGS)["upload_retention_days"], 0)
        for value in (-2, 366, "7", True):
            with self.assertRaises(ValueError):
                merge_settings({"upload_retention_days": value}, DEFAULT_SETTINGS)


if __name__ == "__main__":
    unittest.main()
