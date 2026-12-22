"""Per-finding LLM review: excerpt safety, verdict parsing, batching and job integration (no real LLM)."""
import atexit
import json
import os
import pathlib
import tempfile
import time
import unittest
from unittest import mock

TEST_ROOT = tempfile.TemporaryDirectory(prefix="sentinel-review-test-")
atexit.register(TEST_ROOT.cleanup)
os.environ.setdefault("SECURITY_DATA_DIR", str(pathlib.Path(TEST_ROOT.name) / "data"))
os.environ.setdefault("SECURITY_SOURCE_ROOTS", TEST_ROOT.name)

from security_app import finding_review as fr
from security_app import llm
from security_app.catalog import BY_ENGINE, CLIENT_BUNDLE
from security_app.jobs import Manager
from security_app.storage import DEFAULT_SETTINGS, prepare

SEMGREP = BY_ENGINE["semgrep"]
GITLEAKS = BY_ENGINE["gitleaks"]
CODE = "\n".join([f"line {n}" for n in range(1, 41)] + [
    'db_password = "hunter2-very-secret"',
    'query = "SELECT * FROM t WHERE id=" + request.args["id"]',
    "cursor.execute(query)",
] + [f"tail {n}" for n in range(1, 41)])


def finding(skill=SEMGREP, location="app.py", line=42, severity="high", title="SQL 문자열 결합"):
    return {"id": f"{location}{line}{skill}", "skill": skill, "title": title, "severity": severity, "location": location,
            "line": line, "evidence": "query = ...", "recommendation": "", "rule": "python.sql-string-interpolation"}


class ExcerptTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(self.tmp.name) / "src"
        self.root.mkdir()
        (self.root / "app.py").write_text(CODE, encoding="utf-8")

    def test_window_marker_and_masking(self):
        text = fr.excerpt(self.root, "app.py", 42, secrets=["never-in-file"])
        self.assertIn(">>   42| query =", text)
        self.assertIn("   17| line 17", text)
        self.assertNotIn("line 16\n", text + "\n")
        self.assertNotIn("hunter2-very-secret", text)
        self.assertIn('db_password = "[값 마스킹]"', text)

    def test_refuses_paths_outside_source(self):
        outside = pathlib.Path(self.tmp.name) / "outside.py"
        outside.write_text("secret\n", encoding="utf-8")
        (self.root / "link.py").symlink_to(outside)
        self.assertIsNone(fr.excerpt(self.root, "../outside.py", 1))
        self.assertIsNone(fr.excerpt(self.root, str(outside), 1))
        self.assertIsNone(fr.excerpt(self.root, "link.py", 1))
        self.assertIsNone(fr.excerpt(self.root, "tool.html › 내장 코드@3행", 1))
        self.assertIsNone(fr.excerpt(self.root, "app.py", 9999))

    def test_parse_verdict(self):
        raw = '<think>hmm</think>```json\n{"verdict":"needs_validation","reason":"r","missing_fact":"호출부",' \
              '"severity":"high","fix":null}\n```'
        v = fr.parse_verdict(raw)
        self.assertEqual((v["verdict"], v["severity"], v["missing_fact"], v["fix"]), ("needs_validation", None, "호출부", None))
        v = fr.parse_verdict('{"verdict":"confirmed","reason":"6행 입력","severity":"High","fix":"바인딩"}')
        self.assertEqual((v["label"], v["severity"]), ("확정", "high"))
        self.assertEqual(v["severity_basis"], "응답에 심각도 근거가 없습니다.")
        self.assertEqual(fr.parse_verdict('{"verdict":"rejected","reason":"상수","severity":"low"}')["severity"], None)
        v = fr.parse_verdict('{"verdict":"likely","reason":"r","missing_fact":"입력 출처","severity":"medium",'
                             '"severity_basis":"인증 필요·낮은 난이도·단일 사용자","cwe":"CWE-089: SQLi"}')
        self.assertEqual((v["label"], v["severity"], v["cwe"], v["missing_fact"]), ("유력", "medium", ["CWE-89"], "입력 출처"))
        v = fr.parse_verdict('{"verdict":"note","reason":"테스트 코드","severity":"low","cwe":"CWE-1"}')
        self.assertEqual((v["label"], v["severity"], v["severity_basis"], v["cwe"]), ("참고", None, None, []))
        # A sentence or a second object after the verdict (once "Extra data") no longer breaks parsing.
        v = fr.parse_verdict('판정: {"verdict":"rejected","reason":"상수 {고정}","severity":"low"}\n참고 {"x": 1}')
        self.assertEqual((v["verdict"], v["reason"]), ("rejected", "상수 {고정}"))
        v = fr.parse_verdict('{"note": "draft"} {"verdict":"likely","reason":"r","severity":"high"}')
        self.assertEqual(v["verdict"], "likely")
        with self.assertRaisesRegex(ValueError, "해석 실패"):
            fr.parse_verdict('{"verdict":"likely" "reason":"쉼표 누락"}')
        with self.assertRaises(ValueError):
            fr.parse_verdict('{"verdict":"maybe"}')
        with self.assertRaises(ValueError):
            fr.parse_verdict("판정할 수 없습니다")

    def test_review_batch(self):
        prompts = []
        answers = iter(['{"verdict":"confirmed","reason":"42행","severity":"high","fix":"파라미터 바인딩"}',
                        "not json"])

        def complete(system, user, finding_id=None):
            prompts.append(user)
            return next(answers)

        findings = [finding(), finding(line=43, severity="medium"), finding(severity="info", line=41),
                    finding(skill=GITLEAKS, line=41), finding(location="missing.py")]
        summary = fr.review({"model": "m"}, findings, self.root, complete=complete)
        self.assertEqual(summary["eligible"], 3)
        self.assertEqual((summary["reviewed"], summary["failed"], summary["no_context"]), (1, 1, 1))
        self.assertEqual(summary["status"], "partial")
        self.assertEqual(findings[0]["review"]["verdict"], "confirmed")
        self.assertEqual(findings[1]["review"]["verdict"], "error")
        self.assertNotIn("review", findings[2])
        self.assertNotIn("review", findings[3])
        self.assertTrue(all("hunter2-very-secret" not in p for p in prompts))
        self.assertIn("code_excerpt", json.loads(prompts[0].split("\n", 1)[1]))
        cov = summary["coverage"]
        self.assertEqual((cov["total"], cov["reviewed"], cov["unreviewed"]), (5, 1, 4))
        self.assertEqual((cov["reasons"]["failed"], cov["reasons"]["info"], cov["reasons"]["no_context"]), (1, 1, 1))
        self.assertEqual(sum(cov["reasons"]["not_reviewable"].values()), 1)

    def test_review_limit(self):
        findings = [finding(line=n) for n in range(1, 60)]
        summary = fr.review({"model": "m"}, findings, self.root,
                            complete=lambda s, u, f=None: '{"verdict":"rejected","reason":"테스트"}')
        self.assertEqual(summary["reviewed"], fr.MAX_REVIEWS)
        self.assertEqual(summary["skipped"], 59 - fr.MAX_REVIEWS)
        self.assertEqual(summary["coverage"]["reasons"]["over_limit"], 59 - fr.MAX_REVIEWS)


class JobIntegrationTests(unittest.TestCase):
    def test_source_job_attaches_reviews(self):
        prepare()
        root = pathlib.Path(os.environ["SECURITY_SOURCE_ROOTS"].split(os.pathsep)[0]) / "review-job"
        root.mkdir(parents=True, exist_ok=True)
        (root / "tool.html").write_text("<html><script>\nconst x = location.hash;\neval(x);\n</script></html>",
                                        encoding="utf-8")
        settings = {**DEFAULT_SETTINGS, "llm_enabled": True, "model": "fixture"}
        calls, job_id = [], [None]

        def fake_complete(s, system, user, trace=None):
            calls.append(user)
            self.assertEqual((trace["job"], trace["stage"]), (job_id[0], "finding_review"))
            return '{"verdict":"confirmed","reason":"2행 location.hash가 3행 eval에 도달","severity":"high","fix":"eval 제거"}'

        analyze = mock.Mock(return_value={"status": "completed", "text": "요약", "model": "fixture"})
        with mock.patch.object(llm, "complete", fake_complete), mock.patch.object(llm, "analyze", analyze):
            manager = Manager()
            self.addCleanup(manager.shutdown)
            with manager.lock:  # hold the worker until the id is known to the fake
                job = manager.create({"kind": "source", "source_path": str(root), "skills": [CLIENT_BUNDLE], "use_llm": True},
                                     settings)
                job_id[0] = job["id"]
            for _ in range(200):
                job = manager.get(job["id"])
                if job["status"] not in ("queued", "running", "analyzing"):
                    break
                time.sleep(0.05)
        reviewed = [f for f in job["findings"] if f.get("review")]
        self.assertTrue(reviewed, job["findings"])
        self.assertEqual(reviewed[0]["review"]["label"], "확정")
        self.assertIn("coverage", job["review"])
        self.assertIn("entrypoints", job["overview"])
        self.assertEqual(job["review"]["counts"]["confirmed"], len(reviewed))
        self.assertTrue(calls)
        sent = analyze.call_args[0][1]
        self.assertTrue(any(f.get("review") for f in sent["findings"]))


if __name__ == "__main__":
    unittest.main()
