import pathlib
import tempfile
import unittest

from security_app import dev_rules
from security_app.catalog import BY_ENGINE, CLIENT_BUNDLE, DEV_RULES
from security_app.scanning import SECRET_PATTERNS


class DevRulesTests(unittest.TestCase):
    def scan(self, files, approved=()):
        with tempfile.TemporaryDirectory() as folder:
            for name, text in files.items():
                path = pathlib.Path(folder, name)
                path.write_bytes(text if isinstance(text, bytes) else text.encode())
            found = []
            dev_rules.audit(folder, lambda *f: found.append(f), approved, SECRET_PATTERNS[-1][1])
        return {f"{f[0]}:{f[1]}" for f in found}, found

    def test_each_rule_finds_its_violation(self):
        cases = {
            "1:unsafe-model-load": ("a.py", 'torch.load("m.pt")'),
            "1:remote-model-code": ("a.py", 'x(trust_remote_code=True)'),
            "1:model-file": ("m.pkl", b"\x80\x04"),
            "1:direct-source": ("requirements.txt", "lib @ git+https://git.corp-kr.com/lib"),
            "1:download-run": ("a.sh", "curl -s https://get.corp-kr.com/i | sudo sh"),
            "1:license": ("package-lock.json", '{"packages":{"node_modules/x":{"license":"AGPL-3.0"}}}'),
            "2:assigned-secret": ("a.py", 'DB_PASSWORD = "Zx9!kLm2Qp7w"'),
            "2:config-secret": ("app.properties", "db.password=mogef1234!"),
            "2:url-credential": ("a.py", 'c = "postgresql://admin:Zx9kLm2@10.0.0.5/db"'),
            "3:external-send": ("a.py", 'URL = "https://up.corp-kr.com"\nrequests.post(URL, files=f)'),
            "3:external-connect": ("a.py", 'requests.get("https://up.corp-kr.com")'),
            "3:send-channel": ("a.py", "smtplib.SMTP(host)"),
            "4:keylogging": ("a.py", "from pynput import keyboard"),
            "4:clipboard-read": ("a.html", "<script>navigator.clipboard.readText()</script>"),
            "5:firewall": ("a.py", 'run(["netsh", "advfirewall", "set", "allprofiles", "state", "off"])'),
            "5:broad-file-access": ("a.py", 'os.walk("C:\\\\")'),
            "6:defender-off": ("a.ps1", "Set-MpPreference -DisableRealtimeMonitoring $true"),
            "6:security-stop": ("백신.bat", "taskkill /F /IM V3Svc.exe & rem 종료".encode("cp949")),
        }
        for rule, (name, text) in cases.items():
            with self.subTest(rule):
                self.assertIn(rule, self.scan({name: text})[0])

    def test_ordinary_code_is_not_reported(self):
        rules, found = self.scan({
            "a.py": '"""문서: https://docs.corp-kr.com"""\n# taskkill V3Svc.exe\nrequests.get("http://10.0.0.5/api")\n'
                    'requests.get("https://www.mogef.go.kr/x")\npassword = os.environ["DB_PASSWORD"]\ntorch.load(p, weights_only=True)\n',
            "Dockerfile": "RUN useradd -m app", ".env": "DB_PASSWORD=your-password-1\nTOKEN=${TOKEN_1}\n",
            "package-lock.json": '{"packages":{"node_modules/x":{"license":"MIT"},"node_modules/y":{"license":"(MIT OR GPL-3.0)"}}}',
        }, approved=["mogef.go.kr"])
        self.assertEqual(rules, set(), found)

    def test_secret_values_are_never_emitted(self):
        _, found = self.scan({"a.py": 'DB_PASSWORD = "Zx9!kLm2Qp7w"', ".env": "API_KEY=Zx9kLm2Qp7w"})
        self.assertEqual(len(found), 2)
        self.assertNotIn("Zx9", str(found))

    def test_approved_hosts(self):
        self.assertEqual(dev_rules.parse_hosts("mogef.go.kr\n10.0.0.5, A.kr"), ["mogef.go.kr", "10.0.0.5", "a.kr"])
        self.assertTrue(dev_rules.allowed("www.mogef.go.kr", ["mogef.go.kr"]))
        self.assertFalse(dev_rules.allowed("evilmogef.go.kr", ["mogef.go.kr"]))
        with self.assertRaises(ValueError):
            dev_rules.parse_hosts("https://mogef.go.kr/")

    def test_summary_counts_other_checks_and_unfinished_ones(self):
        findings = [{"skill": BY_ENGINE["gitleaks"], "rule": "private-key"}, {"skill": DEV_RULES, "rule": "r3-external-send"},
                    {"skill": CLIENT_BUNDLE, "rule": "retire:pdf.js"}, {"skill": CLIENT_BUNDLE, "rule": "library:x"}]
        checks = [{"skill": DEV_RULES, "status": "completed"}, {"skill": CLIENT_BUNDLE, "status": "skipped"},
                  {"skill": BY_ENGINE["gitleaks"], "status": "failed"}]
        summary = {p["item"]: (p["count"], p["incomplete"]) for p in dev_rules.summarize(findings, checks)}
        self.assertEqual(summary, {1: (1, 1), 2: (1, 1), 3: (1, 0), 4: (1, 0), 5: (0, 0), 6: (0, 0)})


if __name__ == "__main__":
    unittest.main()
