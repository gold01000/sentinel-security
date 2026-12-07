"""Opt-in smoke test of installed scanners against a disposable synthetic project."""
import hashlib
import json
import os
import pathlib
import sys
import tempfile
import threading

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from security_app.catalog import BY_ENGINE
from security_app.scanning import Scan
from security_app.storage import DATA, ROOT, DEFAULT_SETTINGS, prepare


def main():
    prepare()
    os.environ["PATH"] = os.pathsep.join([str(DATA / "bin"), str(ROOT / ".venv/bin"), os.environ.get("PATH", "")])
    with tempfile.TemporaryDirectory(prefix="scanner-fixture-", dir=DATA / "uploads") as td:
        source = pathlib.Path(td)
        (source / "app.py").write_text('def query(cursor, user_id):\n    cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")\n')
        synthetic_key = "ghp_" + hashlib.sha256(b"synthetic-test-key-not-real").hexdigest()[:36]
        (source / "config.txt").write_text('github_token="' + synthetic_key + '"\n')
        (source / "package.json").write_text(json.dumps({"name": "synthetic-fixture", "version": "1.0.0", "dependencies": {"lodash": "4.17.20"}}))
        (source / "package-lock.json").write_text(json.dumps({"name": "synthetic-fixture", "version": "1.0.0", "lockfileVersion": 2,
            "packages": {"": {"name": "synthetic-fixture", "version": "1.0.0", "dependencies": {"lodash": "4.17.20"}},
                         "node_modules/lodash": {"version": "4.17.20"}}}))
        (source / "Dockerfile").write_text("FROM node:20\nUSER root\nCOPY . /app\n")
        (source / "tool.html").write_text("<html>\n<body>\n<script>\nconst box = document.body;\n"
                                          "box.innerHTML = location.hash;\n</script>\n</body>\n</html>\n")
        scan = Scan({}, {"kind": "source", "source_path": td, "skills": list(BY_ENGINE[e] for e in ["semgrep", "gitleaks", "trivy"]),
                         "git_history": False}, DEFAULT_SETTINGS, lambda p: print(p["message"], flush=True) if p["message"] else None,
                    threading.Event())
        scan.run()
        print(json.dumps({"checks": scan.checks, "findings_by_engine": {e: sum(f["skill"] == BY_ENGINE[e] for f in scan.findings)
                           for e in ["semgrep", "gitleaks", "trivy"]}}, ensure_ascii=False, indent=2))
        assert all(c["status"] == "completed" for c in scan.checks), "Some scanners did not complete"
        assert all(any(f["skill"] == BY_ENGINE[e] for f in scan.findings) for e in ["semgrep", "gitleaks", "trivy"]), "Known synthetic findings were missed"
        assert any(f["skill"] == BY_ENGINE["semgrep"] and f["location"] == "app.py" for f in scan.findings), \
            "Uploaded source under .security-data was not scanned by Semgrep"
        assert any(f["skill"] == BY_ENGINE["semgrep"] and f["location"] == "tool.html" and f["line"] == 5
                   for f in scan.findings), "Inline <script> in HTML was not scanned by Semgrep"
        assert synthetic_key not in json.dumps(scan.findings)
        print("PASS: real Semgrep/Gitleaks/Trivy and secret redaction")


if __name__ == "__main__":
    main()
