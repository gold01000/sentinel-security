import os
import pathlib


def load_project_env():
    """Load the small, local ZAP environment file without executing shell code."""
    path = pathlib.Path(__file__).resolve().with_name(".env")
    if path.is_file():
        for raw in path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            name, value = line.split("=", 1)
            name, value = name.strip(), value.strip()
            if name not in {"ZAP_API_KEY", "ZAP_PORT", "ZAP_BASE_URL", "SECURITY_ALLOW_DOCKER"}:
                continue
            if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
                value = value[1:-1]
            os.environ.setdefault(name, value)
    if os.environ.get("ZAP_API_KEY") and not os.environ.get("ZAP_BASE_URL"):
        port = os.environ.get("ZAP_PORT", "8090")
        if port.isdigit() and 1 <= int(port) <= 65535:
            os.environ["ZAP_BASE_URL"] = f"http://127.0.0.1:{port}"


load_project_env()

from security_app.server import main

if __name__ == "__main__":
    main()
