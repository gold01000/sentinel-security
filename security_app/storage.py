import base64
import io
import json
import os
import pathlib
import secrets
import shutil
import stat
import threading
import time
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
DATA = pathlib.Path(os.environ.get("SECURITY_DATA_DIR", ROOT / ".security-data")).resolve()
DEFAULT_SETTINGS = {"base_url": "http://localhost:3000", "api_key": "", "model": "",
                    # openwebui: <base>/api/chat/completions · openai: <base>/chat/completions (OpenAI 호환 API)
                    "api_format": "openwebui",
                    # False: LLM 서버 HTTPS 인증서를 검증하지 않음(사설 인증서용, 중간자 공격에 취약)
                    "tls_verify": True,
                    "llm_enabled": False, "timeout": 120, "max_tokens": 2048,
                    "source_path": "", "site_url": "", "target_name": "내 프로젝트", "approved_hosts": "",
                    # 업로드한 소스 보관 기간(일). 0: 점검이 끝나면 바로 삭제, -1: 자동 삭제 안 함
                    "upload_retention_days": 7}
LOCK = threading.RLock()
# Folders the scanners never read. Uploads drop them too, so a project's virtualenv, Git history or Sentinel's own
# data folder (settings with the LLM API key, user hashes) neither fills the file limit nor lands in uploads.
# static/app.js keeps the same list for folder uploads (tests check that they match).
EXCLUDED_DIRS = {".git", "node_modules", "vendor", ".venv", "venv", "__pycache__", ".security-data", "dist", "build"}


def excluded_path(parts, skip_root=False):
    """True when a file path runs through an excluded folder. ``skip_root``: the first part is the chosen folder."""
    folders = parts[1:-1] if skip_root else parts[:-1]
    return any(part in EXCLUDED_DIRS for part in folders)


def prepare():
    for p in [DATA, DATA / "uploads", DATA / "reports", DATA / "llm-logs"]:
        p.mkdir(parents=True, exist_ok=True, mode=0o700)
        p.chmod(0o700)


def atomic_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_name(path.name + "." + secrets.token_hex(8) + ".tmp")
    try:
        with open(tmp, "x", encoding="utf-8") as f:
            os.chmod(tmp, 0o600)
            json.dump(data, f, ensure_ascii=False, indent=2)
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def load_settings():
    with LOCK:
        p = DATA / "settings.json"
        return {**DEFAULT_SETTINGS, **(json.loads(p.read_text()) if p.exists() else {})}


def public_settings(settings=None):
    s = dict(settings or load_settings())
    s["has_api_key"] = bool(s.pop("api_key", ""))
    s["source_path"] = ""
    return s


def source_roots():
    paths = os.environ.get("SECURITY_SOURCE_ROOTS", str(ROOT)).split(os.pathsep)
    return list(dict.fromkeys([pathlib.Path(x).expanduser().resolve() for x in paths if x] + [DATA / "uploads"]))


def resolve_source(value):
    if not isinstance(value, str) or not value.strip():
        raise ValueError("소스코드 폴더를 선택하거나 ZIP을 업로드하세요.")
    p = pathlib.Path(value).expanduser().resolve()
    if not any(p == r or r in p.parents for r in source_roots()):
        raise ValueError("허용된 소스 폴더 밖의 경로입니다. SECURITY_SOURCE_ROOTS로 허용 루트를 지정하세요.")
    if p == DATA or p == DATA / "reports" or DATA / "reports" in p.parents:
        raise ValueError("앱 내부 설정·보고서 폴더는 점검 대상으로 선택할 수 없습니다.")
    if not p.is_dir():
        raise ValueError("존재하는 소스코드 디렉터리를 선택하세요.")
    return p


def upload_folder_of(path):
    """Return the top-level upload folder that contains ``path``, or None if it is not an upload."""
    try:
        relative = pathlib.Path(path).resolve().relative_to(DATA / "uploads")
    except (OSError, ValueError):
        return None
    return DATA / "uploads" / relative.parts[0] if relative.parts else None


def remove_upload(folder):
    """Delete one upload folder (only direct children of the uploads directory)."""
    folder = pathlib.Path(folder)
    if folder.parent != DATA / "uploads" or folder.is_symlink() or not folder.is_dir():
        return False
    shutil.rmtree(folder)
    return True


def cleanup_uploads(days, keep=(), now=None):
    """Delete upload folders older than ``days`` days, except those in ``keep``. Returns the names deleted."""
    if days is None or days < 0:
        return []
    keep = {pathlib.Path(k).resolve() for k in keep if k}
    cutoff = (now or time.time()) - days * 86400
    removed = []
    for folder in sorted((DATA / "uploads").iterdir()) if (DATA / "uploads").is_dir() else []:
        try:
            if folder.resolve() in keep or folder.stat().st_mtime > cutoff:
                continue
            if remove_upload(folder):
                removed.append(folder.name)
        except OSError:
            continue
    return removed


def browse_source(value=""):
    roots = source_roots()
    if not value:
        return {"roots": [str(p) for p in roots], "path": "", "parent": "", "directories": []}
    p = resolve_source(value)
    dirs = []
    for child in sorted(p.iterdir(), key=lambda x: x.name.lower()):
        if child.name.startswith(".") or child.is_symlink() or child.name in ("node_modules", "__pycache__"):
            continue
        if child.is_dir():
            dirs.append({"name": child.name, "path": str(child)})
    parent = str(p.parent) if any(p.parent == r or r in p.parent.parents for r in roots) else ""
    return {"roots": [str(r) for r in roots], "path": str(p), "parent": parent, "directories": dirs[:300]}



def upload_folder(files):
    if not isinstance(files, list) or not files or len(files) > 5000:
        raise ValueError("폴더 파일은 1개 이상 5,000개 이하만 업로드할 수 있습니다.")
    folder = DATA / "uploads" / secrets.token_hex(12)
    decoded = []
    total = 0
    skipped = 0
    try:
        for item in files:
            if not isinstance(item, dict):
                raise ValueError("올바르지 않은 폴더 업로드 데이터입니다.")
            name = item.get("path")
            encoded = item.get("data")
            if not isinstance(name, str) or not isinstance(encoded, str):
                raise ValueError("파일 경로와 데이터가 필요합니다.")
            normalized = name.replace("\\", "/")
            relative = pathlib.PurePosixPath(normalized)
            if (relative.is_absolute() or ".." in relative.parts or not relative.parts
                    or ":" in relative.parts[0] or any(not part for part in relative.parts)):
                raise ValueError("폴더에 허용되지 않은 파일 경로가 있습니다.")
            if excluded_path(relative.parts, skip_root=True):
                skipped += 1
                continue
            try:
                raw = base64.b64decode(encoded, validate=True)
            except (ValueError, TypeError) as e:
                raise ValueError("올바르지 않은 파일 데이터입니다.") from e
            if len(raw) > 20 * 1024 * 1024:
                raise ValueError("폴더 업로드의 개별 파일은 최대 20 MB입니다.")
            total += len(raw)
            if total > 25 * 1024 * 1024:
                raise ValueError("폴더 업로드 전체 크기는 최대 25 MB입니다.")
            decoded.append((relative, raw))
        if not decoded:
            raise ValueError("점검할 파일이 없습니다. 제외 폴더(" + ", ".join(sorted(EXCLUDED_DIRS)) + ")만 있습니다.")
        folder.mkdir(mode=0o700)
        seen = set()
        for relative, raw in decoded:
            key = relative.as_posix()
            if key in seen:
                raise ValueError("폴더에 중복된 파일 경로가 있습니다.")
            seen.add(key)
            destination = folder.joinpath(*relative.parts)
            destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            with open(destination, "xb") as out:
                os.chmod(destination, 0o600)
                out.write(raw)
    except (OSError, ValueError) as e:
        if folder.exists():
            shutil.rmtree(folder)
        raise ValueError(f"폴더 업로드 실패: {e}") from e
    return {"path": str(folder), "files": len(decoded), "bytes": total, "skipped": skipped}

def upload_zip(encoded):
    if not isinstance(encoded, str):
        raise ValueError("ZIP 파일 데이터가 필요합니다.")
    try:
        raw = base64.b64decode(encoded, validate=True)
    except (ValueError, TypeError) as e:
        raise ValueError("올바르지 않은 업로드 데이터입니다.") from e
    if len(raw) > 25 * 1024 * 1024:
        raise ValueError("ZIP 파일은 최대 25 MB입니다.")
    folder = DATA / "uploads" / secrets.token_hex(12)
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            members = z.infolist()
            if len(members) > 200000:
                raise ValueError("ZIP 항목이 너무 많습니다.")
            for item in members:
                name = item.filename.replace("\\", "/")
                p = pathlib.PurePosixPath(name)
                if p.is_absolute() or ".." in p.parts or not p.parts or ":" in p.parts[0]:
                    raise ValueError("ZIP에 허용되지 않은 경로가 있습니다.")
                mode = item.external_attr >> 16
                if stat.S_ISLNK(mode) or (stat.S_IFMT(mode) and not (stat.S_ISREG(mode) or stat.S_ISDIR(mode))):
                    raise ValueError("ZIP의 심볼릭 링크·특수 파일은 허용하지 않습니다.")
                if item.flag_bits & 1:
                    raise ValueError("암호화된 ZIP은 지원하지 않습니다.")

            def zip_excluded(item):
                parts = pathlib.PurePosixPath(item.filename.replace("\\", "/")).parts
                return excluded_path(parts + ("",) if item.is_dir() else parts)  # a folder entry names itself

            skipped = sum(1 for x in members if not x.is_dir() and zip_excluded(x))
            members = [x for x in members if not zip_excluded(x)]
            if len(members) > 5000 or sum(x.file_size for x in members) > 100 * 1024 * 1024:
                raise ValueError("압축 해제 크기 100 MB 또는 파일 수 5,000개 제한을 초과했습니다(제외 폴더 빼고).")
            folder.mkdir(mode=0o700)
            for item in members:
                dest = folder.joinpath(*pathlib.PurePosixPath(item.filename.replace("\\", "/")).parts)
                if item.is_dir():
                    dest.mkdir(parents=True, exist_ok=True, mode=0o700)
                else:
                    dest.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                    with z.open(item) as src, open(dest, "xb") as out:
                        os.chmod(dest, 0o600)
                        remaining = item.file_size
                        while chunk := src.read(min(65536, remaining + 1)):
                            remaining -= len(chunk)
                            if remaining < 0:
                                raise ValueError("압축 파일의 선언된 크기를 초과했습니다.")
                            out.write(chunk)
            if not any(p.is_file() for p in folder.rglob("*")):
                raise ValueError("ZIP에 소스 파일이 없습니다.")
    except (zipfile.BadZipFile, OSError, RuntimeError, ValueError) as e:
        if folder.exists():
            shutil.rmtree(folder)
        raise ValueError(f"ZIP 업로드 실패: {e}") from e
    return {"path": str(folder), "files": sum(1 for p in folder.rglob("*") if p.is_file()), "skipped": skipped}
