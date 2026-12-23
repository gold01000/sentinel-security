"""Asset inventory for advisory matching.

Local collection runs a fixed allow-list of read-only commands without a shell. Other servers are
covered by uploading their package list (dpkg-query, dpkg -l or rpm -qa output, or the Windows
PowerShell inventory shown in the UI); network devices are registered by the user or imported from CSV.
"""
import csv
import datetime
import hashlib
import io
import json
import pathlib
import re
import secrets
import shutil
import subprocess
from pathlib import PureWindowsPath

from . import advisories as adv
from .advisories import DISTRO_RE, gpu_line, upstream_version
from .storage import DATA, LOCK, atomic_json

ASSETS_FILE = DATA / "assets.json"
TIMEOUT = 15
MAX_MANUAL = 2000
MAX_INVENTORY_BYTES = 100 * 1024 * 1024
# Full installation lists (every package / Windows program) kept per system, so an advisory for a product
# without matching rules can still be looked up by name. One file per system keeps assets.json small.
PACKAGES_DIR = DATA / "packages"
MAX_STORED_PACKAGES = 200_000
MAX_HOSTS = 500
# libssl carries the vulnerable code; the openssl CLI package may be absent on servers.
DPKG_PACKAGES = [
    (r"git", "git"), (r"openssl", "openssl"), (r"libssl\d+(?:\.\d+)?(?:t64)?", "openssl"), (r"openssh-server", "openssh"), (r"nginx(?:-core)?", "nginx"),
    (r"apache2", "apache-httpd"), (r"php\d+\.\d+-(?:cli|fpm|common)", "php"), (r"postgresql-\d+", "postgresql"),
    (r"mysql-server-core-[\d.]+|mysql-server", "mysql"), (r"mariadb-server(?:-core)?", "mariadb"),
    (r"redis-server", "redis"), (r"docker-ce|docker\.io", "docker"), (r"nodejs", "nodejs"),
    (r"python3\.\d+", "python"), (r"tomcat\d+", "tomcat"), (r"sudo", "sudo"), (r"jenkins", "jenkins"),
]
RPM_PACKAGES = [
    (r"git(?:-core)?", "git"), (r"openssl", "openssl"), (r"openssl-libs", "openssl"), (r"openssh-server", "openssh"), (r"nginx", "nginx"),
    (r"httpd", "apache-httpd"), (r"php(?:-cli|-fpm)?", "php"), (r"postgresql\d*-server", "postgresql"),
    (r"mysql-server|mysql-community-server", "mysql"), (r"mariadb-server", "mariadb"), (r"redis", "redis"),
    (r"docker-ce", "docker"), (r"nodejs", "nodejs"), (r"python3", "python"), (r"tomcat", "tomcat"), (r"sudo", "sudo"),
]
# NVIDIA driver packages carry NVIDIA's own version (580.173.02-0ubuntu0.24.04.1): no distro backports.
NVIDIA_PACKAGES = [(r"nvidia-driver-\d{3}(?:-server)?(?:-open)?", "nvidia-driver-linux"),
                   (r"libnvidia-compute-\d{3}(?:-server)?", "nvidia-driver-linux"),
                   (r"nvidia-driver(?:-cuda)?", "nvidia-driver-linux")]
IMAGE_ENV = {"PG_VERSION": "postgresql", "PHP_VERSION": "php", "NGINX_VERSION": "nginx", "HTTPD_VERSION": "apache-httpd",
             "REDIS_VERSION": "redis", "MYSQL_VERSION": "mysql", "MARIADB_VERSION": "mariadb", "NODE_VERSION": "nodejs",
             "PYTHON_VERSION": "python", "TOMCAT_VERSION": "tomcat", "GIT_VERSION": "git", "JENKINS_VERSION": "jenkins",
             "GITLAB_VERSION": "gitlab"}
IMAGE_REPO = {r"(?:^|/)postgres$": "postgresql", r"(?:^|/)php$": "php", r"(?:^|/)nginx$": "nginx", r"(?:^|/)httpd$": "apache-httpd",
              r"(?:^|/)redis$": "redis", r"(?:^|/)mysql$": "mysql", r"(?:^|/)mariadb$": "mariadb", r"(?:^|/)node$": "nodejs",
              r"(?:^|/)python$": "python", r"(?:^|/)tomcat$": "tomcat", r"gitlab/gitlab-(?:ce|ee)$": "gitlab",
              r"(?:^|/)jenkins$|jenkins/jenkins$": "jenkins"}


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def load():
    with LOCK:
        if ASSETS_FILE.exists():
            return json.loads(ASSETS_FILE.read_text(encoding="utf-8"))
        return {"assets": [], "collected_at": None, "collect_notes": []}


def save(data):
    with LOCK:
        atomic_json(ASSETS_FILE, data)


def run(cmd):
    """Run an allow-listed read-only command. Returns stdout or None."""
    if not shutil.which(cmd[0]):
        return None
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=TIMEOUT,
                              env={"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"})
    except (subprocess.TimeoutExpired, OSError):
        return None
    return proc.stdout if proc.returncode == 0 else None


def packages_file(host):
    """Per-system list file; the host name is hashed so any name (Korean, spaces) is a safe file name."""
    name = "local" if host is None else hashlib.sha256(host.encode("utf-8")).hexdigest()[:24]
    return PACKAGES_DIR / f"{name}.json"


def save_packages(host, manager, items):
    """Store one system's full list (``host`` None for this server): [[name, version, manager], ...]."""
    items = [[str(n)[:200], str(v)[:120], str(m or "")[:12]] for n, v, m in items[:MAX_STORED_PACKAGES]]
    record = {"host": host or "", "local": host is None, "manager": manager or "", "saved_at": now(), "items": items}
    with LOCK:
        PACKAGES_DIR.mkdir(parents=True, exist_ok=True)
        atomic_json(packages_file(host), record)


def delete_packages(host):
    with LOCK:
        packages_file(host).unlink(missing_ok=True)


def load_packages():
    """All stored installation lists: [{host, local, manager, saved_at, items}]."""
    lists = []
    with LOCK:
        if not PACKAGES_DIR.exists():
            return lists
        for path in sorted(PACKAGES_DIR.glob("*.json")):
            try:
                record = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if isinstance(record, dict) and isinstance(record.get("items"), list):
                lists.append(record)
    return lists


def import_asset_id(host, a):
    """Stable id of an imported asset: action statuses are keyed by it, so the same server's list uploaded
    again keeps them. Windows paths and custom products get a hash suffix (long or near-identical labels)."""
    detail = a.get("detail") or {}
    label = f"{host}-{a['key']}-{detail.get('package', '')}"
    aid = "import-" + re.sub(r"[^\w.-]", "_", label)[:140]
    if detail.get("manager") == "windows" or detail.get("custom"):
        aid = aid[:100] + "-" + hashlib.sha256(label.encode()).hexdigest()[:10]
    return aid


def custom_assets(listing):
    """Assets of administrator-added products found in one stored installation list."""
    local, host, manager = listing.get("local", False), listing.get("host", ""), listing.get("manager", "")
    rules = adv.CUSTOM_RULES
    found, seen = [], set()
    for item in listing.get("items", []):
        name, version = item[0], item[1] if len(item) > 1 else ""
        mgr = (item[2] if len(item) > 2 and item[2] else "") or manager
        kinds = ["windows"] if manager == "windows" else [mgr] if mgr in ("dpkg", "rpm") else ["dpkg", "rpm"]
        key = next((k for kind in kinds for rx, k in rules[kind] if rx.fullmatch(name)), "")
        if not key or (key, name) in seen:
            continue
        seen.add((key, name))
        windows = manager == "windows"
        detail = {"package": name, "manager": "windows" if windows else mgr, "custom": True}
        if not local:
            detail["host"] = host
        if windows:
            detail.update(kind="app", display_name=name)
        a = asset(key, version, "local" if local else "import",
                  f"{'이 서버' if local else host} · {'프로그램' if windows else '패키지'} {name}",
                  distro=bool(DISTRO_RE.search(version)), detail=detail)
        if local:
            label = f"local-{key}-{name}"
            a["id"] = "auto-" + re.sub(r"[^\w.-]", "_", label)[:100] + "-" + hashlib.sha256(label.encode()).hexdigest()[:10]
        else:
            a["id"] = import_asset_id(host, a)
        found.append(a)
    return found


def apply_custom(hosts=None):
    """Recompute custom-product assets from the stored lists (all systems, or ``hosts``: names, None = this server)."""
    lists = load_packages()
    with LOCK:
        data = load()

        def owner(a):
            return None if a.get("source") == "local" else (a.get("detail") or {}).get("host")

        data["assets"] = [a for a in data["assets"] if not ((a.get("detail") or {}).get("custom")
                                                            and (hosts is None or owner(a) in hosts))]
        for listing in lists:
            name = None if listing.get("local") else listing.get("host")
            if hosts is None or name in hosts:
                data["assets"] += custom_assets(listing)
        save(data)
    return data


def asset(key, version, source, location, name="", distro=False, detail=None):
    return {"id": "", "key": key, "name": name or adv.KNOWN_PRODUCTS.get(key, (key,))[0], "version": version,
            "source": source, "location": location, "distro": distro, "detail": detail or {}, "collected_at": now()}


def collect_packages(found, notes):
    """Add assets for known packages. Returns (package list text, manager) for later collectors."""
    out = run(["dpkg-query", "-W", "-f", "${Package}\t${Version}\t${db:Status-Abbrev}\n"])
    rules, manager = DPKG_PACKAGES, "dpkg"
    if out is None:
        out = run(["rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\tii\n"])
        rules, manager = RPM_PACKAGES, "rpm"
    if out is None:
        notes.append("패키지 관리자(dpkg·rpm) 조회를 하지 못했습니다.")
        return "", ""
    seen, installed = set(), []
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) < 3 or not parts[2].startswith("ii"):
            continue
        pkg, ver = parts[0], parts[1]
        installed.append((pkg, ver, manager))
        for pattern, key in rules:
            if re.fullmatch(pattern, pkg) and (key, ver) not in seen:
                seen.add((key, ver))
                found.append(asset(key, ver, "local", "이 서버 · 패키지 " + pkg, distro=bool(DISTRO_RE.search(ver)),
                                   detail={"package": pkg, "manager": manager}))
                break
    save_packages(None, manager, installed)
    return out, manager


def nvidia_packages(text):
    """[(package, upstream version)] of installed NVIDIA driver packages in a dpkg/rpm tab list."""
    found = []
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) >= 2 and (len(parts) < 3 or parts[2].startswith("ii")):
            if any(re.fullmatch(pattern, parts[0]) for pattern, _ in NVIDIA_PACKAGES):
                found.append((parts[0], upstream_version(parts[1])))
    return found


NVIDIA_PROC = pathlib.Path("/proc/driver/nvidia/version")
NVIDIA_MODULE_RE = re.compile(r"Kernel Module\b.*?\s(\d{3}\.\d+(?:\.\d+)?)\s")


def loaded_nvidia_version(path=None):
    """Version of the NVIDIA kernel module in memory (what actually runs until the next reboot)."""
    try:
        text = (path or NVIDIA_PROC).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    m = NVIDIA_MODULE_RE.search(text)
    return m.group(1) if m else ""


def collect_nvidia(found, packages, manager, notes, proc=None):
    """GPU driver of this server. The loaded kernel module wins over installed packages: after an
    update the new libraries are installed but the old module keeps running until a reboot."""
    pkgs = nvidia_packages(packages)
    installed = next((v for p, v in pkgs if p.startswith("nvidia-driver") and v), "")
    package = next((p for p, v in pkgs if p.startswith("nvidia-driver") and v), "")
    loaded = loaded_nvidia_version(proc)
    if loaded and installed and loaded != installed:
        notes.append(f"NVIDIA 드라이버: 설치된 버전은 {installed}이지만 실행 중인 커널 모듈은 {loaded}입니다. "
                     "재부팅 전에는 이전 드라이버가 쓰이므로 실행 중인 버전으로 판정합니다.")
    out = run(["nvidia-smi", "--query-gpu=name,driver_version", "--format=csv,noheader"])
    seen = set()
    for line in (out or "").splitlines():
        name, _, version = line.rpartition(",")
        name, version = name.strip(), version.strip()
        if not re.match(r"\d+\.\d+", version) or (version, name) in seen:
            continue
        seen.add((version, name))
        found.append(asset("nvidia-driver-linux", loaded or version, "local", f"이 서버 · GPU {name}",
                           detail={"gpu": name, "gpu_line": gpu_line(name), "package": package, "manager": manager,
                                   "via": "nvidia-smi", "installed": installed}))
    if seen:
        return
    version = loaded or installed
    if version:
        where = "실행 중인 커널 모듈" if loaded else "패키지 " + package
        found.append(asset("nvidia-driver-linux", version, "local", "이 서버 · " + where,
                           detail={"package": package, "manager": manager, "installed": installed,
                                   "via": "kernel-module" if loaded else "package"}))


def collect_kernel(found):
    raw = (run(["uname", "-r"]) or "").strip()
    if raw:
        distro = bool(re.search(r"-\d|-[a-z]", raw))  # vendor/distro kernels carry a suffix
        found.append(asset("linux-kernel", raw, "local", "이 서버 · 실행 중인 커널", distro=distro,
                           detail={"package": "linux-image-" + raw, "uname": raw}))


def collect_binaries(found):
    if any(a["key"] == "git" for a in found):
        return
    out = run(["git", "--version"])
    if out:
        found.append(asset("git", out.strip().replace("git version ", ""), "local", "이 서버 · git 실행 파일"))


def collect_docker(found, notes):
    if not shutil.which("docker"):
        return
    out = run(["docker", "ps", "--format", "{{json .}}"])
    if out is None:
        notes.append("Docker 컨테이너를 조회하지 못했습니다(권한 또는 데몬 상태 확인).")
        return
    for line in out.splitlines():
        try:
            c = json.loads(line)
        except json.JSONDecodeError:
            continue
        image, name = c.get("Image", ""), c.get("Names", "")
        if not re.fullmatch(r"[\w./:@-]{1,300}", image or "") or not re.fullmatch(r"[\w.-]{1,200}", name or ""):
            continue
        info = run(["docker", "inspect", name, "--format",
                    "{{json .Config.Env}}|{{json .Config.Labels}}"])
        env, labels = [], {}
        if info and "|" in info:
            raw_env, raw_labels = info.strip().split("|", 1)
            try:
                env, labels = json.loads(raw_env) or [], json.loads(raw_labels) or {}
            except json.JSONDecodeError:
                pass
        detail = {"image": image, "container": name,
                  "compose_dir": labels.get("com.docker.compose.project.working_dir", ""),
                  "compose_service": labels.get("com.docker.compose.service", "")}
        location = f"이 서버 · 컨테이너 {name} ({image})"
        keys = set()
        for item in env:
            k, _, v = str(item).partition("=")
            if k in IMAGE_ENV and v:
                keys.add(IMAGE_ENV[k])
                found.append(asset(IMAGE_ENV[k], v, "docker", location, detail=dict(detail)))
        repo, _, tag = image.rpartition(":") if ":" in image.split("/")[-1] else (image, "", "")
        for pattern, key in IMAGE_REPO.items():
            if key not in keys and re.search(pattern, repo or image) and re.match(r"\d", tag or ""):
                found.append(asset(key, tag, "docker", location, detail=dict(detail)))


def collect():
    """Collect local server and Docker assets, replacing previous automatic entries."""
    found, notes = [], []
    packages, manager = collect_packages(found, notes)
    collect_nvidia(found, packages, manager, notes)
    collect_kernel(found)
    collect_binaries(found)
    collect_docker(found, notes)
    with LOCK:
        data = load()
        kept = [a for a in data["assets"] if a.get("source") in ("manual", "import")]
        for i, a in enumerate(found):
            a["id"] = "auto-" + re.sub(r"[^\w.-]", "_", f"{a['source']}-{a['key']}-{a['location']}")[:120] + f"-{i}"
        data.update(assets=found + kept, collected_at=now(), collect_notes=notes)
        save(data)
    return apply_custom({None})


def clean_manual(item):
    if not isinstance(item, dict):
        raise ValueError("자산 형식이 올바르지 않습니다.")
    key = str(item.get("key", "")).strip()
    name = str(item.get("name", "")).strip()[:120]
    version = str(item.get("version", "")).strip()[:80]
    location = str(item.get("location", "")).strip()[:200]
    if not key or not re.fullmatch(r"[\w.-]{1,60}", key):
        raise ValueError("제품을 선택하세요.")
    if not version or not upstream_version(version):
        raise ValueError("버전을 입력하세요. 예: 19.2.3")
    if any(ord(ch) < 32 for ch in name + version + location):
        raise ValueError("제어 문자는 입력할 수 없습니다.")
    a = asset(key, version, "manual", location or "수동 등록", name=name, distro=bool(item.get("distro")))
    a["id"] = "manual-" + secrets.token_hex(6)
    return a


def add_manual(items):
    if not isinstance(items, list) or not items:
        raise ValueError("등록할 자산이 없습니다.")
    cleaned = [clean_manual(x) for x in items]
    with LOCK:
        data = load()
        if sum(1 for a in data["assets"] if a["source"] == "manual") + len(cleaned) > MAX_MANUAL:
            raise ValueError(f"수동 자산은 최대 {MAX_MANUAL}개까지 등록할 수 있습니다.")
        data["assets"].extend(cleaned)
        save(data)
    return data


def import_csv(text):
    """CSV columns: name, product, version, location[, distro]. product may be a key or a name."""
    if not isinstance(text, str) or len(text) > 2_000_000:
        raise ValueError("CSV 내용이 올바르지 않습니다.")
    from .advisories import product_key
    rows = list(csv.reader(io.StringIO(text.lstrip("﻿"))))
    if rows and any(h.strip().lower() in ("name", "이름", "product", "제품") for h in rows[0]):
        rows = rows[1:]
    items = []
    for n, row in enumerate(rows, 1):
        if not any(c.strip() for c in row):
            continue
        if len(row) < 3:
            raise ValueError(f"{n}행: 이름, 제품, 버전, 위치 순서로 입력하세요.")
        product = row[1].strip()
        key = product if product in adv.KNOWN_PRODUCTS else product_key(product) or re.sub(r"[^\w.-]", "-", product.lower())[:60]
        items.append({"name": row[0], "key": key, "version": row[2], "location": row[3] if len(row) > 3 else "",
                      "distro": len(row) > 4 and row[4].strip().lower() in ("1", "true", "yes", "y", "예", "배포판")})
    return add_manual(items)


# ---------------------------------------------------------------- package lists from other servers

ARCH_RE = r"(?:x86_64|noarch|i[3-6]86|aarch64|ppc64le|s390x|armv7hl|src)"
RPM_QA_RE = re.compile(rf"^([\w.+-]+?)-([^-\s]+)-([^-\s]+)\.{ARCH_RE}$")
DPKG_L_RE = re.compile(r"^([a-zA-Z]{2,3})\s+(\S+)\s+(\S+)\s+\S+(?:\s|$)")
HEADER_RE = re.compile(r"^#\s*(host|hostname|kernel|os|manager|gpu|machine[-_]?id)\s*[:=]\s*(.*?)\s*$", re.I)


def header_field(name):
    name = name.lower()
    return "host" if name == "hostname" else "machine_id" if name.startswith("machine") else name


def machine_id(value):
    """/etc/machine-id (32 hex) or the Windows MachineGuid ({8-4-4-4-12}), normalized to lower-case hex."""
    text = re.sub(r"[^0-9a-f]", "", str(value or "").lower())
    return text if 16 <= len(text) <= 64 else ""


class ImportConflict(ValueError):
    """The upload would replace or duplicate another server: the user decides (``on_conflict``)."""
    def __init__(self, message, detail):
        super().__init__(message)
        self.detail = detail


def parse_inventory(text):
    """Parse a package list from another server.

    Accepted lines, mixed freely: ``dpkg-query -W`` (``name<TAB>version[<TAB>status]``), ``dpkg -l``
    table rows, ``rpm -qa`` (``name-version-release.arch``) and ``rpm -qa --qf`` tab output.
    Optional ``# host:``, ``# kernel:``, ``# os:`` and ``# manager:`` comment lines add context.
    Returns a dict with header values, ``packages`` [(name, version, manager)] and counts.
    """
    info = {"host": "", "kernel": "", "os": "", "manager": "", "machine_id": "", "packages": [], "gpus": [],
            "ignored": 0, "not_installed": 0}
    for raw in text.splitlines():
        line = raw.strip().lstrip("\ufeff")
        if not line:
            continue
        m = HEADER_RE.match(line)
        if m:
            field = header_field(m.group(1))
            if field == "gpu":  # "# gpu: NVIDIA GB10, 580.173.02" (nvidia-smi name,driver_version)
                name, _, version = m.group(2).rpartition(",")
                if re.match(r"\d+\.\d+", version.strip()):
                    info["gpus"].append((name.strip()[:120], version.strip()[:40]))
            else:
                info[field] = m.group(2)[:200]
            continue
        if line.startswith(("#", "Desired=", "|", "+++", "||/")):
            continue
        if "\t" in line:
            parts = [x.strip() for x in line.split("\t")]
            name, version = parts[0].split(":")[0], parts[1] if len(parts) > 1 else ""
            status = parts[2] if len(parts) > 2 else "ii"
            if not name or not version:
                info["ignored"] += 1
                continue
            if not status.startswith("ii"):
                info["not_installed"] += 1
                continue
            manager = "rpm" if re.search(r"\.(?:el|fc|amzn|module\+el)\d|\.sles", version) else ""
            info["packages"].append((name, version, manager))
            continue
        m = DPKG_L_RE.match(line)
        if m and m.group(1).islower() and re.match(r"\d", m.group(3)):
            if m.group(1) != "ii":
                info["not_installed"] += 1
                continue
            info["packages"].append((m.group(2).split(":")[0], m.group(3), "dpkg"))
            continue
        m = RPM_QA_RE.match(line)
        if m and re.match(r"\d", m.group(2)):
            info["packages"].append((m.group(1), f"{m.group(2)}-{m.group(3)}", "rpm"))
            continue
        info["ignored"] += 1
    if not info["manager"]:
        found = {mgr for _, _, mgr in info["packages"] if mgr}
        info["manager"] = found.pop() if len(found) == 1 else ""
    return info


# ---------------------------------------------------------------- Windows servers
# Windows has no package manager: the PowerShell inventory lists installed programs (registry Uninstall keys),
# OpenSSL DLLs bundled inside programs, and the OpenSSH version. Line formats (tab separated):
#   app  DisplayName  DisplayVersion  Publisher
#   dll  FullPath     ProductVersion
#   ssh  "ssh -V" output  ssh.exe path  sshd service status
WINDOWS_RE = re.compile(r"^\ufeff?(?:#\s*manager\s*[:=]\s*windows\s*$|(?:app|dll|ssh|netfx|winos|iis)\t)", re.I | re.M)
# (DisplayName pattern, product, version taken from the name instead of DisplayVersion)
WINDOWS_APPS = [
    (r"Git(?: version [\d.]+)?", "git", False),
    (r"(?:Win(?:32|64) )?OpenSSL\b.*", "openssl", False),
    (r"PostgreSQL \d+(?:\.\d+)?", "postgresql", False),
    (r"MySQL Server \d+\.\d+", "mysql", False),
    (r"MariaDB \d+\.\d+(?: \(x64\))?", "mariadb", False),
    (r"Apache Tomcat \d+(?:\.\d+)*\b.*", "tomcat", False),
    (r"Node\.js", "nodejs", False),
    # Python's DisplayVersion encodes the release level (3.12.1150.0); the name carries the real version.
    (r"Python (\d+\.\d+\.\d+)(?: \((?:32|64)-bit\))?", "python", True),
    (r"Jenkins(?: \d.*)?", "jenkins", False),
    (r"Redis(?: on Windows)?(?: \d.*)?", "redis", False),
]
OPENSSL_DLL_RE = re.compile(r"^(?:libssl|libcrypto)(?:-\d+(?:_\d+)?)?(?:-x64|-arm64)?\.dll$|^(?:ssleay32|libeay32)\.dll$", re.I)
SSH_VERSION_RE = re.compile(r"OpenSSH_(?:for_Windows_)?(\d+\.\d+(?:p\d+)?)")
MAX_WINDOWS_DLLS = 300


def windows_version(raw, openssl=False):
    """Normalize a Windows version string: '9.0.85.0' → '9.0.85'; OpenSSL FileVersion '1.1.1.23' → '1.1.1w'."""
    m = re.match(r"\s*v?(\d+(?:\.\d+)*(?:[a-z]{1,3}\d*(?![a-z]))?)", str(raw or ""))
    if not m:
        return ""
    version = m.group(1)
    parts = version.split(".")
    if openssl and re.fullmatch(r"[01]\.\d+\.\d+\.\d+", version) and 1 <= int(parts[3]) <= 26:
        return ".".join(parts[:3]) + chr(96 + int(parts[3]))
    if len(parts) == 4 and parts[3] == "0":
        return ".".join(parts[:3])
    return version


def dll_series(name):
    """OpenSSL line implied by a DLL name: libssl-1_1 → ('1.1',), libcrypto-3 → ('3',), ssleay32 → ('0', '1.0')."""
    n = name.lower()
    if n in ("ssleay32.dll", "libeay32.dll"):
        return ("0", "1.0")
    m = re.match(r"lib(?:ssl|crypto)-(\d+)(?:_(\d+))?", n)
    return (m.group(1) + (f".{m.group(2)}" if m.group(2) else ""),) if m else ()


def dll_version(name, raws):
    """Pick the version string that matches the DLL's OpenSSL line.

    Vendors sometimes stamp their own product version on a bundled OpenSSL DLL (AhnLab ships
    libssl-1_1-x64.dll as 3.1.102). Such a number says nothing about OpenSSL, so it is rejected.
    Returns '' when no candidate fits.
    """
    series = dll_series(name)
    for raw in raws:
        version = windows_version(raw, openssl=True)
        if version and (not series or any(version == x or version.startswith(x + ".") for x in series)):
            return version
    return ""


def nvidia_windows_version(raw):
    """Windows reports NVIDIA drivers as 32.0.15.8278; NVIDIA calls that 582.78 (last five digits)."""
    parts = str(raw or "").strip().split(".")
    if len(parts) != 4 or not all(x.isdigit() for x in parts):
        return windows_version(raw)
    digits = parts[2] + parts[3].zfill(4)
    return f"{int(digits[-5:-2])}.{digits[-2:]}"


def windows_program(path):
    """Name the program that ships a file: the folder under Program Files, else the file's folder."""
    parts = PureWindowsPath(path).parts
    for i, part in enumerate(parts[:-1]):
        if part.lower() in ("program files", "program files (x86)") and i + 1 < len(parts) - 1:
            return parts[i + 1]
    return str(PureWindowsPath(path).parent)


def parse_windows(text):
    """Parse the Windows PowerShell inventory. Returns the same header fields as ``parse_inventory``."""
    info = {"host": "", "kernel": "", "os": "", "manager": "windows", "machine_id": "", "apps": [], "dlls": [], "ssh": [], "gpus": [], "netfx": [], "winos": [], "iis": [],
            "ignored": 0, "not_installed": 0, "unverified": []}
    for raw in text.splitlines():
        line = raw.strip().lstrip("\ufeff")
        if not line:
            continue
        m = HEADER_RE.match(line)
        if m:
            field = header_field(m.group(1))
            if field not in ("manager", "gpu"):
                info[field] = m.group(2)[:200]
            continue
        if line.startswith("#"):
            continue
        parts = [x.strip() for x in raw.strip("\r\n\ufeff").split("\t")]
        kind = parts[0].lower()
        if kind == "app" and len(parts) >= 3 and parts[1]:
            info["apps"].append((parts[1][:200], parts[2][:80], parts[3][:120] if len(parts) > 3 else ""))
        elif kind == "dll" and len(parts) >= 3 and parts[1]:
            info["dlls"].append((parts[1][:400], parts[2][:80], parts[3][:80] if len(parts) > 3 else ""))
        elif kind == "gpu" and len(parts) >= 3 and parts[1]:
            info["gpus"].append((parts[1][:120], parts[2][:40]))
        elif kind == "winos" and len(parts) >= 2 and parts[1]:
            info["winos"].append((parts[1][:40], parts[2][:20] if len(parts) > 2 else "",
                                  parts[3][:120] if len(parts) > 3 else "", parts[4][:40] if len(parts) > 4 else ""))
        elif kind == "iis" and len(parts) >= 2:
            info["iis"].append((parts[1][:20], parts[2][:2] if len(parts) > 2 else "", parts[3][:2] if len(parts) > 3 else ""))
        elif kind == "netfx" and len(parts) >= 4:
            info["netfx"].append((parts[1][:12], parts[2][:80], parts[3][:80], parts[4][:20] if len(parts) > 4 else ""))
        elif kind == "ssh" and len(parts) >= 2:
            info["ssh"].append((parts[1][:200], parts[2][:400] if len(parts) > 2 else "",
                                parts[3][:40] if len(parts) > 3 else ""))
        else:
            info["ignored"] += 1
    info["packages"] = info["apps"] + info["dlls"] + info["ssh"] + info["gpus"] + info["netfx"] + info["winos"] + info["iis"]
    return info


# .NET Framework 4.x release keys (HKLM\...\NDP\v4\Full Release), highest first.
NETFX_RELEASES = [(533320, "4.8.1"), (528040, "4.8"), (461808, "4.7.2"), (461308, "4.7.1"), (460798, "4.7"),
                  (394802, "4.6.2"), (394254, "4.6.1"), (393295, "4.6"), (379893, "4.5.2"), (378675, "4.5.1"),
                  (378389, "4.5")]


def netfx_version(release):
    """'533320' → '4.8.1'; '' when unknown."""
    if not str(release or "").isdigit():
        return ""
    return next((name for key, name in NETFX_RELEASES if int(release) >= key), "")


def windows_assets(info, host):
    """Turn a parsed Windows inventory into assets. Each asset has a stable ``group`` for its id."""
    found, seen = [], set()

    def add(key, version, group, location, detail, distro=False):
        if not version or (key, version, group) in seen:
            return
        seen.add((key, version, group))
        a = asset(key, version, "import", location, distro=distro,
                  detail={"host": host, "manager": "windows", "package": group, **detail})
        found.append(a)

    for name, display_version, publisher in info["apps"]:
        for pattern, key, from_name in WINDOWS_APPS:
            m = re.fullmatch(pattern, name)
            if m:
                version = windows_version(m.group(1) if from_name else display_version, key == "openssl")
                add(key, version, key, f"{host} · 프로그램 {name}",
                    {"kind": "app", "display_name": name, "publisher": publisher})
                break
    dlls = 0
    for path, *raws in info["dlls"]:
        name = PureWindowsPath(path).name
        if not OPENSSL_DLL_RE.match(name) or dlls >= MAX_WINDOWS_DLLS:
            continue
        version = dll_version(name, raws)
        folder = str(PureWindowsPath(path).parent)
        program = windows_program(path)
        if not version:
            if any(raws) and len(info.setdefault("unverified", [])) < 50:
                info["unverified"].append(f"{program} ({name} {' / '.join(x for x in raws if x)})")
            continue
        before = len(found)
        add("openssl", version, folder, f"{host} · {program}에 포함된 OpenSSL ({name})",
            {"kind": "dll", "path": path, "folder": folder, "program": program})
        dlls += len(found) - before
    for name, raw in info["gpus"]:
        if "nvidia" in name.lower():
            version = nvidia_windows_version(raw)
            add("nvidia-driver-windows", version, "gpu-" + name, f"{host} · GPU {name}",
                {"kind": "gpu", "gpu": name, "gpu_line": gpu_line(name), "windows_version": raw})
    for build, release, caption, installation in info["winos"][:1]:
        # Build with update revision (UBR): 10.0.26100.10248. Without the UBR the update level is unknown.
        version = ".".join(re.findall(r"\d+", build)[:4])
        name = caption or info["os"] or "Windows"
        add("windows", version, "windows-os", f"{host} · {name}" + (f" {release}" if release else ""),
            {"kind": "winos", "os": name, "release": release, "installation": installation, "build": build})
    for release, web2, web4, iis in info["netfx"][:1]:
        # ASP.NET runs from System.Web.dll: v2.0.50727 for .NET 3.5, v4.0.30319 for .NET 4.x. The installed 4.x
        # line picks the advisory row for both files (Server 2022 with 4.8.1 has a different 3.5 fix than with 4.8).
        netfx = netfx_version(release)
        base = {"kind": "netfx", "netfx": netfx, "release": release, "os": info["os"], "iis": iis}
        for iis_version, asp45, asp35 in info["iis"][:1]:
            # '1'/'0' when IIS's component list exists, '' when unknown (no IIS or an older list).
            base.update(iis_version=iis_version, aspnet45=asp45, aspnet35=asp35)
        iis_note = f" · IIS {base['iis_version']}" if base.get("iis_version") else ""
        if web4:
            add("dotnet-aspnet", windows_version(web4), "dotnet-4", f"{host} · .NET Framework {netfx or '4.x'} (System.Web.dll){iis_note}",
                {**base, "line": "4", "file": "v4.0.30319\\System.Web.dll", "raw": web4})
        if web2:
            add("dotnet-aspnet", windows_version(web2), "dotnet-2", f"{host} · .NET Framework 3.5 (System.Web.dll 2.0){iis_note}",
                {**base, "line": "2", "file": "v2.0.50727\\System.Web.dll", "raw": web2})
    for output, exe, service in info["ssh"]:
        m = SSH_VERSION_RE.search(output)
        if m:
            inbox = "\\system32\\openssh\\" in exe.lower()
            state = f"sshd 서비스 {service}" if service else "sshd 서비스 없음"
            add("openssh", m.group(1), "openssh", f"{host} · OpenSSH ({state})",
                {"kind": "ssh", "path": exe, "service": service, "inbox": inbox}, distro=inbox)
    return found


def clean_host(value):
    host = re.sub(r"\s+", " ", str(value or "")).strip()[:80]
    if any(ord(ch) < 32 for ch in host):
        raise ValueError("서버 이름에 제어 문자는 사용할 수 없습니다.")
    return host


def import_inventory(text, host="", file_name="", on_conflict=""):
    """Replace the imported assets of one server with those found in its package list."""
    if not isinstance(text, str) or not text.strip():
        raise ValueError("패키지 목록 파일 내용이 없습니다.")
    if len(text.encode("utf-8", errors="replace")) > MAX_INVENTORY_BYTES:
        raise ValueError(f"패키지 목록은 최대 {MAX_INVENTORY_BYTES // 1024 // 1024} MB입니다.")
    windows = bool(WINDOWS_RE.search(text[:200000]))
    info = parse_windows(text) if windows else parse_inventory(text)
    file_host = clean_host(info["host"])
    info["file_host"] = file_host
    info["machine_id"] = mid = machine_id(info.get("machine_id"))
    explicit = clean_host(host)
    imports = load().get("imports", [])
    same_machine = next((x for x in imports if mid and x.get("machine_id") == mid), None)
    # Identity: the machine-id first (survives hostname changes and renames), then the hostname.
    host = explicit or (same_machine["host"] if same_machine else current_name(file_host))
    if explicit and same_machine and same_machine["host"] != explicit:
        if on_conflict == "existing":
            host = same_machine["host"]
        elif on_conflict != "separate":
            raise ImportConflict(
                f"이 파일의 서버는 이미 '{same_machine['host']}'(으)로 가져왔습니다(같은 machine-id).",
                {"kind": "same_machine", "host": same_machine["host"], "target": explicit,
                 "existing": import_brief(same_machine), "incoming": incoming_brief(info)})
    existing = next((x for x in imports if x["host"] == host), None)
    same = bool(existing and mid and existing.get("machine_id") == mid)
    if existing and not same and on_conflict not in ("replace", "existing"):
        known = bool(mid and existing.get("machine_id"))
        raise ImportConflict(
            f"'{host}' 서버가 이미 있습니다. " + ("machine-id가 달라 다른 서버입니다." if known else
                                                "machine-id가 없어 같은 서버인지 확인할 수 없습니다."),
            {"kind": "same_name", "host": host, "different": known,
             "existing": import_brief(existing), "incoming": incoming_brief(info)})
    info["replaced"], info["same_machine"] = bool(existing), same
    if existing and not mid:
        info["machine_id"] = existing.get("machine_id", "")  # an older-format list of a known server
    if not host:
        raise ValueError("서버 이름을 입력하세요. 파일에 '# host:' 줄이 있으면 자동으로 사용합니다.")
    if not info["packages"] and not info["kernel"]:
        raise ValueError("패키지 목록 형식을 인식하지 못했습니다. dpkg-query·dpkg -l·rpm -qa 출력이나 "
                         "Windows PowerShell 수집 결과인지 확인하세요.")
    if windows:
        return save_import(host, info, windows_assets(info, host), "windows", "", file_name, windows=True,
                           listing=[(name, version, "windows") for name, version, _ in info["apps"]])
    manager = info["manager"].lower() if info["manager"].lower() in ("dpkg", "rpm") else ""
    rules = {"dpkg": DPKG_PACKAGES, "rpm": RPM_PACKAGES}.get(manager, DPKG_PACKAGES + RPM_PACKAGES)
    stamp = now()
    found, seen = [], set()
    for pkg, version, line_manager in info["packages"]:
        for pattern, key in rules:
            if re.fullmatch(pattern, pkg):
                if (key, version) not in seen:
                    seen.add((key, version))
                    mgr = manager or line_manager or ("dpkg" if (pattern, key) in DPKG_PACKAGES else "rpm")
                    found.append(asset(key, version, "import", f"{host} · 패키지 {pkg}",
                                       distro=bool(DISTRO_RE.search(version)),
                                       detail={"host": host, "package": pkg, "manager": mgr}))
                break
    pkgs = nvidia_packages("\n".join(f"{p}\t{v}" for p, v, _ in info["packages"]))
    for name, version in info["gpus"]:
        if ("nvidia-driver-linux", version) not in seen:
            seen.add(("nvidia-driver-linux", version))
            pkg = next((p for p, v in pkgs if p.startswith("nvidia-driver") and v == version), "")
            found.append(asset("nvidia-driver-linux", version, "import", f"{host} · GPU {name}",
                               detail={"host": host, "gpu": name, "gpu_line": gpu_line(name), "package": pkg,
                                       "manager": manager, "via": "nvidia-smi"}))
    if not info["gpus"]:
        for pkg, version in pkgs:
            if pkg.startswith("nvidia-driver") and version and ("nvidia-driver-linux", version) not in seen:
                seen.add(("nvidia-driver-linux", version))
                found.append(asset("nvidia-driver-linux", version, "import", f"{host} · 패키지 {pkg}",
                                   detail={"host": host, "package": pkg, "manager": manager, "via": "package"}))
    kernel = info["kernel"].strip()
    if kernel and re.match(r"\d+\.\d+", kernel):
        found.append(asset("linux-kernel", kernel, "import", f"{host} · 실행 중인 커널",
                           distro=bool(re.search(r"-\d|-[a-z]", kernel)),
                           detail={"host": host, "package": "linux-image-" + kernel, "uname": kernel,
                                   "manager": manager or ("rpm" if re.search(r"\.el\d|\.fc\d|amzn", kernel) else "dpkg")}))
    return save_import(host, info, found, manager, kernel, file_name, stamp=stamp, listing=info["packages"])


def save_import(host, info, found, manager, kernel, file_name, stamp=None, windows=False, listing=()):
    """Replace one server's imported assets with ``found`` and record the import summary."""
    stamp = stamp or now()
    for a in found:
        a["collected_at"] = stamp
        a["id"] = import_asset_id(host, a)
    summary = {"host": host, "file_host": info.get("file_host", ""), "machine_id": info.get("machine_id", ""),
               "file": clean_host(file_name)[:120], "imported_at": stamp, "os": info["os"][:120],
               "kernel": kernel[:80], "manager": manager or "", "packages": len(info["packages"]),
               "matched": len(found), "ignored": info["ignored"], "not_installed": info["not_installed"],
               "unverified": info.get("unverified", [])}
    with LOCK:
        data = load()
        imports = [x for x in data.get("imports", []) if x.get("host") != host]
        if len(imports) >= MAX_HOSTS:
            raise ValueError(f"가져온 서버는 최대 {MAX_HOSTS}대입니다. 사용하지 않는 서버를 삭제하세요.")
        data["assets"] = [a for a in data["assets"]
                          if not (a.get("source") == "import" and (a.get("detail") or {}).get("host") == host)] + found
        data["imports"] = sorted(imports + [summary], key=lambda x: x["host"].lower())
        save(data)
        save_packages(host, "windows" if windows else manager, list(listing))
    data = apply_custom({host})
    data["last_import"] = {"host": host, "replaced": bool(info.get("replaced")), "same_machine": bool(info.get("same_machine")),
                           "machine_id": bool(info.get("machine_id"))}
    return data


def import_brief(x):
    return {"os": x.get("os", ""), "manager": x.get("manager", ""), "kernel": x.get("kernel", ""),
            "machine_id": (x.get("machine_id") or "")[:8], "file_host": x.get("file_host", ""),
            "imported_at": x.get("imported_at", ""), "packages": x.get("packages", 0)}


def incoming_brief(info):
    return {"os": info.get("os", "")[:120], "manager": info.get("manager", ""), "kernel": info.get("kernel", "")[:80],
            "machine_id": (info.get("machine_id") or "")[:8], "file_host": info.get("file_host", ""),
            "packages": len(info.get("packages", []))}


def current_name(file_host):
    """The server a list's '# host:' name belongs to: itself, or the server it was renamed to."""
    if not file_host:
        return ""
    imports = load().get("imports", [])
    if any(x["host"] == file_host for x in imports):
        return file_host
    return next((x["host"] for x in imports if x.get("file_host") == file_host), file_host)


def rename_import(old, new):
    """Rename an imported server everywhere assets keep its name. Returns (data, {old asset id: new id})."""
    old, new = clean_host(old), clean_host(new)
    if not new:
        raise ValueError("새 서버 이름을 입력하세요.")
    with LOCK:
        data = load()
        imports = data.get("imports", [])
        summary = next((x for x in imports if x["host"] == old), None)
        if summary is None:
            raise ValueError("가져온 서버 목록에 없습니다.")
        if new == old:
            return data, {}
        if any(x["host"].lower() == new.lower() for x in imports if x is not summary):
            raise ValueError(f"'{new}' 서버가 이미 있습니다. 다른 이름을 쓰거나 그 서버를 먼저 삭제하세요.")
        id_map = {}
        for a in data["assets"]:
            detail = a.get("detail") or {}
            if a.get("source") == "import" and detail.get("host") == old:
                detail["host"] = new
                if a.get("location", "").startswith(old + " · "):
                    a["location"] = new + a["location"][len(old):]
                aid = import_asset_id(new, a)
                id_map[a["id"]], a["id"] = aid, aid
        summary["file_host"] = summary.get("file_host") or old  # later uploads named by hostname still land here
        summary["host"] = new
        data["imports"] = sorted(imports, key=lambda x: x["host"].lower())
        source = packages_file(old)
        if source.exists():
            try:
                record = json.loads(source.read_text(encoding="utf-8"))
                record["host"] = new
                atomic_json(packages_file(new), record)
                if packages_file(new) != source:
                    source.unlink()
            except (OSError, ValueError):
                pass
        save(data)
    return data, id_map


def delete_import(host):
    host = clean_host(host)
    with LOCK:
        data = load()
        before = len(data.get("imports", []))
        data["imports"] = [x for x in data.get("imports", []) if x.get("host") != host]
        if len(data["imports"]) == before:
            raise ValueError("가져온 서버 목록에 없습니다.")
        delete_packages(host)
        data["assets"] = [a for a in data["assets"]
                          if not (a.get("source") == "import" and (a.get("detail") or {}).get("host") == host)]
        save(data)
    return data


def delete(asset_id):
    with LOCK:
        data = load()
        before = len(data["assets"])
        data["assets"] = [a for a in data["assets"] if not (a["id"] == asset_id and a["source"] == "manual")]
        if len(data["assets"]) == before:
            raise ValueError("삭제할 수 있는 수동 자산이 아닙니다.")
        save(data)
    return data
