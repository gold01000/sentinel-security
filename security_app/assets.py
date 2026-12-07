"""Asset inventory for advisory matching.

Local collection runs a fixed allow-list of read-only commands without a shell. Other servers are
covered by uploading their package list (dpkg-query, dpkg -l or rpm -qa output); network devices
are registered by the user or imported from CSV.
"""
import csv
import datetime
import io
import json
import re
import secrets
import shutil
import subprocess

from .advisories import KNOWN_PRODUCTS, upstream_version
from .storage import DATA, LOCK, atomic_json

ASSETS_FILE = DATA / "assets.json"
TIMEOUT = 15
MAX_MANUAL = 2000
MAX_INVENTORY_BYTES = 8 * 1024 * 1024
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
# Distribution builds may backport fixes without changing the upstream version number.
DISTRO_RE = re.compile(r"ubuntu|debian|deb\d|\+deb|\.el\d|\.fc\d|amzn|suse|\.sles", re.I)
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


def asset(key, version, source, location, name="", distro=False, detail=None):
    return {"id": "", "key": key, "name": name or KNOWN_PRODUCTS.get(key, (key,))[0], "version": version,
            "source": source, "location": location, "distro": distro, "detail": detail or {}, "collected_at": now()}


def collect_packages(found, notes):
    out = run(["dpkg-query", "-W", "-f", "${Package}\t${Version}\t${db:Status-Abbrev}\n"])
    rules, manager = DPKG_PACKAGES, "dpkg"
    if out is None:
        out = run(["rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\tii\n"])
        rules, manager = RPM_PACKAGES, "rpm"
    if out is None:
        notes.append("패키지 관리자(dpkg·rpm) 조회를 하지 못했습니다.")
        return
    seen = set()
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) < 3 or not parts[2].startswith("ii"):
            continue
        pkg, ver = parts[0], parts[1]
        for pattern, key in rules:
            if re.fullmatch(pattern, pkg) and (key, ver) not in seen:
                seen.add((key, ver))
                found.append(asset(key, ver, "local", "이 서버 · 패키지 " + pkg, distro=bool(DISTRO_RE.search(ver)),
                                   detail={"package": pkg, "manager": manager}))
                break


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
    collect_packages(found, notes)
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
    return data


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
        key = product if product in KNOWN_PRODUCTS else product_key(product) or re.sub(r"[^\w.-]", "-", product.lower())[:60]
        items.append({"name": row[0], "key": key, "version": row[2], "location": row[3] if len(row) > 3 else "",
                      "distro": len(row) > 4 and row[4].strip().lower() in ("1", "true", "yes", "y", "예", "배포판")})
    return add_manual(items)


# ---------------------------------------------------------------- package lists from other servers

ARCH_RE = r"(?:x86_64|noarch|i[3-6]86|aarch64|ppc64le|s390x|armv7hl|src)"
RPM_QA_RE = re.compile(rf"^([\w.+-]+?)-([^-\s]+)-([^-\s]+)\.{ARCH_RE}$")
DPKG_L_RE = re.compile(r"^([a-zA-Z]{2,3})\s+(\S+)\s+(\S+)\s+\S+(?:\s|$)")
HEADER_RE = re.compile(r"^#\s*(host|hostname|kernel|os|manager)\s*[:=]\s*(.*?)\s*$", re.I)


def parse_inventory(text):
    """Parse a package list from another server.

    Accepted lines, mixed freely: ``dpkg-query -W`` (``name<TAB>version[<TAB>status]``), ``dpkg -l``
    table rows, ``rpm -qa`` (``name-version-release.arch``) and ``rpm -qa --qf`` tab output.
    Optional ``# host:``, ``# kernel:``, ``# os:`` and ``# manager:`` comment lines add context.
    Returns a dict with header values, ``packages`` [(name, version, manager)] and counts.
    """
    info = {"host": "", "kernel": "", "os": "", "manager": "", "packages": [], "ignored": 0, "not_installed": 0}
    for raw in text.splitlines():
        line = raw.strip().lstrip("\ufeff")
        if not line:
            continue
        m = HEADER_RE.match(line)
        if m:
            field = "host" if m.group(1).lower() == "hostname" else m.group(1).lower()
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


def clean_host(value):
    host = re.sub(r"\s+", " ", str(value or "")).strip()[:80]
    if any(ord(ch) < 32 for ch in host):
        raise ValueError("서버 이름에 제어 문자는 사용할 수 없습니다.")
    return host


def import_inventory(text, host="", file_name=""):
    """Replace the imported assets of one server with those found in its package list."""
    if not isinstance(text, str) or not text.strip():
        raise ValueError("패키지 목록 파일 내용이 없습니다.")
    if len(text.encode("utf-8", errors="replace")) > MAX_INVENTORY_BYTES:
        raise ValueError(f"패키지 목록은 최대 {MAX_INVENTORY_BYTES // 1024 // 1024} MB입니다.")
    info = parse_inventory(text)
    host = clean_host(host) or clean_host(info["host"])
    if not host:
        raise ValueError("서버 이름을 입력하세요. 파일에 '# host:' 줄이 있으면 자동으로 사용합니다.")
    if not info["packages"] and not info["kernel"]:
        raise ValueError("패키지 목록 형식을 인식하지 못했습니다. dpkg-query·dpkg -l·rpm -qa 출력인지 확인하세요.")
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
    kernel = info["kernel"].strip()
    if kernel and re.match(r"\d+\.\d+", kernel):
        found.append(asset("linux-kernel", kernel, "import", f"{host} · 실행 중인 커널",
                           distro=bool(re.search(r"-\d|-[a-z]", kernel)),
                           detail={"host": host, "package": "linux-image-" + kernel, "uname": kernel,
                                   "manager": manager or ("rpm" if re.search(r"\.el\d|\.fc\d|amzn", kernel) else "dpkg")}))
    for a in found:
        a["collected_at"] = stamp
        # Stable ids keep per-asset action statuses when the same server's list is uploaded again.
        a["id"] = "import-" + re.sub(r"[^\w.-]", "_", f"{host}-{a['key']}-{a['detail']['package']}")[:140]
    summary = {"host": host, "file": clean_host(file_name)[:120], "imported_at": stamp, "os": info["os"][:120],
               "kernel": kernel[:80], "manager": manager or "", "packages": len(info["packages"]),
               "matched": len(found), "ignored": info["ignored"], "not_installed": info["not_installed"]}
    with LOCK:
        data = load()
        imports = [x for x in data.get("imports", []) if x.get("host") != host]
        if len(imports) >= MAX_HOSTS:
            raise ValueError(f"가져온 서버는 최대 {MAX_HOSTS}대입니다. 사용하지 않는 서버를 삭제하세요.")
        data["assets"] = [a for a in data["assets"]
                          if not (a.get("source") == "import" and (a.get("detail") or {}).get("host") == host)] + found
        data["imports"] = sorted(imports + [summary], key=lambda x: x["host"].lower())
        save(data)
    return data


def delete_import(host):
    host = clean_host(host)
    with LOCK:
        data = load()
        before = len(data.get("imports", []))
        data["imports"] = [x for x in data.get("imports", []) if x.get("host") != host]
        if len(data["imports"]) == before:
            raise ValueError("가져온 서버 목록에 없습니다.")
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
