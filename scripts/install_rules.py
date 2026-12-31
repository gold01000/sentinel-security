"""Install third-party rule data into .security-data/rules (not committed to Git).

semgrep: downloads semgrep/semgrep-rules at a pinned commit and keeps security rules with
         HIGH/MEDIUM confidence for application languages. The Semgrep Rules License v1.0 allows
         internal business use only and forbids redistribution, so the rules are installed locally
         instead of being vendored into this repository.
osv:     downloads the OSV.dev npm advisory dump and builds a compact offline index used to
         match libraries embedded in HTML/JS tools. Malicious-package (MAL-) and withdrawn
         records are excluded.

Requires PyYAML or ruamel.yaml for the semgrep step (the Semgrep venv ships ruamel.yaml):
    .venv/bin/python scripts/install_rules.py            # both
    .venv/bin/python scripts/install_rules.py osv        # refresh OSV only
"""
import argparse
import datetime
import hashlib
import io
import json
import os
import pathlib
import shutil
import subprocess
import tarfile
import tempfile
import urllib.request
import zipfile

PROJECT = pathlib.Path(__file__).resolve().parent.parent
DEST = pathlib.Path(os.environ.get("SECURITY_DATA_DIR", PROJECT / ".security-data")) / "rules"
SEMGREP_COMMIT = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"  # 2026-11-10
SEMGREP_URL = f"https://codeload.github.com/semgrep/semgrep-rules/tar.gz/{SEMGREP_COMMIT}"
OSV_URL = "https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip"
INCLUDE_DIRS = {"ai", "bash", "c", "clojure", "csharp", "elixir", "go", "html", "java", "javascript", "kotlin",
                "ocaml", "php", "problem-based-packs", "python", "ruby", "rust", "scala", "swift", "typescript"}
# Apex needs the commercial Semgrep Pro parser; ai-best-practices flags API usage style, not vulnerabilities.
EXCLUDE_PATH_PARTS = {"ai-best-practices"}
# Infrastructure files are covered by Trivy; secrets by Gitleaks.
EXCLUDE_LANGS = {"generic", "yaml", "json", "dockerfile", "terraform", "hcl", "regex", "solidity", "none"}
CONFIDENCE = {"HIGH", "MEDIUM"}
LANG_ALIASES = {"kt": "kotlin", "c#": "csharp", "ts": "typescript", "js": "javascript", "py": "python", "golang": "go",
                "rb": "ruby", "sh": "bash", "cs": "csharp"}
SEVERITY = {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium", "MEDIUM": "medium", "LOW": "low"}


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def download(url, target, limit):
    if not url.startswith("https://"):  # fixed upstream URLs only; never file:// or plain http
        raise ValueError(f"https 주소만 내려받습니다: {url}")
    request = urllib.request.Request(url, headers={"User-Agent": "Sentinel-Rules-Installer"})
    digest, size = hashlib.sha256(), 0
    # nosemgrep  # https URL built by this script, never file://
    with urllib.request.urlopen(request, timeout=120) as response, open(target, "wb") as out:
        modified = response.headers.get("Last-Modified", "")
        while chunk := response.read(1024 * 1024):
            size += len(chunk)
            if size > limit:
                raise ValueError("다운로드 크기 제한을 초과했습니다.")
            digest.update(chunk)
            out.write(chunk)
    return digest.hexdigest(), modified


def yaml_loader():
    try:
        import yaml
        return yaml.safe_load
    except ImportError:
        from ruamel.yaml import YAML
        parser = YAML(typ="safe", pure=True)
        return parser.load


def write_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    tmp.chmod(0o600)
    tmp.replace(path)


def install_semgrep(include_low=False):
    load_yaml = yaml_loader()
    with tempfile.TemporaryDirectory() as tmp:
        archive = pathlib.Path(tmp) / "rules.tar.gz"
        print(f"semgrep-rules {SEMGREP_COMMIT[:12]} 다운로드 중…", flush=True)
        sha, _ = download(SEMGREP_URL, archive, 200 * 1024 * 1024)
        rules, langs, license_text = [], {}, ""
        with tarfile.open(archive, "r:gz") as tar:
            for member in tar:
                if not member.isfile() or member.size > 2 * 1024 * 1024:
                    continue
                parts = member.name.split("/")[1:]
                if parts == ["LICENSE"]:
                    license_text = tar.extractfile(member).read().decode("utf-8")
                    continue
                if (len(parts) < 2 or parts[0] not in INCLUDE_DIRS or not parts[-1].endswith((".yaml", ".yml"))
                        or ".test." in parts[-1] or any(p.startswith(".") or p in EXCLUDE_PATH_PARTS for p in parts)):
                    continue
                try:
                    doc = load_yaml(tar.extractfile(member).read().decode("utf-8"))
                except Exception:  # noqa: BLE001 - skip malformed upstream files
                    continue
                if not isinstance(doc, dict) or not isinstance(doc.get("rules"), list):
                    continue
                prefix = ".".join(parts[:-1] + [pathlib.PurePath(parts[-1]).stem])
                for rule in doc["rules"]:
                    meta = rule.get("metadata") or {}
                    languages = {LANG_ALIASES.get(str(x).lower(), str(x).lower()) for x in rule.get("languages") or []}
                    if meta.get("category") != "security" or not languages or languages <= EXCLUDE_LANGS:
                        continue
                    if meta.get("confidence") not in CONFIDENCE and not include_low:
                        continue
                    rule = dict(rule)
                    rule["id"] = f"{prefix}.{rule['id']}"
                    rules.append(rule)
                    for lang in languages - EXCLUDE_LANGS:
                        langs[lang] = langs.get(lang, 0) + 1
        if not rules or not license_text:
            raise ValueError("semgrep-rules 아카이브에서 규칙 또는 라이선스를 찾지 못했습니다.")
        target = DEST / "semgrep"
        target.mkdir(parents=True, exist_ok=True, mode=0o700)
        # JSON is valid YAML; Semgrep loads it as a regular config file.
        write_json(target / "registry.yaml", {"rules": rules})
        (target / "LICENSE").write_text(license_text, encoding="utf-8")
        (target / "NOTICE").write_text(
            "Rules from https://github.com/semgrep/semgrep-rules (commit " + SEMGREP_COMMIT + ")\n"
            "Licensed under the Semgrep Rules License v1.0 (see LICENSE): internal business use only, no redistribution.\n"
            "Modified by Sentinel: selected a subset of security rules and prefixed rule ids with their source path.\n",
            encoding="utf-8")
        for name in ("LICENSE", "NOTICE"):
            (target / name).chmod(0o600)
        write_json(target / "SOURCE.json", {"commit": SEMGREP_COMMIT, "archive_sha256": sha, "installed_at": now(),
                                            "rules": len(rules), "languages": dict(sorted(langs.items())),
                                            "confidence": sorted(CONFIDENCE | ({"LOW"} if include_low else set()))})
    semgrep = shutil.which("semgrep") or str(PROJECT / ".venv" / "bin" / "semgrep")
    if pathlib.Path(semgrep).exists():
        check = subprocess.run([semgrep, "scan", "--validate", "--metrics=off", "--config", str(target / "registry.yaml")],
                               capture_output=True, text=True, timeout=300,
                               env={**os.environ, "SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0"})
        if check.returncode != 0:
            raise ValueError("Semgrep 규칙 검증 실패: " + (check.stderr or check.stdout)[-500:])
    print(f"Semgrep 규칙 {len(rules)}개 설치: {target}", flush=True)
    print("  언어별: " + ", ".join(f"{k} {v}" for k, v in sorted(langs.items(), key=lambda x: -x[1])), flush=True)


def osv_ranges(affected):
    ranges = []
    for r in affected.get("ranges") or []:
        if r.get("type") not in ("SEMVER", "ECOSYSTEM"):
            continue
        events = [[k, v] for e in r.get("events") or [] for k, v in e.items()
                  if k in ("introduced", "fixed", "last_affected") and isinstance(v, str)]
        if events:
            ranges.append(events)
    return ranges


def install_osv(zip_path=None):
    with tempfile.TemporaryDirectory() as tmp:
        if zip_path:
            archive, modified = pathlib.Path(zip_path), ""
            sha = hashlib.sha256(archive.read_bytes()).hexdigest()
        else:
            archive = pathlib.Path(tmp) / "npm-all.zip"
            print("OSV npm 데이터 다운로드 중… (약 200 MB)", flush=True)
            sha, modified = download(OSV_URL, archive, 1024 * 1024 * 1024)
        vulns, packages, skipped = {}, {}, 0
        with zipfile.ZipFile(archive) as zf:
            for info in zf.infolist():
                if info.filename.startswith("MAL-") or not info.filename.endswith(".json") or info.file_size > 4 * 1024 * 1024:
                    skipped += 1
                    continue
                record = json.loads(zf.read(info))
                if record.get("withdrawn"):
                    skipped += 1
                    continue
                entries = []
                for affected in record.get("affected") or []:
                    pkg = affected.get("package") or {}
                    if pkg.get("ecosystem") != "npm" or not pkg.get("name"):
                        continue
                    ranges = osv_ranges(affected)
                    versions = [v for v in affected.get("versions") or [] if isinstance(v, str)][:200]
                    if ranges or versions:
                        entries.append((pkg["name"].lower(), ranges, versions))
                if not entries:
                    continue
                sev = str((record.get("database_specific") or {}).get("severity", "")).upper()
                vulns[record["id"]] = {"aliases": [a for a in record.get("aliases") or [] if isinstance(a, str)][:10],
                                       "summary": str(record.get("summary", ""))[:200],
                                       "severity": SEVERITY.get(sev, "medium")}
                for name, ranges, versions in entries:
                    packages.setdefault(name, []).append({"id": record["id"], "ranges": ranges, "versions": versions})
    write_json(DEST / "osv" / "npm-index.json", {
        "source": {"url": OSV_URL, "last_modified": modified, "sha256": sha, "built_at": now(),
                   "license": "OSV data: CC-BY-4.0 (GitHub Advisory Database and other sources, see osv.dev)"},
        "vulns": vulns, "packages": packages})
    print(f"OSV 색인: 취약점 {len(vulns):,}건 · 패키지 {len(packages):,}개 (제외 {skipped:,}건) → {DEST / 'osv'}",
          flush=True)


def main():
    parser = argparse.ArgumentParser(description="Sentinel 규칙 데이터 설치 (.security-data/rules)")
    parser.add_argument("targets", nargs="*", choices=["semgrep", "osv"])
    parser.add_argument("--include-low", action="store_true", help="Semgrep LOW 신뢰도 규칙도 포함 (오탐 증가)")
    parser.add_argument("--osv-zip", help="미리 내려받은 OSV npm all.zip 경로 (폐쇄망 반입용)")
    args = parser.parse_args()
    for target in args.targets or ["semgrep", "osv"]:
        if target == "semgrep":
            install_semgrep(args.include_low)
        else:
            install_osv(args.osv_zip)


if __name__ == "__main__":
    main()
