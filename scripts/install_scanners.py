"""Install pinned official scanner binaries with release checksum verification."""
import argparse
import hashlib
import io
import json
import os
import pathlib
import platform
import tarfile
import urllib.request

PROJECT = pathlib.Path(__file__).resolve().parent.parent
SPECS = {"gitleaks": ("gitleaks/gitleaks", "8.30.1"), "trivy": ("aquasecurity/trivy", "0.73.0")}


def download(url, limit=160 * 1024 * 1024):
    if not url.startswith("https://"):  # GitHub release URLs only; never file:// or plain http
        raise ValueError(f"https 주소만 내려받습니다: {url}")
    request = urllib.request.Request(url, headers={"User-Agent": "Sentinel-Scanner-Installer"})
    # nosemgrep  # https URL built by this script, never file://
    with urllib.request.urlopen(request, timeout=120) as response:
        data = response.read(limit + 1)
    if len(data) > limit:
        raise ValueError("다운로드 크기 제한을 초과했습니다.")
    return data


def install(name):
    if platform.system() != "Linux":
        raise ValueError("이 설치 도우미는 Linux용입니다. 다른 OS는 공식 설치 방법을 사용하세요.")
    arch = {"aarch64": "arm64", "arm64": "arm64", "x86_64": "x64", "amd64": "x64"}.get(platform.machine().lower())
    if not arch:
        raise ValueError("지원하지 않는 CPU 아키텍처입니다.")
    repo, version = SPECS[name]
    release = json.loads(download(f"https://api.github.com/repos/{repo}/releases/tags/v{version}", 2 * 1024 * 1024))
    asset_name = (f"gitleaks_{version}_linux_{arch}.tar.gz" if name == "gitleaks" else
                  f"trivy_{version}_Linux-{'ARM64' if arch == 'arm64' else '64bit'}.tar.gz")
    assets = {x["name"]: x["browser_download_url"] for x in release["assets"]}
    checksum_name = next((x for x in assets if x.endswith("_checksums.txt")), None)
    if asset_name not in assets or not checksum_name:
        raise ValueError("공식 릴리스에 필요한 바이너리 또는 체크섬 파일이 없습니다.")
    checksums = download(assets[checksum_name], 1024 * 1024).decode()
    expected = next((line.split()[0] for line in checksums.splitlines() if line.split() and line.split()[-1].lstrip("*") == asset_name), None)
    if not expected:
        raise ValueError("해당 바이너리의 체크섬이 없습니다.")
    print(f"{name} {version} 다운로드·SHA-256 검증 중…", flush=True)
    data = download(assets[asset_name])
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError("체크섬 불일치. 설치하지 않습니다.")
    destination = pathlib.Path(os.environ.get("SECURITY_DATA_DIR", PROJECT / ".security-data")) / "bin"
    destination.mkdir(parents=True, exist_ok=True, mode=0o700)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        member = next((m for m in archive.getmembers() if m.name == name and m.isfile()), None)
        if not member or member.size > 250 * 1024 * 1024:
            raise ValueError("정상 실행 파일이 없는 아카이브입니다.")
        with archive.extractfile(member) as source:
            executable = source.read()
    path = destination / name
    path.write_bytes(executable)
    path.chmod(0o700)
    print(f"설치 완료: {path}", flush=True)


def main():
    parser = argparse.ArgumentParser(description="프로젝트 전용 보안 스캐너 설치")
    parser.add_argument("tools", nargs="*", choices=list(SPECS))
    args = parser.parse_args()
    for name in args.tools or SPECS:
        install(name)


if __name__ == "__main__":
    main()
