"""Advisory response tests using synthetic advisories laid out like pdftotext -layout output."""
import atexit
import os
import pathlib
import tempfile
import unittest
from unittest import mock

TEST_ROOT = tempfile.TemporaryDirectory(prefix="sentinel-adv-test-")
atexit.register(TEST_ROOT.cleanup)
os.environ.setdefault("SECURITY_DATA_DIR", str(pathlib.Path(TEST_ROOT.name) / "data"))
os.environ.setdefault("SECURITY_SOURCE_ROOTS", TEST_ROOT.name)

from security_app import advisories as adv
from security_app import advisory_service as svc
from security_app import assets, product_catalog
from security_app.storage import prepare

MULTI = """                      Exampleware·Cisco·Linux·PHP 주요 보안
                      취약점 4건 보안 업데이트 권고

                                                                            [ 2026.11.1 ]

    • 영향받는 제품을 운영하는 기관은 보안 업데이트를 적용

➊ 대상 취약점 요약

       CVE 번호                     영향 제품                       주요 영향           심각도ㆍ평가 기준
    CVE-2026-90001            GibLab CE/EE              원격 코드 실행      Critical, CVSS v3.1 10.0
    CVE-2026-90002          Cisco Secure Firewall      서비스 거부          High, CVSS v3.1 8.6
    CVE-2026-90003                Linux 커널         원격 코드 실행          Critical, CVSS v3.1 9.8
    CVE-2026-90004                 PHP              원격 코드 실행        Critical, CVSS v4.0 9.2

❷ 취약점별 세부 내용 및 조치 방안

  가. CVE-2026-90001

     • 정규표현식 처리 중 오버플로우

                     제품                   영향받는 버전                     패치 버전
              GitLab CE/EE 19.2        19.2.0 이상, 19.2.8 미만           19.2.8 이상
              GitLab CE/EE 19.3        19.3.0 이상, 19.3.5 미만           19.3.5 이상

[보안권고문 2026.11.1]                                                                                       1
                mogef3. xxx.xxx.134.55. ncti-0276737. 2026.11.02 09:24:52. 이*연
  나. CVE-2026-90002

                       제품            영향받는 버전                    패치 버전
                                        9.16 이하               9.16.4.104 이상
                                           9.18                9.18.4.96 이상
                        ASA               9.22                9.22.3.200 이상
                                                               9.24.1.27 이상
                                          9.24
                                                               9.24.10.1 이상
                                         7.0 이하                 7.0.11 이상
                        FTD                 7.2                 7.2.13 이상

  다. CVE-2026-90003

                       제품            영향받는 버전                    패치 버전
                                   4.4 이상 5.10.272 미만          5.10.257 이상
                    Linux Kernel    6.13 이상 6.18.56 미만           6.18.56 이상
                                    6.19 이상 7.2.10 미만           7.2.20 이상

  라. CVE-2026-90004

                    PHP 계열                영향받는 버전                              패치 버전
                        8.2                  8.2.35 미만                          8.2.35 이상
                        8.3                  8.3.36 미만                          8.3.36 이상

❸ 참고사이트

        번호          관련 취약점                                          참고 사이트
         1          CVE-2026-90001   https://docs.example.test/gitlab-19-3-5/
                                     https://vendor.example.test/advisories/
         2          CVE-2026-90002
                                     cisco-sa-example-dos
"""

FIXED_ONLY = """                   Git 저장소 복제 취약점 보안 업데이트 권고
                                                                 [ 2026.11.17 ]
❶ 취약점 요약
      CVE                    영향제품                        주요 영향         심각도ㆍ평가기준
                    Git · 업스트림 수정 버전
 CVE-2026-91000   2.50.2, 2.51.3,                     높음, CVSS v3.1 8.0
                       2.52.1
❷ 취약점 세부 내용 및 조치 방안
 • 조치 방안： Git 2.52.1 또는 사용 중인 계열의 보안 수정 버전 적용
❹ 조치사항
 • 피해가 확인되면 'report@example.test'으로 통보 바랍니다.
            jcsc01. xxx.xxx.133.84. ncti-0294648. 2026.11.17 14:13:58. j**c
"""


# CVE column beside a product column; rows repeat per CVE and the CVE cell is vertically centred.
OPENSSL = """OpenSSL 보안 업데이트 권고
                                                                                [ 2026.12.4 ]
➊ 취약점 내용
        CVE 번호                                  취약점 내용                                심각도ㆍ평가 기준
     CVE-2026-84786     NULL 포인터 역참조                                        CVSS3.1 7.5 (High)
     CVE-2026-35190     Out-of-bounds Read                                       CVSS3.1 5.3 (Medium)
➋ 영향받는 버전 및 패치버전

        CVE 번호              제품명                   영향받는 버전                       패치 버전
                                               1.0.2 이상 1.0.2zs 이하             1.0.2zt 이상
                                               1.1.1 이상 1.1.1zj 이하             1.1.1zk 이상
     CVE-2026-84786                             3.5.0 이상 3.5.9 이하              3.5.10 이상
                           OpenSSL              4.0.0 이상 4.0.3 이하               4.0.4 이상
                                                       4.1.0                    4.1.1 이상
                                                                                3.5.10 이상
                                         TLS 1.3 Suite B 설정 지원 영향 버전
     CVE-2026-35190                                                             4.0.4 이상
                                          (3.5.9 이하 / 4.0.3 이하 / 4.1.0 등)
                                                                                4.1.1 이상
                                               3.5.0 이상 3.5.9 이하                3.5.10 이상
                                               4.0.0 이상 4.0.3 이하                4.0.4 이상
➌ 참고사이트
  • https://openssl-library.org/news/vulnerabilities/
"""


def find(record, key):
    return next(p for p in record["products"] if p["key"] == key)


class ParserTests(unittest.TestCase):
    def setUp(self):
        self.r = adv.parse_advisory(MULTI, "(보안권고) 주요 보안 취약점 5건.pdf")

    def test_header_fields_and_watermark(self):
        self.assertEqual(self.r["date"], "2026-11-01")
        self.assertIn("4건", self.r["title"])
        self.assertEqual(len(self.r["cves"]), 4)
        self.assertEqual(self.r["severity"]["CVE-2026-90002"], "High, CVSS v3.1 8.6")
        self.assertNotIn("ncti", self.r["text"])
        self.assertNotIn("xxx.xxx", self.r["text"])
        self.assertNotIn("[보안권고문", self.r["text"])

    def test_tables(self):
        gitlab = find(self.r, "gitlab")
        self.assertEqual([x["fixed"] for x in gitlab["rows"]], ["19.2.8", "19.3.5"])
        asa, ftd = find(self.r, "cisco-asa"), find(self.r, "cisco-ftd")
        self.assertEqual([x["affected"] for x in asa["rows"]], ["9.16 이하", "9.18", "9.22", "9.24"])
        self.assertEqual(asa["rows"][-1]["fixed"], "9.24.1.27, 9.24.10.1")
        self.assertEqual([x["affected"] for x in ftd["rows"]], ["7.0 이하", "7.2"])
        php = find(self.r, "php")
        self.assertEqual(php["rows"][0], {"label": "PHP 계열", "affected": "8.2.35 미만", "fixed": "8.2.35"})
        self.assertEqual(len(find(self.r, "linux-kernel")["rows"]), 3)

    def test_references_wrap_and_pairing(self):
        urls = {r["url"]: r["cves"] for r in self.r["references"]}
        self.assertEqual(urls["https://vendor.example.test/advisories/cisco-sa-example-dos"], ["CVE-2026-90002"])
        self.assertEqual(urls["https://docs.example.test/gitlab-19-3-5/"], ["CVE-2026-90001"])

    def test_consistency_warnings(self):
        text = " ".join(w["message"] for w in self.r["warnings"])
        self.assertIn("파일명은 5건", text)
        self.assertIn("GibLab", text)
        self.assertIn("5.10.257", text)
        self.assertIn("7.2.10", text)
        self.assertIn("9.24.1.27, 9.24.10.1", text)
        self.assertNotIn("9.18.4.96", text)  # branch rows are not contradictions

    def test_fixed_only_advisory(self):
        r = adv.parse_advisory(FIXED_ONLY, "git.pdf")
        git = find(r, "git")
        self.assertEqual([x["fixed"] for x in git["rows"]], ["2.50.2", "2.51.3", "2.52.1"])
        self.assertTrue(any("통보" in a["text"] for a in r["actions"]))
        self.assertTrue(any("2.52.1" in a["text"] for a in r["actions"]))
        self.assertNotIn("ncti", r["text"])


    def test_cve_column_table_with_letter_versions(self):
        r = adv.parse_advisory(OPENSSL, "openssl.pdf")
        ossl = find(r, "openssl")
        self.assertEqual(len(r["products"]), 1)
        self.assertEqual([x["fixed"] for x in ossl["rows"]], ["1.0.2zt", "1.1.1zk", "3.5.10", "4.0.4", "4.1.1"])
        self.assertEqual({x["label"] for x in ossl["rows"]}, {"OpenSSL"})  # not the "CVE 번호" header
        self.assertFalse(any("오타" in w["message"] for w in r["warnings"]))  # OpenSSL is not OpenSSH


class MatchTests(unittest.TestCase):
    def setUp(self):
        self.r = adv.parse_advisory(MULTI, "x.pdf")
        self.git = adv.parse_advisory(FIXED_ONLY, "git.pdf")

    def check(self, record, key, version, distro=False, source="manual"):
        res = adv.assess(record, [{"id": "a", "key": key, "name": key, "version": version, "source": source,
                                   "location": "test", "distro": distro, "detail": {}}])
        self.assertEqual(len(res), 1)
        return res[0]

    def test_ranges(self):
        self.assertEqual(self.check(self.r, "gitlab", "19.2.7")["status"], "affected")
        self.assertEqual(self.check(self.r, "gitlab", "19.3.5")["status"], "patched")
        self.assertEqual(self.check(self.r, "gitlab", "19.4.0")["status"], "not_affected")
        self.assertEqual(self.check(self.r, "php", "8.3.20")["status"], "affected")
        self.assertEqual(self.check(self.r, "php", "8.3.36")["status"], "patched")
        self.assertEqual(self.check(self.r, "cisco-asa", "9.18.4.10")["status"], "affected")
        self.assertEqual(self.check(self.r, "cisco-asa", "9.18.4.96")["status"], "patched")
        self.assertEqual(self.check(self.r, "cisco-asa", "9.14.1")["status"], "affected")  # "9.16 이하"
        self.assertEqual(self.check(self.r, "cisco-asa", "9.20.1")["status"], "review")  # line not listed
        self.assertEqual(self.check(self.r, "cisco-asa", "9.24.5")["status"], "review")  # two fixed versions

    def test_contradictory_rows_need_review(self):
        res = self.check(self.r, "linux-kernel", "5.10.260")
        self.assertEqual(res["status"], "review")
        self.assertIn("모순", res["reason"])
        self.assertEqual(self.check(self.r, "linux-kernel", "6.17.3")["status"], "affected")

    def test_distro_packages_need_review(self):
        res = self.check(self.r, "linux-kernel", "6.17.0-1029-nvidia", distro=True, source="local")
        self.assertEqual(res["status"], "review")
        self.assertIn("backport", res["reason"])
        self.assertTrue(any("ubuntu.com/security" in s for s in res["plan"]))

    def test_fixed_only_older_line_is_affected(self):
        res = self.check(self.git, "git", "2.43.0")
        self.assertEqual(res["status"], "affected")
        self.assertEqual(res["target"], "2.52.1")
        self.assertEqual(self.check(self.git, "git", "2.51.3")["status"], "patched")
        self.assertEqual(self.check(self.git, "git", "2.51.1")["status"], "affected")
        self.assertEqual(self.check(self.git, "git", "2.60.0")["status"], "not_affected")

    def test_docker_plan(self):
        r = adv.parse_advisory(MULTI, "x.pdf")
        res = adv.assess(r, [{"id": "d", "key": "php", "name": "PHP", "version": "8.2.10", "source": "docker",
                              "location": "c", "distro": False,
                              "detail": {"image": "php:8.2", "container": "web", "compose_dir": "/srv/app",
                                         "compose_service": "web"}}])[0]
        self.assertIn("docker pull php:8.2", res["plan"][0])
        self.assertTrue(any("docker compose up -d --no-deps web" in s for s in res["plan"]))

    def test_versions(self):
        self.assertEqual(adv.upstream_version("1:2.43.0-1ubuntu7.3"), "2.43.0")
        self.assertEqual(adv.upstream_version("16.16-1.pgdg13+1"), "16.16")
        self.assertLess(adv.vcmp("9.9", "9.10"), 0)
        self.assertEqual(adv.vcmp("16.16", "16.16.0"), 0)


    def test_letter_suffix_versions(self):
        self.assertLess(adv.vcmp("1.1.1", "1.1.1zj"), 0)
        self.assertLess(adv.vcmp("1.1.1zj", "1.1.1zk"), 0)
        self.assertLess(adv.vcmp("1.1.1zk", "1.1.2"), 0)
        self.assertLess(adv.vcmp("9.8", "9.8p1"), 0)
        self.assertLess(adv.vcmp("2.0rc1", "2.0"), 0)
        self.assertEqual(adv.upstream_version("1.1.1w-0+deb11u1"), "1.1.1w")
        self.assertEqual(adv.upstream_version("3.0.13-0ubuntu3.6"), "3.0.13")
        r = adv.parse_advisory(OPENSSL, "openssl.pdf")
        self.assertEqual(self.check(r, "openssl", "1.1.1w")["status"], "affected")
        self.assertEqual(self.check(r, "openssl", "1.1.1zk")["status"], "patched")
        self.assertEqual(self.check(r, "openssl", "1.0.2zs")["status"], "affected")
        self.assertEqual(self.check(r, "openssl", "3.5.9")["status"], "affected")
        self.assertEqual(self.check(r, "openssl", "4.1.1")["status"], "patched")

class ServiceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        prepare()

    def test_flow(self):
        record = svc.create({"name": "multi.txt", "text": MULTI})
        with self.assertRaises(ValueError):
            svc.assess(record["id"], collect=False)  # must be confirmed first
        products = record["products"]
        gitlab = next(p for p in products if p["key"] == "gitlab")
        gitlab["rows"].append({"label": "GitLab 19.4", "affected": "19.4.0 이상, 19.4.2 미만", "fixed": "19.4.2"})
        record = svc.update(record["id"], {"products": products, "confirmed": True})
        self.assertTrue(record["confirmed"])
        assets.add_manual([{"name": "개발 GitLab", "key": "gitlab", "version": "19.4.1", "location": "10.0.0.20"}])
        record = svc.assess(record["id"], collect=False)
        res = next(r for r in record["assessment"]["results"] if r["asset"] == "개발 GitLab")
        self.assertEqual(res["status"], "affected")
        key = adv.result_key(res)
        with self.assertRaises(ValueError):
            svc.set_status(record["id"], {"key": key, "status": "exception", "note": ""})
        record = svc.set_status(record["id"], {"key": key, "status": "done", "note": "19.4.2 적용"})
        self.assertEqual(record["assessment"]["summary"]["done"], 1)
        # Patch the asset and re-assess: the item is verified automatically.
        data = assets.load()
        for a in data["assets"]:
            if a["name"] == "개발 GitLab":
                a["version"] = "19.4.2"
        assets.save(data)
        record = svc.assess(record["id"], collect=False)
        self.assertEqual(record["statuses"][key]["status"], "verified")
        csv_text = svc.report_csv(record["id"]).decode("utf-8-sig")
        self.assertIn("개발 GitLab", csv_text)
        self.assertIn("재판정으로 확인", csv_text)
        self.assertTrue(any(a["id"] == record["id"] for a in svc.list_all()))
        svc.delete(record["id"])
        with self.assertRaises(KeyError):
            svc.load(record["id"])

    def test_duplicates_and_merge(self):
        first = svc.create({"name": "multi.txt", "text": MULTI})
        again = svc.create({"name": "multi-copy.txt", "text": MULTI.replace("\n", "\n  ")})  # same text, other spacing
        self.assertTrue(again["duplicate"])
        self.assertEqual(again["id"], first["id"])
        # Records created before fingerprints existed: copies with new ids and no fingerprint field.
        copies = []
        for i in range(2):
            rec = svc.load(first["id"])
            rec.pop("fingerprint", None)
            rec.update(id=f"{i + 1:024x}", created_at=f"2026-01-0{i + 1}T00:00:00+00:00")
            copies.append(svc.save(rec)["id"])
        svc.update(first["id"], {"confirmed": True})
        assets.add_manual([{"name": "중복 GitLab", "key": "gitlab", "version": "1.0.0", "location": "10.0.0.30"}])
        svc.assess(first["id"], collect=False)
        rec = svc.load(copies[0])
        rec["statuses"] = {"x|gitlab": {"status": "done", "note": "옛 기록", "updated_at": "2026-01-02T00:00:00+00:00"}}
        rec["actions"] = [dict(a, done=True) for a in rec.get("actions", [])]
        svc.save(rec)
        group = next(g for g in svc.duplicate_groups() if first["id"] in [m["id"] for m in g["members"]])
        self.assertEqual(len(group["members"]), 3)
        self.assertEqual(group["keep"], copies[0])  # most manual action records wins
        self.assertEqual(next(r for r in svc.list_all() if r["id"] == first["id"])["duplicates"], 2)
        self.assertEqual(len(svc.detail(first["id"])["duplicates"]), 2)
        with self.assertRaises(ValueError):
            svc.merge(first["id"], [first["id"]])
        kept = svc.merge(first["id"], copies, actor="admin")
        self.assertEqual(kept["statuses"]["x|gitlab"]["note"], "옛 기록")
        self.assertTrue(all(a["done"] for a in kept.get("actions", [])))
        self.assertEqual(len(kept["merged"]), 2)
        for c in copies:
            with self.assertRaises(KeyError):
                svc.load(c)
            self.assertTrue((svc.MERGED_DIR / (c + ".json")).exists())
        self.assertFalse(any(first["id"] in [m["id"] for m in g["members"]] for g in svc.duplicate_groups()))
        # A revision (different text, same date and CVEs) is only flagged as similar.
        revised = svc.create({"name": "rev.txt", "text": MULTI + "\n[개정] 패치 버전 정정\n"})
        self.assertNotIn("duplicate", revised)
        self.assertEqual([r["id"] for r in svc.detail(revised["id"])["similar"]], [first["id"]])
        with self.assertRaises(ValueError):
            svc.merge(first["id"], [revised["id"]])
        svc.delete(revised["id"]); svc.delete(first["id"])

    def test_validation(self):
        with self.assertRaises(KeyError):
            svc.load("../../etc/passwd")
        with self.assertRaises(ValueError):
            svc.create({"name": "x.bin", "data": "AAEC"})
        with self.assertRaises(ValueError):
            svc.clean_products([{"key": "x;rm", "rows": []}])
        with self.assertRaises(ValueError):
            svc.clean_products([{"key": "php", "cves": ["not-a-cve"], "rows": []}])
        with self.assertRaises(ValueError):
            assets.add_manual([{"key": "php", "version": "", "name": "x"}])

    def test_csv_import(self):
        data = assets.import_csv("이름,제품,버전,위치\n본부 방화벽,Cisco ASA,9.20.4.10,전산실\n개발 GitLab,GitLab,19.3.2,10.0.0.20\n")
        names = {a["name"]: a["key"] for a in data["assets"]}
        self.assertEqual(names["본부 방화벽"], "cisco-asa")
        self.assertEqual(names["개발 GitLab"], "gitlab")


DPKG_LIST = """# host: web01
# kernel: 5.15.0-126-generic
# os: Ubuntu 22.04.5 LTS
# manager: dpkg
adduser\t3.118ubuntu5\tii 
libssl3:amd64\t3.0.2-0ubuntu1.18\tii 
openssl\t3.0.2-0ubuntu1.18\tii 
nginx\t1.18.0-6ubuntu14.5\trc 
git\t1:2.34.1-1ubuntu1.11\tii 
"""
DPKG_L = """Desired=Unknown/Install/Remove/Purge/Hold
| Status=Not/Inst/Conf-files/Unpacked/halF-conf/Half-inst/trig-aWait/Trig-pend
||/ Name           Version            Architecture Description
+++-==============-==================-============-=================================
ii  openssl        3.5.4-1            amd64        Secure Sockets Layer toolkit
rc  nginx-core     1.22.1-9           amd64        nginx web/proxy server
"""
RPM_QA = """openssl-libs-3.5.1-3.el9.x86_64
openssl-3.5.1-3.el9.x86_64
httpd-2.4.62-1.el9.x86_64
bash-5.1.8-9.el9.x86_64
"""

WINDOWS = ("\ufeff# host: WIN-APP01\n# os: Microsoft Windows Server 2022 Standard 10.0.20348\n# manager: windows\n"
           "app\tGit\t2.44.0\tThe Git Development Community\n"
           "app\tPython 3.12.1 (64-bit)\t3.12.1150.0\tPython Software Foundation\n"
           "app\tPython 3.12.1 Core Interpreter (64-bit)\t3.12.1150.0\tPython Software Foundation\n"
           "app\tPostgreSQL 16 \t16.2-1\tPostgreSQL Global Development Group\n"
           "app\tApache Tomcat 9.0 Tomcat9 (remove only)\t9.0.85\tThe Apache Software Foundation\n"
           "app\tGitHub Desktop\t3.3.0\tGitHub, Inc.\n"
           "app\tMicrosoft Edge\t120.0\tMicrosoft\n"
           "dll\tC:\\Program Files\\Acme Viewer\\bin\\libssl-3-x64.dll\t3.5.2\n"
           "dll\tC:\\Program Files\\Acme Viewer\\bin\\libcrypto-3-x64.dll\t3.5.2\n"
           "dll\tC:\\Program Files (x86)\\Old Tool\\ssleay32.dll\t1.0.2.26\n"
           "dll\tC:\\Program Files\\Foo\\libsslhelper.dll\t1.0\n"
           "ssh\tOpenSSH_for_Windows_9.5p1, LibreSSL 3.8.2\tC:\\Windows\\System32\\OpenSSH\\ssh.exe\tRunning\n"
           "dll\tC:\\Program Files\\AhnLab\\Safe\\libssl-1_1-x64.dll\t3.1.102\t3.1.102.7\n"
           "dll\tC:\\Program Files\\Geni\\libssl-1_1.dll\t3.0.0.1\t1.1.1.20\n"
           "# skipped: 3 folders (access denied)\n"
           "garbage line\n")

NVIDIA = (pathlib.Path(__file__).with_name("nvidia_advisory.txt")).read_text(encoding="utf-8")


def gpu_asset(key, version, name="", host=""):
    return {"id": f"{key}-{version}-{name}", "key": key, "version": version, "name": "GPU", "location": name or "-",
            "source": "import" if host else "local", "detail": {"gpu": name, "gpu_line": adv.gpu_line(name), "host": host}}


class NvidiaTests(unittest.TestCase):
    def test_parse_sections_branches_and_labels(self):
        r = adv.parse_advisory(NVIDIA, "nvidia.pdf")
        self.assertNotIn("홍길동", r["text"])  # downloader stamp removed
        self.assertNotIn("ncti-", r["text"])
        self.assertEqual([p["key"] for p in r["products"]], ["nvidia-driver-linux", "nvidia-driver-windows", "nvidia-vgpu"])
        linux, windows, _ = r["products"]
        self.assertEqual(len(linux["cves"]), 3)
        self.assertEqual(windows["cves"], ["CVE-2026-47500"])
        self.assertEqual(linux["rows"][0], {"label": "GeForce, RTX/Quadro/NVS, Tesla",
                                            "affected": "580 이상 580.178.04 미만", "fixed": "580.178.04"})
        self.assertEqual([(x["label"], x["fixed"]) for x in windows["rows"]][3:6],
                         [("RTX/Quadro/NVS", "582.78"), ("Tesla", "596.86"), ("RTX/Quadro/NVS, Tesla", "596.86")])
        self.assertEqual(r["warnings"], [])
        self.assertTrue(r["references"][0]["url"].endswith("searchCnd&searchWrd"))  # wrapped URL joined

    def test_version_cells(self):
        self.assertEqual(adv.version_cell("R580 580.178.04 미만"), "580 이상 580.178.04 미만")
        self.assertEqual(adv.version_cell("19.5 (580.159.03) 이하"), "580.159.03 이하")
        self.assertEqual(adv.version_cell("19.6 (580.178.04)"), "580.178.04")
        self.assertEqual(adv.version_cell("3.5.0 이상 3.5.9 이하"), "3.5.0 이상 3.5.9 이하")
        self.assertEqual((adv.gpu_line("NVIDIA GeForce RTX 4090"), adv.gpu_line("NVIDIA RTX A6000"),
                          adv.gpu_line("NVIDIA A100-SXM4-80GB"), adv.gpu_line("NVIDIA GB10")), ("geforce", "rtx", "tesla", "tesla"))

    def test_assess(self):
        r = adv.parse_advisory(NVIDIA, "nvidia.pdf")
        cases = [gpu_asset("nvidia-driver-linux", "580.173.02", "NVIDIA GB10"),
                 gpu_asset("nvidia-driver-linux", "580.178.04"), gpu_asset("nvidia-driver-linux", "590.10"),
                 gpu_asset("nvidia-driver-windows", "581.15", "NVIDIA GeForce RTX 4090", host="win1"),
                 gpu_asset("nvidia-driver-windows", "583.10", "NVIDIA GeForce RTX 4090"),
                 gpu_asset("nvidia-driver-windows", "583.10", "NVIDIA A100"),
                 gpu_asset("nvidia-driver-windows", "583.10"),
                 gpu_asset("nvidia-driver-windows", "597.00", "NVIDIA RTX A6000")]
        got = {(x["asset_id"]): x for x in adv.assess(r, cases)}
        status = {k: v["status"] for k, v in got.items()}
        self.assertEqual(status["nvidia-driver-linux-580.173.02-NVIDIA GB10"], "affected")
        self.assertEqual(status["nvidia-driver-linux-580.178.04-"], "patched")
        self.assertEqual(status["nvidia-driver-linux-590.10-"], "review")  # branch not in the table
        self.assertEqual(status["nvidia-driver-windows-581.15-NVIDIA GeForce RTX 4090"], "affected")
        self.assertEqual(status["nvidia-driver-windows-583.10-NVIDIA GeForce RTX 4090"], "patched")
        self.assertEqual(status["nvidia-driver-windows-583.10-NVIDIA A100"], "affected")  # Tesla R580 fix is 596.86
        unknown = got["nvidia-driver-windows-583.10-"]
        self.assertEqual((unknown["status"], unknown["target"]), ("review", "582.78, 596.86"))
        self.assertEqual(status["nvidia-driver-windows-597.00-NVIDIA RTX A6000"], "patched")
        self.assertEqual(status["review-only-nvidia-vgpu"], "review")
        plan = got["nvidia-driver-windows-581.15-NVIDIA GeForce RTX 4090"]["plan"]
        self.assertTrue(plan[0].startswith("[win1] NVIDIA 드라이버") and "582.78" in plan[0])
        self.assertTrue(any("재부팅" in s for s in got["nvidia-driver-linux-580.173.02-NVIDIA GB10"]["plan"]))

    def test_confirm_requires_products(self):
        record = svc.create({"name": "empty.txt", "text": "제목\n[ 2026.12.08 ]\n본문만 있는 권고문입니다. CVE-2026-1 영향 없음 설명"})
        with self.assertRaises(ValueError):
            svc.update(record["id"], {"confirmed": True})
        svc.delete(record["id"])


class InventoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        prepare()

    def test_parse_formats(self):
        info = assets.parse_inventory(DPKG_LIST)
        self.assertEqual((info["host"], info["kernel"], info["manager"]), ("web01", "5.15.0-126-generic", "dpkg"))
        self.assertIn(("libssl3", "3.0.2-0ubuntu1.18", ""), info["packages"])
        self.assertEqual(info["not_installed"], 1)  # nginx "rc" = removed, config files only
        info = assets.parse_inventory(DPKG_L)
        self.assertEqual(info["packages"], [("openssl", "3.5.4-1", "dpkg")])
        info = assets.parse_inventory(RPM_QA)
        self.assertIn(("openssl-libs", "3.5.1-3.el9", "rpm"), info["packages"])
        self.assertEqual(info["manager"], "rpm")

    def test_import_replace_and_delete(self):
        data = assets.import_inventory(DPKG_LIST, "", "packages-web01.txt")
        mine = [a for a in data["assets"] if (a.get("detail") or {}).get("host") == "web01"]
        self.assertEqual({a["key"] for a in mine}, {"openssl", "git", "linux-kernel"})
        self.assertTrue(all(a["distro"] and a["source"] == "import" for a in mine))
        self.assertFalse(any(a["key"] == "nginx" for a in mine))
        ids = {a["id"] for a in mine}
        summary = next(x for x in data["imports"] if x["host"] == "web01")
        self.assertEqual((summary["packages"], summary["matched"]), (4, 3))
        # Upload again: replaced, not duplicated, and ids are stable for action statuses.
        data = assets.import_inventory(DPKG_LIST.replace("1.18", "1.19"), "web01", on_conflict="replace")
        mine = [a for a in data["assets"] if (a.get("detail") or {}).get("host") == "web01"]
        self.assertEqual({a["id"] for a in mine}, ids)
        self.assertEqual(next(a for a in mine if a["key"] == "openssl")["version"], "3.0.2-0ubuntu1.19")
        self.assertEqual(sum(1 for x in data["imports"] if x["host"] == "web01"), 1)
        data = assets.delete_import("web01")
        self.assertFalse(any((a.get("detail") or {}).get("host") == "web01" for a in data["assets"]))
        with self.assertRaises(ValueError):
            assets.delete_import("web01")

    def test_windows_inventory(self):
        self.assertEqual(assets.windows_version("1.1.1.23", openssl=True), "1.1.1w")
        self.assertEqual(assets.windows_version("3.0.13.0", openssl=True), "3.0.13")
        self.assertEqual(assets.windows_version("16.2-1"), "16.2")
        data = assets.import_inventory(WINDOWS, "", "packages-WIN-APP01.txt", on_conflict="replace")
        mine = {(a["key"], a["version"]): a for a in data["assets"] if (a.get("detail") or {}).get("host") == "WIN-APP01"}
        self.assertEqual(set(mine), {("git", "2.44.0"), ("python", "3.12.1"), ("postgresql", "16.2"), ("tomcat", "9.0.85"),
                                     ("openssl", "3.5.2"), ("openssl", "1.0.2z"), ("openssl", "1.1.1t"),
                                     ("openssh", "9.5p1")})
        self.assertEqual(assets.dll_series("libssl-1_1-x64.dll"), ("1.1",))
        self.assertEqual(assets.dll_version("libcrypto-3-x64.dll", ["3.5.2", ""]), "3.5.2")
        dll = mine[("openssl", "3.5.2")]
        self.assertEqual((dll["detail"]["program"], dll["distro"]), ("Acme Viewer", False))
        self.assertIn("Acme Viewer에 포함된 OpenSSL", dll["location"])
        self.assertEqual(mine[("openssl", "1.0.2z")]["detail"]["program"], "Old Tool")
        ssh = mine[("openssh", "9.5p1")]
        self.assertTrue(ssh["detail"]["inbox"] and ssh["distro"])
        summary = next(x for x in data["imports"] if x["host"] == "WIN-APP01")
        self.assertEqual((summary["manager"], summary["matched"], summary["ignored"]), ("windows", 8, 1))
        self.assertEqual(summary["unverified"], ["AhnLab (libssl-1_1-x64.dll 3.1.102 / 3.1.102.7)"])
        self.assertIn("Windows Server 2022", summary["os"])
        ids = {a["id"] for a in mine.values()}
        again = assets.import_inventory(WINDOWS, "WIN-APP01", on_conflict="replace")
        self.assertEqual({a["id"] for a in again["assets"] if (a.get("detail") or {}).get("host") == "WIN-APP01"}, ids)

        r = adv.parse_advisory(OPENSSL, "openssl.pdf")
        results = {x["version"]: x for x in adv.assess(r, assets.load()["assets"]) if x["location"].startswith("WIN-APP01")}
        bundled = results["3.5.2"]
        self.assertEqual(bundled["status"], "affected")
        self.assertTrue(any("Acme Viewer" in s and "3.5.10" in s for s in bundled["plan"]))
        self.assertTrue(any("VersionInfo.ProductVersion" in s for s in bundled["plan"]))
        self.assertFalse(any("apt-get" in s or "dnf" in s for s in bundled["plan"]))
        self.assertEqual(results["1.0.2z"]["status"], "affected")  # FileVersion 1.0.2.26 = 1.0.2z, below 1.0.2zt
        assets.delete_import("WIN-APP01")

    def test_posture_per_system(self):
        assets.import_inventory(WINDOWS, "WIN-POS")
        record = svc.create({"name": "openssl.txt", "text": OPENSSL})
        record = svc.update(record["id"], {"confirmed": True})
        svc.assess(record["id"], collect=False)
        view = svc.posture()
        self.assertIn("WIN-POS", [s["host"] for s in view["systems"]])
        cell = view["cells"][record["id"]]["WIN-POS"]
        self.assertEqual(cell["state"], "open")
        self.assertTrue(cell["items"] and all(i["location"].startswith("WIN-POS") for i in cell["items"]))
        self.assertEqual(cell["open"], sum(1 for i in cell["items"] if i["status"] in ("affected", "review")))
        for item in cell["items"]:
            if item["status"] in ("affected", "review"):
                svc.set_status(record["id"], {"key": item["key"], "status": "exception", "note": "미운영"})
        self.assertEqual(svc.posture()["cells"][record["id"]]["WIN-POS"]["state"], "done")
        with mock.patch.object(assets, "now", return_value="9999-01-01T00:00:00+00:00"):
            assets.import_inventory(WINDOWS, "WIN-POS", on_conflict="replace")  # list re-imported after the assessment
        self.assertEqual(svc.posture()["cells"][record["id"]]["WIN-POS"]["state"], "stale")
        self.assertEqual(svc.cell_state([], "2026-01-01", "2025-01-01")["state"], "none")
        svc.delete(record["id"])
        assets.delete_import("WIN-POS")

    def test_chat_context(self):
        from security_app import llm, llm_log
        assets.import_inventory(WINDOWS, "WIN-CHAT")
        record = svc.create({"name": "openssl.txt", "text": OPENSSL})
        record = svc.update(record["id"], {"confirmed": True})
        svc.assess(record["id"], collect=False)
        item = next(i for i in svc.posture()["cells"][record["id"]]["WIN-CHAT"]["items"] if i["status"] == "affected")
        svc.set_status(record["id"], {"key": item["key"], "status": "in_progress", "note": "점검 창 예약"})
        context = svc.chat_context(record["id"])
        rows = context["판정"]["결과"]
        self.assertEqual(rows[0]["판정"], "해당")  # affected first
        self.assertIn("점검 창 예약", [r["메모"] for r in rows])
        self.assertIn("조치 중", [r["조치 상태"] for r in rows])
        whole = svc.posture_context()
        self.assertIn("WIN-CHAT", [s["시스템"] for s in whole["보유 시스템"]])
        self.assertNotIn("질문 대상", whole)
        self.assertTrue(any(i["시스템"] == "WIN-CHAT" for i in whole["남은 조치 항목"]))
        focus = svc.posture_context("WIN-CHAT", record["id"])["질문 대상"]
        self.assertTrue(focus["항목"] and all(i["시스템"] == "WIN-CHAT" for i in focus["항목"]))
        for bad in (("NO-SUCH-HOST", None), (None, "0" * 24)):
            with self.assertRaises(KeyError):
                svc.posture_context(*bad)

        settings = {"llm_enabled": True, "model": "fixture", "max_tokens": 2048, "api_key": "key-for-chat-test"}
        question = {"messages": [{"role": "user", "content": "무엇부터 조치할까요? key-for-chat-test"}]}
        with mock.patch.object(llm, "send", return_value="WIN-CHAT부터 조치하세요.") as send:
            answer = llm.context_chat(settings, "현황", whole, question, trace=None)
        self.assertEqual(answer["answer"], "WIN-CHAT부터 조치하세요.")
        sent = send.call_args.args[1]
        self.assertIn("WIN-CHAT", sent[0]["content"])
        self.assertNotIn("key-for-chat-test", str(sent))
        with self.assertRaises(ValueError):
            llm.context_chat({**settings, "llm_enabled": False}, "현황", whole, question, trace=None)
        with self.assertRaises(ValueError):
            llm.context_chat(settings, "현황", whole, {"messages": [{"role": "assistant", "content": "x"}]}, trace=None)
        self.assertTrue(str(llm_log.path("adv-" + record["id"])).endswith(".json"))
        self.assertTrue(str(llm_log.path("posture")).endswith("posture.json"))
        with self.assertRaises(ValueError):
            llm_log.path("adv-../x")
        svc.delete(record["id"])
        assets.delete_import("WIN-CHAT")

    def test_nvidia_inventory(self):
        self.assertEqual(assets.nvidia_windows_version("32.0.15.8278"), "582.78")
        self.assertEqual(assets.nvidia_windows_version("31.0.15.5222"), "552.22")
        linux = ("# host: gpu01\n# manager: dpkg\n# gpu: NVIDIA H100 80GB HBM3, 580.173.02\n"
                 "nvidia-driver-580-open\t580.173.02-0ubuntu0.24.04.1\tii \n"
                 "libnvidia-compute-580\t580.173.02-0ubuntu0.24.04.1\tii \n")
        data = assets.import_inventory(linux, "")
        gpu = [a for a in data["assets"] if a["key"] == "nvidia-driver-linux" and a["detail"].get("host") == "gpu01"]
        self.assertEqual(len(gpu), 1)
        self.assertEqual((gpu[0]["version"], gpu[0]["distro"], gpu[0]["detail"]["package"], gpu[0]["detail"]["gpu_line"]),
                         ("580.173.02", False, "nvidia-driver-580-open", "tesla"))
        data = assets.import_inventory(linux.replace("# gpu: NVIDIA H100 80GB HBM3, 580.173.02\n", ""), "gpu02")
        gpu = [a for a in data["assets"] if a["key"] == "nvidia-driver-linux" and a["detail"].get("host") == "gpu02"]
        self.assertEqual([(a["version"], a["detail"]["via"]) for a in gpu], [("580.173.02", "package")])
        win = WINDOWS + "gpu\tNVIDIA GeForce RTX 4090\t32.0.15.8278\ngpu\tMicrosoft Basic Display Adapter\t10.0.1.0\n"
        data = assets.import_inventory(win, "WIN-GPU")
        gpu = [a for a in data["assets"] if a["key"] == "nvidia-driver-windows" and a["detail"].get("host") == "WIN-GPU"]
        self.assertEqual([(a["version"], a["detail"]["gpu_line"]) for a in gpu], [("582.78", "geforce")])
        for host in ("gpu01", "gpu02", "WIN-GPU"):
            assets.delete_import(host)

    def test_local_nvidia_prefers_loaded_module(self):
        import tempfile as tf
        with tf.TemporaryDirectory() as td:
            proc = pathlib.Path(td) / "version"
            proc.write_text("NVRM version: NVIDIA UNIX Open Kernel Module for aarch64  580.173.02  Release Build  (x)\n")
            self.assertEqual(assets.loaded_nvidia_version(proc), "580.173.02")
            packages = "nvidia-driver-580-open\t580.196.07-0ubuntu0.24.04.1\tii \n"
            found, notes = [], []
            with mock.patch.object(assets, "run", return_value=None):  # nvidia-smi: version mismatch
                assets.collect_nvidia(found, packages, "dpkg", notes, proc)
        self.assertEqual([(a["version"], a["detail"]["via"], a["detail"]["installed"]) for a in found],
                         [("580.173.02", "kernel-module", "580.196.07")])
        self.assertIn("재부팅", notes[0])

    def test_import_validation(self):
        with self.assertRaises(ValueError):
            assets.import_inventory("openssl\t3.0.2\n", "")  # no host
        with self.assertRaises(ValueError):
            assets.import_inventory("hello world\n", "x")  # nothing recognised
        with self.assertRaises(ValueError):
            assets.import_inventory(DPKG_LIST, "bad\x01host")

    def test_imported_rpm_server_is_assessed(self):
        assets.import_inventory(RPM_QA, "db01")
        r = adv.parse_advisory(OPENSSL, "openssl.pdf")
        results = [x for x in adv.assess(r, assets.load()["assets"]) if x["location"].startswith("db01")]
        self.assertEqual(len(results), 1)  # openssl and openssl-libs share a version
        res = results[0]
        self.assertEqual(res["status"], "review")  # 3.5.1 is in range, but RHEL may have backported the fix
        self.assertIn("backport", res["reason"])
        self.assertTrue(any("access.redhat.com" in s for s in res["plan"]))
        self.assertTrue(any(s.startswith("[db01]") and "dnf update" in s for s in res["plan"]))
        assets.collect()  # local collection must keep imported servers
        self.assertTrue(any(a["location"].startswith("db01") for a in assets.load()["assets"]))
        assets.delete_import("db01")


if __name__ == "__main__":
    unittest.main()


ZABBIX = """                      Zabbix Agent 보안 업데이트 권고

                                                                            [ 2026.12.10 ]

➊ 대상 취약점 요약

       CVE 번호                     영향 제품                       주요 영향           심각도ㆍ평가 기준
    CVE-2026-91001            Zabbix Agent              원격 코드 실행      High, CVSS v3.1 8.8

❷ 취약점별 세부 내용 및 조치 방안

  가. CVE-2026-91001

                     제품                   영향받는 버전                     패치 버전
                Zabbix Agent           7.0.0 이상, 7.0.10 미만                 7.0.10
"""
ZABBIX_HOSTS = """# host: mon01
# manager: dpkg
zabbix-agent2\t1:7.0.5-1+ubuntu24.04\tii
zabbix-agent2-plugin-postgresql\t1:7.0.5-1+ubuntu24.04\tii
adduser\t3.137ubuntu1\tii
"""


class NameSearchTests(unittest.TestCase):
    """Products outside KNOWN_PRODUCTS are looked up by name in the stored full installation lists."""
    @classmethod
    def setUpClass(cls):
        prepare()

    def test_search_names(self):
        self.assertEqual(adv.default_search("Apache Log4j 2.x"), "Log4j")
        self.assertEqual(adv.search_terms({"label": "Zabbix Agent (Linux)"}), ["zabbixagent"])
        self.assertEqual(adv.search_terms({"label": "무시", "search": "log4j, zabbix-agent"}), ["log4j", "zabbixagent"])
        self.assertEqual(adv.search_terms({"label": "", "search": "ab"}), [])  # too short to search
        self.assertEqual(adv.name_match(["zabbixagent"], "zabbix-agent2"), "exact")
        self.assertEqual(adv.name_match(["log4j"], "liblog4j2"), "exact")
        self.assertEqual(adv.name_match(["log4j"], "liblog4j2-java"), "partial")
        self.assertEqual(adv.name_match(["redis"], "nginx"), "")

    def test_assess_by_name(self):
        product = {"key": "", "label": "Zabbix Agent", "search": "Zabbix Agent", "cves": ["CVE-2026-91001"],
                   "rows": [{"label": "", "affected": "7.0.0 이상, 7.0.10 미만", "fixed": "7.0.10"}]}
        packages = [{"host": "mon01", "local": False, "manager": "dpkg",
                     "items": [["zabbix-agent2", "1:7.0.5", "dpkg"], ["zabbix-agent2-plugin-postgresql", "1:7.0.5", "dpkg"]]},
                    {"host": "WIN-MON", "local": False, "manager": "windows",
                     "items": [["Zabbix Agent 2 (64-bit)", "7.0.12", "windows"]]},
                    {"host": "", "local": True, "manager": "dpkg", "items": [["zabbix-agent", "7.0.1-1ubuntu1", "dpkg"]]}]
        manual = [{"id": "manual-1", "key": "zabbix-agent", "name": "모니터링 에이전트", "version": "6.0.1", "source": "manual",
                   "location": "망분리 구간", "distro": False, "detail": {}}]
        results = {r["location"]: r for r in adv.assess({"products": [product], "references": []}, manual, packages)}
        exact = results["mon01 · 패키지 zabbix-agent2"]
        self.assertEqual((exact["status"], exact["target"], exact["match"]), ("affected", "7.0.10", "exact"))
        self.assertTrue(exact["reason"].startswith("[이름 일치: zabbix-agent2]"))
        self.assertTrue(any("mon01" in step and "zabbix-agent2" in step for step in exact["plan"]))
        plugin = results["mon01 · 패키지 zabbix-agent2-plugin-postgresql"]
        self.assertEqual(plugin["status"], "review")  # partial name: version alone does not decide
        self.assertIn("버전 기준으로는 '해당'", plugin["reason"])
        windows = results["WIN-MON · 프로그램 Zabbix Agent 2 (64-bit)"]
        self.assertEqual(windows["status"], "review")  # name only partly matches the display name
        local = results["이 서버 · 패키지 zabbix-agent"]
        self.assertEqual(local["status"], "review")  # distro build: backports are possible
        older = results["망분리 구간"]  # manual asset registered under a free product name; 6.0.1 predates every listed line
        self.assertEqual(older["status"], "affected")
        self.assertIn("이전 계열", older["reason"])
        self.assertTrue(all(r["product"] == "name:zabbixagent" for r in results.values()))
        # Nothing installed: one explicit "확인 필요" row, never a silent "해당 0건".
        missing = adv.assess({"products": [{**product, "search": "log4j"}], "references": []}, [], packages)
        self.assertEqual(len(missing), 1)
        self.assertEqual((missing[0]["status"], missing[0]["location"]), ("review", "설치 정보에서 찾지 못함"))
        self.assertIn("서버 3대", missing[0]["reason"])
        self.assertIn("저장된 서버가 없습니다", adv.assess({"products": [{**product, "search": "log4j"}], "references": []}, [], [])[0]["reason"])
        many = [{"host": "h", "local": False, "manager": "dpkg",
                 "items": [[f"zabbix-agent-x{i}", "7.0.1", "dpkg"] for i in range(adv.MAX_NAME_MATCHES + 5)]}]
        results = adv.assess({"products": [product], "references": []}, [], many)
        self.assertEqual(len(results), adv.MAX_NAME_MATCHES + 1)
        self.assertTrue(any("일치 305개" in r["location"] for r in results))

    def test_flow_with_full_lists(self):
        data = assets.import_inventory(ZABBIX_HOSTS, "", "packages-mon01.txt")
        self.assertFalse(any((a.get("detail") or {}).get("host") == "mon01" for a in data["assets"]))  # no rules for it
        stored = next(p for p in assets.load_packages() if p["host"] == "mon01")
        self.assertEqual(len(stored["items"]), 3)
        record = svc.create({"name": "zabbix.txt", "text": ZABBIX})
        product = record["products"][0]
        self.assertEqual((product["key"], product["search"]), ("", "Zabbix Agent"))
        self.assertTrue(any("이름 'Zabbix Agent'" in w["message"] for w in record["warnings"]))
        record = svc.update(record["id"], {"confirmed": True})  # judgeable by name, not blocked
        record = svc.assess(record["id"], collect=False)
        hit = next(r for r in record["assessment"]["results"] if r["location"] == "mon01 · 패키지 zabbix-agent2")
        self.assertEqual(hit["status"], "review")  # +ubuntu build: distro backports possible
        posture = svc.posture()
        row = next(a for a in posture["advisories"] if a["id"] == record["id"])
        self.assertEqual(row["products"], ["Zabbix Agent"])
        # The search name is editable and kept; a better name finds nothing → explicit review row.
        products = [{**product, "search": "zabbix-server"}]
        record = svc.update(record["id"], {"products": products, "confirmed": True})
        self.assertEqual(record["products"][0]["search"], "zabbix-server")
        record = svc.assess(record["id"], collect=False)
        self.assertEqual([r["location"] for r in record["assessment"]["results"]], ["설치 정보에서 찾지 못함"])
        self.assertTrue(any(r["location"] == "설치 정보에서 찾지 못함" for r in posture_common(record["id"])))
        with self.assertRaises(ValueError):
            svc.update(record["id"], {"products": [{**product, "search": "bad\x01"}]})
        svc.delete(record["id"])
        assets.delete_import("mon01")
        self.assertFalse(any(p["host"] == "mon01" for p in assets.load_packages()))

    def test_local_collect_stores_full_list(self):
        listing = "zabbix-agent\t1:7.0.1-1\tii \nadduser\t3.137\tii \nold\t1.0\trc \n"
        with mock.patch.object(assets, "run", side_effect=lambda cmd: listing if cmd[0] == "dpkg-query" else None):
            assets.collect_packages([], [])
        local = next(p for p in assets.load_packages() if p["local"])
        self.assertEqual([i[0] for i in local["items"]], ["zabbix-agent", "adduser"])

    def test_inventory_size_limit(self):
        self.assertEqual(assets.MAX_INVENTORY_BYTES, 100 * 1024 * 1024)
        with mock.patch.object(assets, "MAX_INVENTORY_BYTES", 10):
            with self.assertRaisesRegex(ValueError, "최대"):
                assets.import_inventory(ZABBIX_HOSTS, "mon01")


def posture_common(identifier):
    return next(a for a in svc.posture()["advisories"] if a["id"] == identifier)["common"]


class CatalogTests(unittest.TestCase):
    """Administrator-added products: recognized in advisories and derived from stored lists without re-upload."""
    @classmethod
    def setUpClass(cls):
        prepare()

    def tearDown(self):
        for p in product_catalog.read():
            product_catalog.delete(p["key"])
        assets.apply_custom()
        for host in ("mon01", "WIN-MON"):
            try:
                assets.delete_import(host)
            except ValueError:
                pass

    def test_validation(self):
        with self.assertRaisesRegex(ValueError, "기본 제품 'OpenSSL'"):
            product_catalog.save({"name": "OpenSSL FIPS", "aliases": ["OpenSSL FIPS"]})
        with self.assertRaisesRegex(ValueError, "너무 넓습니다"):
            product_catalog.save({"name": "Foo", "aliases": ["Foo Agent"], "dpkg": ["*a*"]})
        with self.assertRaisesRegex(ValueError, "쓸 수 없습니다"):
            product_catalog.save({"name": "Foo", "aliases": ["Foo Agent"], "dpkg": ["foo;rm"]})
        with self.assertRaisesRegex(ValueError, "하나 이상"):
            product_catalog.save({"name": "Foo", "aliases": []})
        with self.assertRaisesRegex(ValueError, "수정할 수 없습니다"):
            product_catalog.save({"key": "openssl", "name": "x", "aliases": ["Foo Agent"]})
        with self.assertRaisesRegex(ValueError, "삭제할 수 없습니다"):
            product_catalog.delete("openssl")
        product, _ = product_catalog.save({"name": "Zabbix Agent", "aliases": "Zabbix Agent, Zabbix 에이전트"})
        self.assertEqual((product["key"], product["aliases"]), ("x-zabbix-agent", ["Zabbix Agent", "Zabbix 에이전트"]))
        with self.assertRaisesRegex(ValueError, "겹칩니다"):
            product_catalog.save({"name": "Zabbix Agent 2", "aliases": ["zabbix  agent"]})
        second, _ = product_catalog.save({"name": "Zabbix Agent", "aliases": ["Zabbix Proxy"]})
        self.assertEqual(second["key"], "x-zabbix-agent-2")  # same name, distinct key

    def test_recognized_and_judged_without_reupload(self):
        assets.import_inventory(ZABBIX_HOSTS, "", "packages-mon01.txt")
        assets.import_inventory("# manager: windows\napp\tZabbix Agent 2 (64-bit)\t7.0.12\tZabbix SIA\n", "WIN-MON")
        record = svc.create({"name": "zabbix.txt", "text": ZABBIX})
        self.assertEqual(record["products"][0]["key"], "")  # not in the catalog yet
        product, _ = product_catalog.save({"name": "Zabbix Agent", "aliases": ["Zabbix Agent"],
                                           "dpkg": ["zabbix-agent", "zabbix-agent2"], "windows": ["Zabbix Agent*"]})
        self.assertEqual(adv.product_key("Zabbix Agent 7.0 보안 업데이트"), product["key"])
        self.assertEqual(adv.product_key("OpenSSL for Windows Server 2022"), "openssl")  # built-ins still win
        data = assets.apply_custom()
        mine = {a["location"]: a for a in data["assets"] if a["key"] == product["key"] and a["source"] == "import"}
        self.assertEqual(set(mine), {"mon01 · 패키지 zabbix-agent2", "WIN-MON · 프로그램 Zabbix Agent 2 (64-bit)"})
        self.assertTrue(mine["mon01 · 패키지 zabbix-agent2"]["id"].startswith("import-"))
        ids = {a["id"] for a in mine.values()}
        # Re-importing keeps the ids (action statuses survive) and other products' assets are untouched.
        data = assets.import_inventory(ZABBIX_HOSTS, "", "packages-mon01.txt", on_conflict="replace")
        self.assertEqual({a["id"] for a in data["assets"] if a["key"] == product["key"] and a["source"] == "import"}, ids)
        # A new advisory is keyed at extraction; judged as a catalog product (no "[이름 일치" tag).
        record2 = svc.create({"name": "zabbix2.txt", "text": ZABBIX.replace("91001", "91002")})
        self.assertEqual(record2["products"][0]["key"], product["key"])
        record2 = svc.update(record2["id"], {"confirmed": True})
        results = svc.assess(record2["id"], collect=False)["assessment"]["results"]
        by_loc = {r["location"]: r for r in results}
        self.assertEqual(by_loc["mon01 · 패키지 zabbix-agent2"]["status"], "review")  # +ubuntu build: backports
        self.assertIn("배포판", by_loc["mon01 · 패키지 zabbix-agent2"]["reason"])
        self.assertEqual(by_loc["WIN-MON · 프로그램 Zabbix Agent 2 (64-bit)"]["status"], "patched")
        self.assertFalse(any("[이름 일치" in r["reason"] for r in results))
        self.assertIn("mon01", " ".join(by_loc["mon01 · 패키지 zabbix-agent2"]["plan"]))
        # Deleting the product: its assets go, and the advisory falls back to a name search instead of "0건".
        product_catalog.delete(product["key"])
        data = assets.apply_custom()
        self.assertFalse(any(a["key"] == product["key"] for a in data["assets"]))
        results = svc.assess(record2["id"], collect=False)["assessment"]["results"]
        self.assertTrue(results and all(r["product"].startswith("name:") for r in results))
        for r in (record, record2):
            svc.delete(r["id"])

    def test_local_list_gets_custom_assets(self):
        product_catalog.save({"name": "Zabbix Agent", "aliases": ["Zabbix Agent"], "dpkg": ["zabbix-agent*"]})
        listing = "zabbix-agent\t1:7.0.1-1\tii \nadduser\t3.137\tii \n"
        with mock.patch.object(assets, "run", side_effect=lambda cmd: listing if cmd[0] == "dpkg-query" else None):
            data = assets.collect()
        local = [a for a in data["assets"] if a["key"] == "x-zabbix-agent"]
        self.assertEqual([(a["source"], a["location"]) for a in local], [("local", "이 서버 · 패키지 zabbix-agent")])


class RenameTests(unittest.TestCase):
    """Renaming an imported server keeps its assets, full list, assessment results and action statuses."""
    @classmethod
    def setUpClass(cls):
        prepare()

    def test_rename_carries_everything(self):
        assets.import_inventory("# host: db-host-7f3a\n" + RPM_QA, "")
        record = svc.create({"name": "openssl.txt", "text": OPENSSL})
        record = svc.update(record["id"], {"confirmed": True})
        record = svc.assess(record["id"], collect=False)
        res = next(r for r in record["assessment"]["results"] if r["location"].startswith("db-host-7f3a · "))
        svc.set_status(record["id"], {"key": adv.result_key(res), "status": "in_progress", "note": "패치 일정 협의"})
        with self.assertRaisesRegex(ValueError, "새 서버 이름"):
            svc.rename_system("db-host-7f3a", "  ")
        assets.import_inventory(RPM_QA, "web-x")
        with self.assertRaisesRegex(ValueError, "이미 있습니다"):
            svc.rename_system("db-host-7f3a", "WEB-X")
        assets.delete_import("web-x")

        data = svc.rename_system("db-host-7f3a", "인사DB 서버")
        mine = [a for a in data["assets"] if (a.get("detail") or {}).get("host") == "인사DB 서버"]
        self.assertTrue(mine and all(a["location"].startswith("인사DB 서버 · ") for a in mine))
        self.assertFalse(any("db-host-7f3a" in a["id"] for a in data["assets"]))
        summary = next(x for x in data["imports"] if x["host"] == "인사DB 서버")
        self.assertEqual(summary["file_host"], "db-host-7f3a")
        self.assertEqual({p["host"] for p in assets.load_packages() if not p.get("local")} & {"인사DB 서버", "db-host-7f3a"},
                         {"인사DB 서버"})
        record = svc.load(record["id"])
        moved = next(r for r in record["assessment"]["results"] if r["location"].startswith("인사DB 서버 · "))
        self.assertTrue(all("db-host-7f3a" not in s for s in moved["plan"]))
        self.assertEqual(record["statuses"][adv.result_key(moved)]["note"], "패치 일정 협의")
        # Re-assessing keeps the status: the asset ids match the new name.
        record = svc.assess(record["id"], collect=False)
        self.assertIn(adv.result_key(moved), {adv.result_key(r) for r in record["assessment"]["results"]})
        # A later upload named only by its '# host:' line lands on the renamed server, not a new one.
        data = assets.import_inventory("# host: db-host-7f3a\n" + RPM_QA, "", on_conflict="replace")
        self.assertEqual([x["host"] for x in data["imports"] if "db-host" in x["host"] or "인사DB" in x["host"]], ["인사DB 서버"])
        posture_hosts = {s["host"] for s in svc.posture()["systems"]}
        self.assertIn("인사DB 서버", posture_hosts)
        svc.delete(record["id"])
        assets.delete_import("인사DB 서버")


class MachineIdTests(unittest.TestCase):
    """Servers are told apart by machine-id; an upload that would replace another server asks first."""
    MID_A, MID_B = "0123456789abcdef0123456789abcdef", "fedcba9876543210fedcba9876543210"

    @classmethod
    def setUpClass(cls):
        prepare()

    def tearDown(self):
        for x in assets.load().get("imports", []):
            if x["host"] in ("ubuntu", "ubuntu-2", "인사DB", "web-a"):
                assets.delete_import(x["host"])

    def listing(self, host, mid=None, os_name="Ubuntu 24.04.1 LTS"):
        head = f"# host: {host}\n# os: {os_name}\n# manager: dpkg\n" + (f"# machine-id: {mid}\n" if mid else "")
        return head + "openssl\t3.0.13-0ubuntu3.4\tii\n"

    def test_parse(self):
        self.assertEqual(assets.parse_inventory(self.listing("ubuntu", self.MID_A))["machine_id"], self.MID_A)
        info = assets.parse_windows("# host: WIN1\n# manager: windows\n# machine-id: {A1B2C3D4-0000-1111-2222-333344445555}\n")
        self.assertEqual(assets.machine_id(info["machine_id"]), "a1b2c3d4000011112222333344445555")
        self.assertEqual(assets.machine_id("not-an-id"), "")

    def test_identity_and_conflicts(self):
        data = assets.import_inventory(self.listing("ubuntu", self.MID_A), "")
        self.assertEqual(data["last_import"], {"host": "ubuntu", "replaced": False, "same_machine": False, "machine_id": True})
        # A different server with the same hostname: never replaced silently.
        with self.assertRaises(assets.ImportConflict) as caught:
            assets.import_inventory(self.listing("ubuntu", self.MID_B, "Rocky Linux 9.4"), "")
        detail = caught.exception.detail
        self.assertEqual((detail["kind"], detail["host"], detail["different"]), ("same_name", "ubuntu", True))
        self.assertEqual((detail["existing"]["os"], detail["incoming"]["os"]), ("Ubuntu 24.04.1 LTS", "Rocky Linux 9.4"))
        data = assets.import_inventory(self.listing("ubuntu", self.MID_B), "ubuntu-2")  # imported under another name
        self.assertEqual({x["host"] for x in data["imports"]} & {"ubuntu", "ubuntu-2"}, {"ubuntu", "ubuntu-2"})
        # The same machine again: replaced without asking, even after its hostname changed.
        data = assets.import_inventory(self.listing("web-a", self.MID_A), "")
        self.assertEqual(data["last_import"]["host"], "ubuntu")
        self.assertTrue(data["last_import"]["replaced"] and data["last_import"]["same_machine"])
        self.assertNotIn("web-a", {x["host"] for x in data["imports"]})
        # A name typed for a machine already imported under another name: the user decides.
        with self.assertRaises(assets.ImportConflict) as caught:
            assets.import_inventory(self.listing("ubuntu", self.MID_A), "인사DB")
        self.assertEqual((caught.exception.detail["kind"], caught.exception.detail["host"]), ("same_machine", "ubuntu"))
        data = assets.import_inventory(self.listing("ubuntu", self.MID_A), "인사DB", on_conflict="existing")
        self.assertEqual(data["last_import"]["host"], "ubuntu")
        data = assets.import_inventory(self.listing("ubuntu", self.MID_A), "인사DB", on_conflict="separate")
        self.assertIn("인사DB", {x["host"] for x in data["imports"]})
        # An older-format list (no machine-id) for a known name: cannot tell, so it asks; replacing keeps the id.
        with self.assertRaises(assets.ImportConflict) as caught:
            assets.import_inventory(self.listing("ubuntu"), "")
        self.assertFalse(caught.exception.detail["different"])
        data = assets.import_inventory(self.listing("ubuntu"), "", on_conflict="replace")
        self.assertEqual(next(x for x in data["imports"] if x["host"] == "ubuntu")["machine_id"], self.MID_A)
        # Renaming keeps the machine-id, so the next upload still finds the server.
        svc.rename_system("ubuntu-2", "web-b")
        data = assets.import_inventory(self.listing("ubuntu", self.MID_B), "")
        self.assertEqual(data["last_import"]["host"], "web-b")
        assets.delete_import("web-b")
