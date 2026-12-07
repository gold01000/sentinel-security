"""Advisory response tests using synthetic advisories laid out like pdftotext -layout output."""
import atexit
import os
import pathlib
import tempfile
import unittest

TEST_ROOT = tempfile.TemporaryDirectory(prefix="sentinel-adv-test-")
atexit.register(TEST_ROOT.cleanup)
os.environ.setdefault("SECURITY_DATA_DIR", str(pathlib.Path(TEST_ROOT.name) / "data"))
os.environ.setdefault("SECURITY_SOURCE_ROOTS", TEST_ROOT.name)

from security_app import advisories as adv
from security_app import advisory_service as svc
from security_app import assets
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
        data = assets.import_inventory(DPKG_LIST.replace("1.18", "1.19"), "web01")
        mine = [a for a in data["assets"] if (a.get("detail") or {}).get("host") == "web01"]
        self.assertEqual({a["id"] for a in mine}, ids)
        self.assertEqual(next(a for a in mine if a["key"] == "openssl")["version"], "3.0.2-0ubuntu1.19")
        self.assertEqual(sum(1 for x in data["imports"] if x["host"] == "web01"), 1)
        data = assets.delete_import("web01")
        self.assertFalse(any((a.get("detail") or {}).get("host") == "web01" for a in data["assets"]))
        with self.assertRaises(ValueError):
            assets.delete_import("web01")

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
