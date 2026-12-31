"""HWPX advisory extraction and the ASP.NET (.NET Framework) judgement, using a synthetic trend report."""
import atexit
import io
import os
import pathlib
import tempfile
import unittest
import zipfile
from xml.sax.saxutils import escape

TEST_ROOT = tempfile.TemporaryDirectory(prefix="sentinel-hwpx-test-")
atexit.register(TEST_ROOT.cleanup)
os.environ.setdefault("SECURITY_DATA_DIR", str(pathlib.Path(TEST_ROOT.name) / "data"))
os.environ.setdefault("SECURITY_SOURCE_ROOTS", TEST_ROOT.name)

from security_app import advisories as adv
from security_app import advisory_service as svc
from security_app import assets, hwpx
from security_app.storage import prepare

NS = 'xmlns:hp="http://www.hancom.co.kr/hwpml/2011/paragraph" xmlns:hs="http://www.hancom.co.kr/hwpml/2011/section"'


def para(text):
    return f'<hp:p><hp:run><hp:t>{escape(text)}</hp:t></hp:run></hp:p>'


def table(rows):
    """rows: list of lists of (text lines, colSpan). Each cell's lines become paragraphs."""
    trs = []
    for r, cells in enumerate(rows):
        col, tcs = 0, []
        for lines, span in cells:
            if lines is None:  # cell covered by a row span above
                col += span
                continue
            body = "".join(para(x) for x in lines)
            tcs.append(f'<hp:tc><hp:subList>{body}</hp:subList><hp:cellAddr colAddr="{col}" rowAddr="{r}"/>'
                       f'<hp:cellSpan colSpan="{span}" rowSpan="1"/></hp:tc>')
            col += span
        trs.append("<hp:tr>" + "".join(tcs) + "</hp:tr>")
    return f'<hp:p><hp:run><hp:tbl>{"".join(trs)}</hp:tbl></hp:run></hp:p>'


def build(body, extra=b""):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        z.writestr("mimetype", "application/hwp+zip")
        z.writestr("Contents/section0.xml", extra + f'<?xml version="1.0" encoding="UTF-8"?><hs:sec {NS}>{body}</hs:sec>'.encode())
    return out.getvalue()


ONE = lambda *lines: (list(lines), 1)  # noqa: E731
TREND = build(
    table([[ONE("윈도우 웹 서버(IIS) 원격 명령 취약점(CVE-2026-90142) 보안동향")]])
    + para("□ 개요")
    + para(" ○ '26. 12. 8. 윈도우 웹 서버(IIS)에서 원격명령 실행이 가능한 취약점이 공개되어 긴급 업데이트 권고")
    + para("□ 취약점 현황")
    + para(" ○ 윈도우 웹 서버(IIS)와 웹 프로그램(ASP.NET)의 해석 차이 악용")
    + para(" ○ 영향받는 취약 버전")
    + para("< 윈도우 Server 운영체제 영향 버전 >")
    + table([[ONE("운영체제"), ONE("NET 버전"), ONE("영향 버전"), ONE("해결 버전")],
             [ONE("Server 2022"), ONE("3.5 + 4.8.1"), ONE("2.0.50727.9192 미만", "4.8.9366.0 미만"), ONE("2.0.50727.9192", "4.8.9366.0")],
             [ONE("Server 2022"), ONE("3.5 + 4.8"), ONE("2.0.50727.9077 미만", "4.8.4813.0 미만"), ONE("2.0.50727.9077", "4.8.4813.0")],
             [ONE("Server 2019"), ONE("3.5 + 4.6.2~4.7.2"), ONE("2.0.50727.8990 미만", "4.7.4152.0 미만"), ONE("2.0.50727.8990", "4.7.4152.0")],
             [ONE("Server 2016"), ONE("4.8"), ONE("4.8.48.13.0 미만"), ONE("4.8.4813.0")],
             [ONE("Server 2008/2012"), (["패치 미제공, 운영체제 업데이트 필요"], 3)]])
    + para("᨜ 대응방안(보안관제)")
    + para(" ○ 침입방지시스템(IPS) 탐지정책 개발")
    + para("᨜ 대응방안(정보시스템 운영부서)")
    + para(" ○ 운용 중인 윈도우 웹 서버(IIS) 보안 업데이트 권고")
    + para("   - 보유 자산 현황 조사하여 취약 버전 패치 적용"))


OS_TREND = build(
    table([[ONE("윈도우 웹 서버(IIS) 정보 노출 취약점(CVE-2026-90705) 보안동향")]])
    + para("□ 개요") + para(" ○ '26. 12. 8. 윈도우 웹 서버(IIS) 정보 노출 취약점 공개")
    + para("□ 취약점 현황") + para(" ○ 영향받는 취약 버전")
    + table([[ONE("취약점"), ONE("제품 버전"), ONE("취약 버전"), ONE("해결 버전")],
             [ONE("CVE-2026-90705"), ONE("Windows 10 1809"), ONE("10.0.17763.9623 미만"), ONE("10.0.17763.9623 이상")],
             [(None, 1), ONE("Windows 10 22H2"), ONE("10.0.19045.7940 미만"), ONE("10.0.19045.7940 이상")],
             [(None, 1), ONE("Windows 11 24H2"), ONE("10.0.26100.10248 미만"), ONE("10.0.26100.10248 이상")],
             [(None, 1), ONE("Windows Server"), ONE("빌드 미확인"), ONE("빌드 미확인")]])
    + para("\u1a1c 대응방안(웹 서비스 운영부서)") + para(" ○ 운용 중인 윈도우 웹 서버(IIS) 보안 업데이트 권고"))


def winos(build, release, caption, installation):
    return f"# host: PC-{build}\n# os: {caption}\n# manager: windows\nwinos\t{build}\t{release}\t{caption}\t{installation}\n"


def windows(os_name, release, web2, web4, iis, iis_line=""):
    return (f"# host: WEB-{release}\n# os: {os_name}\n# manager: windows\n"
            f"netfx\t{release}\t{web2}\t{web4}\t{iis}\n" + iis_line)


class HwpxTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        prepare()

    def test_extract_layout(self):
        self.assertTrue(hwpx.is_hwpx(TREND))
        text = hwpx.extract(TREND)
        lines = text.splitlines()
        row = next(l for l in lines if "2.0.50727.9192 미만" in l)
        second = lines[lines.index(row) + 1]
        self.assertIn("Server 2022", second)  # one-line cells repeat on each line of the row
        self.assertEqual(row.index("2.0.50727.9192 미만"), second.index("4.8.9366.0 미만"))
        header = next(l for l in lines if "해결 버전" in l)
        self.assertEqual(header.index("영향 버전"), row.index("2.0.50727.9192 미만"))

    def test_rejects_bad_files(self):
        with self.assertRaises(ValueError):
            hwpx.extract(build(para("x"), extra=b'<!DOCTYPE x [<!ENTITY a "aaaa">]>'))
        # Re-encoded documents hide '<!ENTITY' from a byte search; expat still sees the declaration.
        for encoding in ("utf-16", "utf-16-be", "cp037"):
            section = (f'<?xml version="1.0" encoding="{encoding.upper()}"?><!DOCTYPE hs:sec [<!ENTITY a "LEAK">]>'
                       f'<hs:sec {NS}><hp:p><hp:run><hp:t>&a;</hp:t></hp:run></hp:p></hs:sec>').encode(encoding)
            out = io.BytesIO()
            with zipfile.ZipFile(out, "w") as z:
                z.writestr("mimetype", "application/hwp+zip")
                z.writestr("Contents/section0.xml", section)
            # UTF-16 is read and its DTD refused; encodings expat cannot read are refused as unreadable.
            with self.assertRaisesRegex(ValueError, "DTD" if encoding == "utf-16" else "DTD|읽지 못했습니다", msg=encoding):
                hwpx.extract(out.getvalue())
        self.assertFalse(hwpx.is_hwpx(b"PK\x03\x04not a zip"))
        with self.assertRaises(ValueError):
            svc.extract_text(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 100, "old.hwp")

    def test_parse_trend_report(self):
        r = adv.parse_advisory(svc.extract_text(TREND, "trend.hwpx"), "trend.hwpx")
        self.assertEqual((r["date"], r["cves"]), ("2026-12-08", ["CVE-2026-90142"]))
        self.assertTrue(r["title"].startswith("윈도우 웹 서버(IIS)"))
        [product] = r["products"]
        self.assertEqual(product["key"], "dotnet-aspnet")
        rows = [(x["label"], x["affected"], x["fixed"]) for x in product["rows"]]
        self.assertEqual(len(rows), 7)
        self.assertIn(("Server 2022 3.5 + 4.8", "4.8.4813.0 미만", "4.8.4813.0"), rows)
        self.assertIn(("Server 2019 3.5 + 4.6.2~4.7.2", "4.7.4152.0 미만", "4.7.4152.0"), rows)
        self.assertTrue(any("4.8.48.13.0" in w["message"] for w in r["warnings"]))  # the source's own typo
        self.assertEqual([a["text"] for a in r["actions"]], ["운용 중인 윈도우 웹 서버(IIS) 보안 업데이트 권고"])

    def test_dotnet_judgement(self):
        self.assertEqual((assets.netfx_version("533325"), assets.netfx_version("461814"), assets.netfx_version("")),
                         ("4.8.1", "4.7.2", ""))
        self.assertTrue(adv.netfx_matches("Server 2019 3.5 + 4.6.2~4.7.2", "4.7.2"))
        self.assertFalse(adv.netfx_matches("Server 2022 3.5 + 4.8.1", "4.8"))
        record = adv.parse_advisory(hwpx.extract(TREND), "trend.hwpx")
        cases = {
            ("Microsoft Windows Server 2022 Standard 10.0.20348", "533325", "2.0.50727.9150 (WinRel)",
             "4.8.9366.0 built by: NET481REL1LAST_C", "Running"): {"2.0.50727.9150": ("affected", "2.0.50727.9192"),
                                                                    "4.8.9366": ("patched", "4.8.9366.0")},
            # Same OS with 4.8 instead of 4.8.1: the .NET 3.5 fix is the older 9077 build.
            ("Microsoft Windows Server 2022 Standard 10.0.20348", "528449", "2.0.50727.9150", "4.8.4813.0", "Running"):
                {"2.0.50727.9150": ("patched", "2.0.50727.9077"), "4.8.4813": ("patched", "4.8.4813.0")},
            ("Microsoft Windows Server 2019 Datacenter 10.0.17763", "461814", "", "4.7.4100.0", "Running"):
                {"4.7.4100": ("affected", "4.7.4152.0")},
            ("Microsoft Windows Server 2016 Standard 10.0.14393", "528049", "", "4.8.4700.0", "Running"):
                {"4.8.4700": ("affected", "4.8.4813.0")},
            ("Microsoft Windows Server 2012 R2 Standard 6.3.9600", "528049", "", "4.8.4700.0", "Running"):
                {"4.8.4700": ("affected", "지원 OS로 업그레이드")},
            ("Microsoft Windows Server 2019 Datacenter 10.0.17763", "528040", "", "4.8.4700.0", ""):
                {"4.8.4700": ("not_affected", "")},
            ("Microsoft Windows 11 Pro 10.0.26100", "533320", "", "4.8.9300.0", ""): {"4.8.9300": ("not_affected", "")},
        }
        for args, expected in cases.items():
            info = assets.parse_windows(windows(*args))
            found = [dict(a, id=a["detail"]["package"]) for a in assets.windows_assets(info, "WEB")]
            got = {x["version"]: (x["status"], x["target"]) for x in adv.assess(record, found)}
            self.assertEqual(got, expected, args)
        # IIS without the ASP.NET feature for a line: that System.Web.dll serves no web requests.
        iis = "iis\t10.0\t0\t1\n"
        info = assets.parse_windows(windows("Microsoft Windows Server 2022 Standard", "533325", "2.0.50727.9150",
                                            "4.8.9300.0", "Running", iis))
        found = [dict(a, id=a["detail"]["package"]) for a in assets.windows_assets(info, "WEB")]
        self.assertTrue(all("IIS 10.0" in a["location"] for a in found))
        got = {x["version"]: x["status"] for x in adv.assess(record, found)}
        self.assertEqual(got, {"2.0.50727.9150": "affected", "4.8.9300": "not_affected"})
        info = assets.parse_windows(windows("Microsoft Windows Server 2022 Standard", "533325", "", "4.8.9300.0", "Running",
                                            "iis\t10.0\t1\t0\n"))
        [res] = adv.assess(record, [dict(a, id="y") for a in assets.windows_assets(info, "WEB")])
        self.assertEqual(res["status"], "affected")
        info = assets.parse_windows(windows("Microsoft Windows Server 2016 Standard", "528049", "", "4.8.4700.0", "Running"))
        res = adv.assess(record, [dict(a, id="x") for a in assets.windows_assets(info, "WEB")])[0]
        self.assertTrue(any("System.Web.dll" in s and "Get-Item" in s for s in res["plan"]))
        self.assertIn("원문 오류", res["reason"])

    def test_windows_build_judgement(self):
        record = adv.parse_advisory(hwpx.extract(OS_TREND), "os.hwpx")
        [product] = record["products"]
        self.assertEqual((product["key"], len(product["rows"])), ("windows", 3))
        self.assertEqual(product["rows"][0]["affected"], "10.0.17763.9623 미만")  # first row beside the CVE cell
        cases = {("10.0.26100.10000", "24H2", "Microsoft Windows 11 Pro", "Client"): ("affected", "10.0.26100.10248"),
                 ("10.0.26100.10248", "24H2", "Microsoft Windows 11 Pro", "Client"): ("patched", "10.0.26100.10248"),
                 ("10.0.17763.9000", "1809", "Microsoft Windows Server 2019 Standard", "Server"): ("affected", "10.0.17763.9623"),
                 ("10.0.20348.4000", "21H2", "Microsoft Windows Server 2022 Standard", "Server"): ("review", ""),
                 ("10.0.14393.", "1607", "Microsoft Windows 10 Enterprise LTSB", "Client"): ("review", "")}
        for args, expected in cases.items():
            found = [dict(a, id="w") for a in assets.windows_assets(assets.parse_windows(winos(*args)), "PC")]
            [res] = adv.assess(record, found)
            self.assertEqual((res["status"], res["target"]), expected, args)
            if args[2].endswith("2019 Standard"):
                self.assertIn("빌드가 같아", res["reason"])
            if res["status"] == "affected":
                self.assertTrue(any("UBR" in s for s in res["plan"]))

    def test_old_windows_list_is_not_silent(self):
        record = adv.parse_advisory(hwpx.extract(TREND), "trend.hwpx")
        old = [{"id": "import-OLD-git", "key": "git", "version": "2.44.0", "source": "import",
                "location": "OLD · 프로그램 Git", "detail": {"host": "OLD", "manager": "windows"}}]
        [res] = adv.assess(record, old)
        self.assertEqual((res["status"], res["location"]), ("review", "OLD · 수집 정보 없음"))
        self.assertIn("netfx", res["reason"])
        linux = [dict(old[0], detail={"host": "web01", "manager": "dpkg"})]
        self.assertEqual(adv.assess(record, linux), [])

    def test_upload_flow(self):
        import base64
        record = svc.create({"name": "trend.hwpx", "data": base64.b64encode(TREND).decode()})
        self.assertEqual(record["products"][0]["key"], "dotnet-aspnet")
        again = svc.create({"name": "trend-copy.hwpx", "data": base64.b64encode(TREND).decode()})
        self.assertTrue(again["duplicate"])
        svc.delete(record["id"])


if __name__ == "__main__":
    unittest.main()
