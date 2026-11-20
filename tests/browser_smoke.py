"""End-to-end UI verification with synthetic files and a local Open WebUI fixture.

Run: .venv/bin/python tests/browser_smoke.py
"""
import io
import json
import pathlib
import sys
import zipfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from test_workbench import WorkbenchTests
from playwright.sync_api import sync_playwright


def main():
    WorkbenchTests.setUpClass()
    app = WorkbenchTests.app
    output = pathlib.Path("test-results")
    output.mkdir(exist_ok=True)
    errors = []
    violations = []
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            page = browser.new_page(viewport={"width": 1440, "height": 1100}, device_scale_factor=1)
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.on("console", lambda m: violations.append(m.text) if m.type == "error" and "Content Security Policy" in m.text else None)
            page.goto(f"http://127.0.0.1:{app.server_port}")
            page.wait_for_selector(".skill-option")
            assert page.locator(".skill-option").count() == 7
            page.screenshot(path=str(output / "source-desktop.png"), full_page=True)
            assert page.locator("#folder-upload").count() == 1
            assert page.locator("#browse-source").count() == 0
            assert "운영 서버의 디렉터리는 표시하지 않습니다" in page.locator("#source-target").inner_text()

            # Configure and test an actual HTTP model list using our local fixture.
            page.locator(".top-settings").click()
            page.locator("#setting-base-url").fill(WorkbenchTests.site)
            page.locator("#fetch-models").click()
            page.wait_for_function("() => document.getElementById('model-status').textContent.includes('연결 성공')")
            assert page.locator("#setting-model").input_value() == "fixture-local"
            page.locator("#setting-llm-enabled").check()
            page.locator("#setting-target-name").fill("합성 데이터 테스트 앱")
            page.locator("#setting-site-url").fill(WorkbenchTests.site)
            page.locator("#save-settings").click()
            page.wait_for_function("() => document.getElementById('toast').textContent.includes('설정을 저장')")
            page.screenshot(path=str(output / "settings-desktop.png"), full_page=True)

            # Upload a ZIP via the source interface, then scan it in the privacy tab.
            page.locator("#side-nav [data-view='source']").click()
            zipped = io.BytesIO()
            with zipfile.ZipFile(zipped, "w") as z:
                z.writestr("src/contacts.txt", "synthetic@example.test\n010-1234-5678\n900101-1234567\n")
            page.locator("#zip-upload").set_input_files({"name": "synthetic-project.zip", "mimeType": "application/zip", "buffer": zipped.getvalue()})
            page.wait_for_function("() => document.getElementById('upload-status').textContent.includes('준비 완료')")
            page.locator("#tab-privacy").click()
            assert page.locator(".skill-option").count() == 1
            page.locator("#use-llm").check()
            page.locator("#start-scan").click()
            page.wait_for_selector(".job-status-icon.completed", timeout=15000)
            page.locator("[data-result-view='all']").click()
            assert page.locator(".log-main-row").count() == 2
            assert page.locator(".log-detail-row").count() == 2
            assert page.locator(".log-finding").count() == 3
            assert page.locator(".log-clean-detail").count() == 1
            assert page.locator(".coverage-list li").count() >= 4
            assert "중복 발견 제거" in page.locator("#result-content").inner_text()
            assert "문제 없음" in page.locator("#result-content").inner_text()
            page.locator("[data-result-view='llm']").click()
            page.wait_for_selector(".llm-report-header")
            assert "필요조치사항" in page.locator("#result-content").inner_text()
            assert page.locator(".llm-report-text h2").count() == 1
            assert page.locator(".llm-report-text li").count() >= 1
            assert page.locator(".llm-report-text .md-table").count() == 1
            assert page.locator(".llm-report-text th").count() == 4
            assert page.locator(".llm-report-text td").count() == 4
            page.locator("[data-result-view='execution']").click()
            assert page.locator(".result-table tbody tr").count() == 3
            assert "synthetic@example.test" not in page.locator("#result-content").inner_text()
            page.locator(".finding-link").first.click()
            assert page.locator("#finding-dialog").is_visible()
            assert "마스킹" in page.locator("#finding-body").inner_text()
            page.locator("#finding-dialog .dialog-close").first.click()
            page.locator("[data-severity='high']").click()
            assert page.locator(".result-table tbody tr").count() == 1
            page.locator("[data-severity='all']").click()
            page.locator("#result-search").fill("이메일")
            assert page.locator(".result-table tbody tr").count() == 1
            page.locator("#result-search").fill("")
            with page.expect_download() as download_info:
                page.locator("#download-report").click()
            report_file = pathlib.Path(download_info.value.path())
            report = json.loads(report_file.read_text())
            assert len(report["findings"]) == 3
            assert "synthetic@example.test" not in report_file.read_text()
            page.screenshot(path=str(output / "privacy-desktop.png"), full_page=True)

            # Eight built-in web tests, without any data-modifying target requests.
            page.locator("#tab-web").click()
            page.locator("[data-skill='integrating-dast-with-owasp-zap-in-pipeline']").uncheck()
            page.locator("#api-details summary").click()
            page.locator("#auth-mode").select_option("bearer")
            page.locator("#token-a").fill("token-user-A")
            page.locator("#token-b").fill("token-user-B")
            page.locator("#api-endpoints").fill("/protected")
            page.locator("#object-paths").fill("/objects/2")
            page.locator("#admin-paths").fill("/admin")
            page.locator("#expected-fields").fill("id,name")
            page.locator("#authorized").check()
            page.locator("#use-llm").uncheck()
            page.locator("#start-scan").click()
            page.wait_for_function("() => document.querySelectorAll('.check-chip.completed').length === 9", timeout=15000)
            assert "token-user-A" not in page.locator("#result-content").inner_text()
            page.locator("#api-details summary").click()
            page.screenshot(path=str(output / "web-desktop.png"), full_page=True)

            # Mobile tab navigation and layout must stay within the viewport.
            page.set_viewport_size({"width": 390, "height": 844})
            page.locator("#tab-ai").click()
            assert page.locator(".skill-option").count() == 2
            assert page.locator("#source-target").is_visible()
            assert "실행하지 않고" in page.locator("#target-footer-text").inner_text()
            page.locator("#tab-privacy").click()
            assert page.locator("#privacy-selector").is_visible()
            page.locator("[data-privacy-target='both']").click()
            assert page.locator("#source-target").is_visible()
            assert page.locator("#site-target").is_visible()
            assert page.locator("#privacy-pages-group").is_visible()
            page.locator("#page-paths").fill("/privacy-extra")
            overflow = page.evaluate("() => document.documentElement.scrollWidth > window.innerWidth")
            assert not overflow, "Mobile document overflows horizontally"
            page.screenshot(path=str(output / "privacy-mobile.png"), full_page=True)
            page.locator(".top-settings").click()
            assert page.locator("#setting-base-url").is_visible()
            page.locator(".breadcrumb-home").click()
            assert page.locator("#tab-source").is_visible()
            browser.close()
        assert not errors, errors
        assert not violations, violations
        print("PASS: tabs, folder picker, ZIP upload, models, saved settings, privacy/LLM, web probes, AI/MCP, filtering, details, JSON export, mobile layout")
        print("Screenshots:", output.resolve())
    finally:
        WorkbenchTests.tearDownClass()


if __name__ == "__main__":
    main()
