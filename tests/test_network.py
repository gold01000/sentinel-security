"""Connection failures name their cause (DNS, TLS, refused, timeout) instead of one generic message."""
import atexit
import os
import pathlib
import socket
import ssl
import tempfile
import unittest
import urllib.error
from unittest import mock

TEST_ROOT = tempfile.TemporaryDirectory(prefix="sentinel-network-test-")
atexit.register(TEST_ROOT.cleanup)
os.environ.setdefault("SECURITY_DATA_DIR", str(pathlib.Path(TEST_ROOT.name) / "data"))

from security_app import llm, network
from security_app.network import ConnectionFailed, connection_error, fetch


def closed_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class ConnectionErrorTests(unittest.TestCase):
    def test_causes(self):
        url = "https://api.example.go.kr/api/v1/models"
        cert = ssl.SSLCertVerificationError(1, "certificate verify failed")
        cert.verify_message = "self-signed certificate"
        cases = [
            (socket.gaierror(-3, "Temporary failure in name resolution"), "IP 주소를 찾지 못했습니다(DNS)"),
            (cert, "인증서를 검증하지 못했습니다(self-signed certificate)"),
            (ssl.SSLError(1, "wrong version number"), "TLS 연결을 맺지 못했습니다"),
            (ConnectionRefusedError(111, "Connection refused"), "접속을 거부했습니다"),
            (TimeoutError("timed out"), "응답 시간이 초과됐습니다"),
            (ConnectionResetError(104, "reset"), "연결을 끊었습니다"),
            (OSError(101, "Network is unreachable"), "네트워크 경로가 없습니다"),
            (OSError(5, "Input/output error"), "Input/output error"),
        ]
        for reason, expected in cases:
            with self.subTest(reason=type(reason).__name__):
                message = connection_error(urllib.error.URLError(reason), url)
                self.assertIn(expected, message)
                self.assertTrue(message.startswith("HTTP 연결 실패"))
        self.assertIn("api.example.go.kr:443", connection_error(TimeoutError(), url))
        self.assertIn("host:80", connection_error(ConnectionRefusedError(), "http://host/x"))

    def test_fetch_reports_real_refusal(self):
        url = f"http://127.0.0.1:{closed_port()}/api/v1/models"
        with self.assertRaises(ConnectionFailed) as caught:
            fetch(url, timeout=3)
        self.assertIn("접속을 거부했습니다", str(caught.exception))
        self.assertIsInstance(caught.exception, ValueError)

    def test_dns_failure_skips_model_hint(self):
        settings = {"base_url": "https://api.example.go.kr/api/v1", "api_key": "", "api_format": "openai"}
        dns = urllib.error.URLError(socket.gaierror(-3, "Temporary failure in name resolution"))
        with mock.patch.object(network.urllib.request.OpenerDirector, "open", side_effect=dns):
            with self.assertRaises(ValueError) as caught:
                llm.models(settings)
        self.assertIn("DNS", str(caught.exception))
        self.assertNotIn("모델 ID를 직접 입력", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
