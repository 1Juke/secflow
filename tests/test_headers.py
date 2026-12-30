import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from mcp_server.tools import headers


def test_expected_headers_depends_on_scheme():
    assert "Strict-Transport-Security" in headers.expected_headers("https://x/")
    assert "Strict-Transport-Security" not in headers.expected_headers("http://x/")


def test_missing_cookie_flags_case_insensitive():
    assert headers.missing_cookie_flags("a=b; secure; HTTPONLY; samesite=lax") == []


def test_flag_word_in_name_is_not_a_flag():
    assert headers.missing_cookie_flags("insecure_session=b; HttpOnly; SameSite=Lax") == ["Secure"]


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.send_response(200)
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Server", "nginx")
        self.send_header("Set-Cookie", "KB_SID=abc; HttpOnly")
        self.send_header("Content-Length", "0")
        self.end_headers()


@pytest.fixture
def server(monkeypatch):
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
    monkeypatch.setenv("no_proxy", "127.0.0.1,localhost")
    httpd = HTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_port}/"
    httpd.shutdown()
    httpd.server_close()


def test_scan_finds_expected(server):
    final_url, status, findings = headers.scan(server)
    assert status == 200
    kinds = {finding.type for finding in findings}
    assert {"MISSING", "LEAK", "WEAK"} <= kinds
    assert any(f.header == "Content-Security-Policy" for f in findings)
    assert not any(f.header == "X-Frame-Options" for f in findings)
    assert any(f.cookie == "KB_SID" and f.detail == "missing Secure" for f in findings)
