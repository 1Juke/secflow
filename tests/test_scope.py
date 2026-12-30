import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from mcp_server.scope import ScopeError, allowed_hosts, check_scope, scoped_get


def test_allows_localhost():
    assert check_scope("http://localhost:8080/") == "localhost"
    assert check_scope("http://127.0.0.1/") == "127.0.0.1"


def test_refuses_external():
    with pytest.raises(ScopeError):
        check_scope("http://example.com/")


def test_env_override(monkeypatch):
    monkeypatch.setenv("SECFLOW_ALLOWED_HOSTS", "lab.test, localhost")
    assert "lab.test" in allowed_hosts()
    assert check_scope("http://lab.test/") == "lab.test"


class _RedirectHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        # An in-scope host (localhost) tries to redirect the client to an
        # out-of-scope host (a link-local cloud-metadata address).
        self.send_response(302)
        self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
        self.send_header("Content-Length", "0")
        self.end_headers()


def test_redirect_out_of_scope_is_refused(monkeypatch):
    # Regression test for the redirect scope-bypass: scoped_get must re-check
    # the scope on every hop and refuse before requesting the out-of-scope host.
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost,169.254.169.254")
    monkeypatch.setenv("no_proxy", "127.0.0.1,localhost,169.254.169.254")
    httpd = HTTPServer(("127.0.0.1", 0), _RedirectHandler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        with pytest.raises(ScopeError):
            scoped_get(f"http://127.0.0.1:{httpd.server_port}/", timeout=5)
    finally:
        httpd.shutdown()
        httpd.server_close()
