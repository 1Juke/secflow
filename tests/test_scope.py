import pytest

from mcp_server.scope import ScopeError, allowed_hosts, check_scope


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
