import pytest

from mcp_server.scope import ScopeError, check_scope


@pytest.mark.parametrize("url", [
    "http://127.0.0.2:9000\\@localhost/",
    "http://localhost@127.0.0.2:9000/",
    "http://localhost\t@127.0.0.2/",
    "ftp://localhost/",
    "file:///etc/passwd",
])
def test_bypass_urls_are_refused(url):
    with pytest.raises(ScopeError):
        check_scope(url)


def test_plain_localhost_still_allowed():
    assert check_scope("http://localhost:8080/path") == "localhost"
    assert check_scope("http://127.0.0.1/") == "127.0.0.1"
