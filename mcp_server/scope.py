import os
import re
from urllib.parse import urljoin, urlparse

import requests
from urllib3.exceptions import LocationParseError
from urllib3.util import parse_url

DEFAULT_ALLOWED_HOSTS = ["localhost", "127.0.0.1"]
MAX_REDIRECTS = 5
ALLOWED_SCHEMES = ("http", "https")
_FORBIDDEN = re.compile(r"[\\\s\x00-\x1f\x7f]")


class ScopeError(Exception):
    pass


def allowed_hosts():
    env = os.getenv("SECFLOW_ALLOWED_HOSTS")
    if env:
        return [h.strip() for h in env.split(",") if h.strip()]
    return list(DEFAULT_ALLOWED_HOSTS)


def _host_of(target):
    if not isinstance(target, str) or _FORBIDDEN.search(target):
        raise ScopeError("Refusing a URL with whitespace, control characters or a backslash.")

    parsed = urlparse(target)
    try:
        connect = parse_url(target)
    except LocationParseError as exc:
        raise ScopeError(f"Could not parse the URL: {exc}") from exc

    if parsed.scheme.lower() not in ALLOWED_SCHEMES:
        raise ScopeError(f"Only http and https are allowed, not {parsed.scheme!r}.")
    if parsed.username is not None or parsed.password is not None or "@" in (parsed.netloc or ""):
        raise ScopeError("Refusing a URL that carries credentials (userinfo).")

    check_host = parsed.hostname
    connect_host = connect.host
    if not check_host or not connect_host:
        raise ScopeError("Could not read a host from the URL.")
    if check_host.lower() != connect_host.lower():
        raise ScopeError(
            f"Ambiguous URL: the scope check reads host {check_host!r} but the HTTP "
            f"client would connect to {connect_host!r}. Refusing."
        )
    return connect_host.lower()


def check_scope(target):
    host = _host_of(target)
    hosts = allowed_hosts()
    if host not in [h.lower() for h in hosts]:
        raise ScopeError(f"{host!r} is not in the allowed scope ({', '.join(hosts)}). Refusing.")
    return host


def scoped_get(url, *, timeout, max_redirects=MAX_REDIRECTS, **kwargs):
    """GET that re-checks the scope on every redirect hop, so an in-scope host
    cannot redirect the request to an off-scope one. Returns the final response
    and every response in the chain."""
    kwargs.pop("allow_redirects", None)
    responses = []
    for _ in range(max_redirects + 1):
        check_scope(url)
        resp = requests.get(url, timeout=timeout, allow_redirects=False, **kwargs)
        responses.append(resp)
        location = resp.headers.get("Location")
        if resp.is_redirect and location:
            url = urljoin(url, location)
            continue
        return resp, responses
    raise ScopeError(f"Too many redirects (more than {max_redirects}).")
