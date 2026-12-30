import os
from urllib.parse import urljoin, urlparse

import requests

DEFAULT_ALLOWED_HOSTS = ["localhost", "127.0.0.1"]
MAX_REDIRECTS = 5


class ScopeError(Exception):
    pass


def allowed_hosts():
    env = os.getenv("SECFLOW_ALLOWED_HOSTS")
    if env:
        return [h.strip() for h in env.split(",") if h.strip()]
    return list(DEFAULT_ALLOWED_HOSTS)


def check_scope(target):
    host = urlparse(target).hostname
    hosts = allowed_hosts()
    if host not in hosts:
        raise ScopeError(f"{host!r} is not in the allowed scope ({', '.join(hosts)}). Refusing.")
    return host


def scoped_get(url, *, timeout, max_redirects=MAX_REDIRECTS, **kwargs):
    """GET that re-checks the scope on every redirect hop.

    requests follows redirects by default, so checking only the initial URL
    is not enough: an in-scope host could redirect the request to an
    out-of-scope one. This follows redirects manually and refuses the moment
    a hop leaves the allowlist, before that request is ever sent. Returns the
    final response and the list of every response in the chain (so callers can
    collect cookies set during a redirect).
    """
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
