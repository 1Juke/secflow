import os
from urllib.parse import urlparse

DEFAULT_ALLOWED_HOSTS = ["localhost", "127.0.0.1"]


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
