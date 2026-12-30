import requests

from ..models import HeaderFinding
from ..scope import check_scope

SECURITY_HEADERS = ["Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options"]
LEAK_HEADERS = ["Server", "X-Powered-By"]
COOKIE_FLAGS = ["Secure", "HttpOnly", "SameSite"]
HSTS = "Strict-Transport-Security"
TIMEOUT = 10


def expected_headers(url):
    if url.lower().startswith("https://"):
        return SECURITY_HEADERS + [HSTS]
    return SECURITY_HEADERS


def cookie_name(cookie):
    return cookie.split(";")[0].split("=")[0].strip()


def missing_cookie_flags(cookie):
    attributes = [part.split("=")[0].strip().lower() for part in cookie.split(";")[1:]]
    return [flag for flag in COOKIE_FLAGS if flag.lower() not in attributes]


def scan(url):
    check_scope(url)
    resp = requests.get(url, timeout=TIMEOUT)
    raw_cookies = []
    for step in resp.history + [resp]:
        raw_cookies.extend(step.raw.headers.getlist("Set-Cookie"))
    findings = []
    for name in expected_headers(resp.url):
        if name not in resp.headers:
            findings.append(HeaderFinding(type="MISSING", header=name))
    for name in LEAK_HEADERS:
        if name in resp.headers:
            findings.append(HeaderFinding(type="LEAK", header=name, detail=resp.headers[name]))
    for cookie in raw_cookies:
        for flag in missing_cookie_flags(cookie):
            finding = HeaderFinding(type="WEAK", cookie=cookie_name(cookie), detail=f"missing {flag}")
            if finding not in findings:
                findings.append(finding)
    return resp.url, resp.status_code, findings
