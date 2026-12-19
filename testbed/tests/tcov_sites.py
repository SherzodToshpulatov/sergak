"""In-process emulation of the T_cov(page) server blocks of testbed/nginx/synthetic.conf,
serving the real files from testbed/synthetic/<site>. Only response headers and bodies
matter for T_cov(page); the header sets are parsed from the real nginx snippets, so a
change to a snippet changes the emulation too.

This is a simplification of nginx: it checks that the evaluator reads real scanner
output correctly and that the ground-truth arithmetic holds. It is not evidence of how
the live nginx container behaves (that is the Docker run)."""
from __future__ import annotations

import re
from urllib.parse import unquote_plus, urlsplit

from conftest import TESTBED

SNIPPETS = TESTBED / "nginx" / "snippets"


def snippet(name: str) -> list:
    text = (SNIPPETS / f"security-headers-{name}.conf").read_text(encoding="utf-8")
    return [(m.group(1), m.group(2)) for m in
            re.finditer(r'^add_header\s+(\S+)\s+"([^"]*)"', text, re.M)]


ALWAYS, STRICT, INLINE = snippet("always"), snippet("strict-csp"), snippet("csp-unsafe-inline")
INNER = re.compile(r"^/page-[1-6]\.html$")

# Origin of every T_cov target (ground_truth.json) -> synthetic directory.
SITES = {"synthetic-consistent": "consistent", "synthetic-split-www": "split-www",
         "synthetic-home-only": "home-only", "synthetic-bare-404": "bare-404",
         "synthetic-blog-inherit": "blog-inherit", "synthetic-stricter-csp": "stricter-csp",
         "synthetic-csp-unsafe-inline": "csp-unsafe-inline",
         "synthetic-cookie-inner": "cookie-inner"}


def security_headers(site: str, path: str, host: str, found: bool) -> list:
    """Security headers nginx adds for this site, path, Host and status class."""
    if site == "split-www":
        return [] if host.startswith("www.") else ALWAYS
    if site == "home-only":
        return ALWAYS if path in ("/", "/index.html") else []
    if site == "bare-404":
        return ALWAYS if found else []          # add_header without 'always'
    if site == "blog-inherit":
        return [] if path.startswith("/blog/") else ALWAYS
    if site == "stricter-csp" and INNER.match(path):
        return STRICT
    if site == "csp-unsafe-inline" and INNER.match(path):
        return INLINE
    return ALWAYS


def extra_headers(site: str, path: str) -> list:
    if site == "cookie-inner" and path == "/page-1.html":
        return [("Set-Cookie", "sgk_sid=1; Path=/; HttpOnly; SameSite=Lax")]
    if site == "cookie-inner" and path == "/page-2.html":
        return [("Set-Cookie", "sgk_sid=1; Path=/; SameSite=Lax")]
    if site == "blog-inherit" and path.startswith("/blog/"):
        return [("Cache-Control", "no-cache")]
    return []


def tcov_app(site: str, response_cls):
    root = TESTBED / "synthetic" / site

    def app(method, target, headers, port):
        path = unquote_plus(urlsplit(target).path)
        host = {k.lower(): v for k, v in headers.items()}.get("host", "")
        rel = "index.html" if path == "/" else path.lstrip("/")
        file = root / rel
        found = method in ("GET", "HEAD") and ".." not in path and file.is_file()
        base = (security_headers(site, path, host, found) + extra_headers(site, path)
                + [("Content-Type", "text/html")])
        if found:
            return response_cls(200, base, file.read_bytes()), 0.0
        if method not in ("GET", "HEAD"):
            return response_cls(405, base, b"<html>405 Not Allowed</html>"), 0.0
        return response_cls(404, base, b"<html><center>404 Not Found</center></html>"), 0.0
    return app
