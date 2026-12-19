"""Static checks of the synthetic nginx targets and their files."""
from __future__ import annotations

import re

from conftest import TESTBED, require_or_skip

CONF = (TESTBED / "nginx" / "synthetic.conf").read_text(encoding="utf-8")
ROOT = TESTBED / "synthetic"
PORTS = {"split-www": 8201, "home-only": 8202, "bare-404": 8203, "leaky": 8204,
         "cors-reflect": 8205, "consistent": 8206, "rate-limited": 8207, "methods": 8208,
         "verbose": 8209, "blog-inherit": 8210, "stricter-csp": 8211,
         "csp-unsafe-inline": 8212, "cookie-inner": 8213}


def block(port):
    """Text of the server block(s) listening on `port`."""
    out = []
    for m in re.finditer(r"server \{(.*?)\n\}", CONF, re.S):
        if re.search(rf"listen {port}\b", m.group(1)):
            out.append(m.group(1))
    assert out, port
    return "\n".join(out)


def test_ports_match_ground_truth(gt):
    for site, port in PORTS.items():
        t = gt["targets"][f"synthetic-{site}"]
        assert t["origin"].endswith(f":{port}")
        block(port)


def test_every_target_identifies_itself():
    for site, port in PORTS.items():
        assert f'X-Sergak-Testbed "{site}' in block(port)


def test_methods_target_declares_but_cannot_perform_put_delete():
    b = block(8208)
    assert 'add_header Allow "PUT, DELETE" always;' in b
    assert "return 204;" in b
    for forbidden in ("dav_methods", "proxy_pass", "fastcgi_pass", "client_body_in_file"):
        assert forbidden not in CONF


def test_verbose_target_serves_a_static_trace():
    b = block(8209)
    assert "error_page 400 404 =500 /trace.html;" in b and "internal;" in b
    trace = (ROOT / "verbose" / "trace.html").read_text(encoding="utf-8")
    assert "Traceback (most recent call last)" in trace
    assert "/srv/sergak-testbed/" in trace


def test_no_target_contains_secrets_or_real_paths():
    for path in ROOT.rglob("*"):
        if path.is_file():
            text = path.read_text(encoding="utf-8")
            assert not re.search(r"(?i)(password|secret|api[_-]?key|token)\s*=", text), path
            assert "/home/" not in text and "/var/www/" not in text, path


def test_leaky_and_cors_configuration():
    leaky = block(8204)
    assert "alias /srv/synthetic/leaky/dot-git/HEAD;" in leaky
    assert "alias /srv/synthetic/leaky/dot-env;" in leaky
    assert "autoindex on;" in leaky
    assert (ROOT / "leaky" / "dot-git" / "HEAD").read_text() == "ref: refs/heads/main\n"
    assert '<a href="/uploads/notes.html">' in (ROOT / "leaky" / "index.html").read_text()
    cors = block(8205)
    assert "Access-Control-Allow-Origin $http_origin always;" in cors
    assert 'Access-Control-Allow-Credentials "true" always;' in cors


def test_header_policy_per_target():
    assert "security-headers-success-only.conf" in block(8203)
    assert "security-headers-always.conf" not in block(8203)
    home_only = block(8202)
    assert home_only.count("security-headers-always.conf") == 1   # /index.html only
    split = block(8201)
    assert "server_name split.sergak.test;" in split and "www.split.sergak.test" in split
    assert "limit_req zone=sergak_testbed_rl burst=2 nodelay;" in block(8207)
    assert "limit_req_status 429;" in block(8207)


def test_synthetic_bodies_match_plugin_signatures():
    require_or_skip("sergak_active", "TESTBED_REQUIRE_PLUGIN")
    from sergak_active import rules
    head = (ROOT / "leaky" / "dot-git" / "HEAD").read_bytes()
    env = (ROOT / "leaky" / "dot-env").read_bytes()
    files = {path: (pattern, html_ok) for path, _, pattern, html_ok in rules.EXPOSED_FILES}
    assert rules.file_signature_matches(*files["/.git/HEAD"], 200, head)
    assert rules.file_signature_matches(*files["/.env"], 200, env)
    trace = (ROOT / "verbose" / "trace.html").read_bytes()
    assert rules.first_signature(trace, rules.ERROR_SIGNATURES) == "python_traceback"
    assert set(rules.DANGEROUS_METHODS) & set(rules.declared_methods(["PUT, DELETE"]))
    for site in PORTS:
        for page in (ROOT / site).glob("*.html"):
            if page.name != "trace.html":
                assert rules.first_signature(page.read_bytes(), rules.ERROR_SIGNATURES) is None


# --- T_cov(page) targets: nginx add_header inheritance --------------------------------

def locations(port):
    """{location spec: body} of the server block on `port`."""
    return {m.group(1).strip(): m.group(2)
            for m in re.finditer(r"location ([^{]+)\{(.*?)\n    \}", block(port), re.S)}


def test_every_location_with_add_header_keeps_the_identification_header():
    for site, port in PORTS.items():
        for spec, body in locations(port).items():
            if "add_header" in body:
                assert f'X-Sergak-Testbed "{site}' in body, (site, spec)


def test_blog_location_loses_the_server_level_headers():
    loc = locations(8210)
    assert list(loc) == ["/blog/"]
    assert "add_header" in loc["/blog/"] and "include" not in loc["/blog/"]
    assert "security-headers-always.conf" in block(8210)


def test_inner_csp_locations_replace_only_the_csp():
    def headers(name):
        text = (TESTBED / "nginx" / "snippets" / f"security-headers-{name}.conf").read_text()
        return dict(re.findall(r'^add_header\s+(\S+)\s+"([^"]*)" always;', text, re.M))
    always = headers("always")
    for name, port in (("strict-csp", 8211), ("csp-unsafe-inline", 8212)):
        other = headers(name)
        assert set(other) == set(always)
        assert {k for k in always if always[k] != other[k]} == {"Content-Security-Policy"}
        assert f"security-headers-{name}.conf" in locations(port)[r"~ ^/page-[1-6]\.html$"]
    assert "'unsafe-inline'" in headers("csp-unsafe-inline")["Content-Security-Policy"]
    assert headers("strict-csp")["Content-Security-Policy"].startswith("default-src 'none'")


def test_cookie_locations_differ_only_in_httponly():
    loc = locations(8213)
    one, two = loc["= /page-1.html"], loc["= /page-2.html"]
    assert "security-headers-always.conf" in one and "security-headers-always.conf" in two
    c1 = re.search(r'Set-Cookie "([^"]*)"', one).group(1)
    c2 = re.search(r'Set-Cookie "([^"]*)"', two).group(1)
    assert c1.replace(" HttpOnly;", "") == c2 and "HttpOnly" not in c2
    assert c1.startswith("sgk_sid=")      # session-like name: core requires HttpOnly


def test_emulation_reads_the_real_snippets():
    import tcov_sites
    assert ("Content-Security-Policy", "default-src 'self'") in tcov_sites.ALWAYS
    assert len(tcov_sites.ALWAYS) == len(tcov_sites.STRICT) == len(tcov_sites.INLINE) == 6
