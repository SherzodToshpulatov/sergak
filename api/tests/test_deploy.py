"""Deploy (Heroku): sozlamalar, X-Forwarded-For/Proto, global limit, release, research importi."""
import re
import sys
import types
from datetime import timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import select, update

from sergak_api import cli
from sergak_api.app import create_app
from sergak_api.config import Settings, normalize_database_url
from sergak_api.limits import client_ip
from sergak_api.models import Scan
from sergak_api.queue import redis_settings

ROOT = Path(__file__).resolve().parents[2]
ENV_NAMES = ("DATABASE_URL", "REDIS_URL", "KEY_VALUE_URL", "SERGAK_API_DATABASE_URL",
             "SERGAK_API_REDIS_URL", "SERGAK_API_REQUIRE_TLS", "SERGAK_API_CORS_ORIGINS",
             "SERGAK_API_RESEARCH_IMPORT", "SERGAK_API_REDIS_TLS_VERIFY")


@pytest.fixture
def env(monkeypatch):
    for n in ENV_NAMES:
        monkeypatch.delenv(n, raising=False)

    def set_(**kw):
        for k, v in kw.items():
            monkeypatch.setenv(k, v)
        return Settings()
    return set_


# --- Sozlamalar: Heroku nomlari, TLS, CORS ---------------------------------

def test_heroku_names_and_tls(env):
    s = env(DATABASE_URL="postgres://u:p@db.example:5432/d", KEY_VALUE_URL="rediss://:x@kv.example:6380",
            SERGAK_API_REQUIRE_TLS="true", SERGAK_API_CORS_ORIGINS="https://sergak.vercel.app")
    assert s.database_url == "postgresql+psycopg://u:p@db.example:5432/d?sslmode=require"
    assert s.redis_url == "rediss://:x@kv.example:6380"
    assert s.cors_origins == ["https://sergak.vercel.app"]


def test_prefixed_names_win(env):
    s = env(DATABASE_URL="postgres://a@h/heroku", SERGAK_API_DATABASE_URL="sqlite://",
            REDIS_URL="redis://r1", KEY_VALUE_URL="redis://r2")
    assert s.database_url == "sqlite://"
    assert s.redis_url == "redis://r1"                     # REDIS_URL KEY_VALUE_URL dan oldin


@pytest.mark.parametrize("url,expected", [
    ("postgres://u:p@h/d?sslmode=verify-full", "postgresql+psycopg://u:p@h/d?sslmode=verify-full"),
    ("postgresql+psycopg://u:p@h/d", "postgresql+psycopg://u:p@h/d?sslmode=require"),
])
def test_sslmode_kept_or_added(url, expected):
    assert normalize_database_url(url, require_tls=True) == expected


@pytest.mark.parametrize("url", ["postgres://u:p@h/d?sslmode=disable",
                                 "postgres://u:p@h/d?sslmode=prefer", "sqlite:///x.db"])
def test_weak_database_tls_rejected(url):
    with pytest.raises(ValueError):
        normalize_database_url(url, require_tls=True)


def test_sqlite_untouched_without_tls():
    assert normalize_database_url("sqlite:///./x.db") == "sqlite:///./x.db"
    assert normalize_database_url("sqlite://") == "sqlite://"


def test_plain_redis_rejected_with_tls(env):
    with pytest.raises(ValidationError, match="rediss"):
        env(DATABASE_URL="postgres://u:p@h/d", REDIS_URL="redis://h:6379",
            SERGAK_API_REQUIRE_TLS="true")


def test_error_does_not_leak_database_password(env):
    with pytest.raises(ValidationError) as e:
        env(DATABASE_URL="postgres://u:MAXFIY-PAROL@h/d?sslmode=disable",
            REDIS_URL="rediss://h", SERGAK_API_REQUIRE_TLS="true")
    assert "MAXFIY-PAROL" not in str(e.value)


@pytest.mark.parametrize("origins", ["*", "https://*.vercel.app", "https://a.example/",
                                     "https://a.example/app", "a.example", '["*"]'])
def test_cors_only_exact_origins(env, origins):
    with pytest.raises(ValidationError, match="CORS_ORIGINS"):
        env(SERGAK_API_CORS_ORIGINS=origins)


def test_cors_https_only_with_tls(env):
    with pytest.raises(ValidationError, match="https"):
        env(DATABASE_URL="postgres://u@h/d", REDIS_URL="rediss://h",
            SERGAK_API_REQUIRE_TLS="true", SERGAK_API_CORS_ORIGINS="http://a.example")


def test_cors_list_forms(env):
    assert env(SERGAK_API_CORS_ORIGINS='["https://a.example", "http://localhost:5173"]').cors_origins \
        == ["https://a.example", "http://localhost:5173"]
    assert env(SERGAK_API_CORS_ORIGINS="https://a.example, https://b.example:8443").cors_origins \
        == ["https://a.example", "https://b.example:8443"]


def test_cors_header_only_for_listed_origin(client):
    ok = client.get("/health", headers={"Origin": "http://localhost:5173"})
    assert ok.headers["access-control-allow-origin"] == "http://localhost:5173"
    other = client.get("/health", headers={"Origin": "https://boshqa.example"})
    assert "access-control-allow-origin" not in other.headers


def test_redis_tls_verify_flag():
    s = Settings(redis_url="rediss://:p@kv.example:6380", redis_tls_verify=False)
    rs = redis_settings(s)
    assert rs.ssl and rs.ssl_cert_reqs == "none"
    strict = redis_settings(Settings(redis_url="rediss://kv.example:6380"))
    assert strict.ssl and strict.ssl_cert_reqs == "required"
    assert not redis_settings(Settings(redis_url="redis://localhost:6379")).ssl


# --- X-Forwarded-For: oxirgi qiymat ----------------------------------------

@pytest.mark.parametrize("xff,expected", [
    ("198.51.100.7", "198.51.100.7"),
    ("6.6.6.6, 198.51.100.7", "198.51.100.7"),              # mijoz soxta qiymat qo'shgan
    ("6.6.6.6,7.7.7.7 ,  198.51.100.7", "198.51.100.7"),
    ("2001:db8::1", "2001:db8::1"),
    ("6.6.6.6, soxta", "10.0.0.1"),                         # oxirgisi IP emas — ulanish manzili
    ("", "10.0.0.1"),
])
def test_client_ip_last_forwarded_value(xff, expected):
    assert client_ip({"x-forwarded-for": xff}, "10.0.0.1", True) == expected


def test_client_ip_ignores_header_without_trust():
    assert client_ip({"x-forwarded-for": "198.51.100.7"}, "10.0.0.1", False) == "10.0.0.1"


def test_spoofed_forwarded_for_does_not_bypass_ip_limit(settings, session_factory, queue):
    """Mijoz har so'rovda boshqa soxta XFF yuboradi; Heroku router oxiriga haqiqiy
    IP'ni qo'shadi — limit haqiqiy IP bo'yicha ishlaydi."""
    trusting = settings.model_copy(update={"trust_proxy": True})
    with TestClient(create_app(trusting, session_factory, queue)) as c:
        codes = [c.post("/scan", json={"url": f"https://s{i}.uz"},
                        headers={"X-Forwarded-For": f"203.0.113.{i}, 198.51.100.7"}).status_code
                 for i in range(4)]
        assert codes == [202, 202, 202, 429]
        # boshqa haqiqiy IP — o'z limiti
        r = c.post("/scan", json={"url": "https://t.uz"},
                   headers={"X-Forwarded-For": "203.0.113.1, 198.51.100.8"})
        assert r.status_code == 202
    with session_factory() as s:
        assert len(set(s.scalars(select(Scan.requester_ip_hash)))) == 2


# --- Global limit -----------------------------------------------------------

def test_global_limit_across_ips_and_domains(settings, session_factory, queue):
    cfg = settings.model_copy(update={"trust_proxy": True, "global_rate_limit_per_hour": 3,
                                      "rate_limit_per_hour": 100})
    with TestClient(create_app(cfg, session_factory, queue)) as c:
        for i, d in enumerate(("a.uz", "b.uz", "c.uz")):
            assert c.post("/scan", json={"url": f"https://{d}"},
                          headers={"X-Forwarded-For": f"198.51.100.{i}"}).status_code == 202
        r = c.post("/scan", json={"url": "https://d.uz"}, headers={"X-Forwarded-For": "198.51.100.50"})
        assert r.status_code == 429
        assert r.json()["detail"] == "tizim bo'yicha soatlik skanlar limiti tugadi"
        assert 1 <= int(r.headers["Retry-After"]) <= 3601
        # mavjud natijani qayta ishlatish — limitdan tashqari
        assert c.post("/scan", json={"url": "https://a.uz"}).status_code == 200
        with session_factory() as s:
            s.execute(update(Scan).values(created_at=Scan.created_at - timedelta(minutes=61)))
            s.commit()
        assert c.post("/scan", json={"url": "https://d.uz"}).status_code == 202
    assert len(queue.jobs) == 4


def test_global_limit_must_be_positive():
    with pytest.raises(ValidationError):
        Settings(global_rate_limit_per_hour=0)


# --- Release va research importi -------------------------------------------

def test_release_checks_then_migrates(monkeypatch, tmp_path):
    db = tmp_path / "r.db"
    monkeypatch.setattr(cli, "get_settings", lambda: Settings(database_url=f"sqlite:///{db}"))
    assert cli.main(["release"]) == 0
    assert db.exists()


def test_release_stops_on_active_component(monkeypatch, tmp_path, capsys):
    db = tmp_path / "r.db"
    monkeypatch.setattr(cli, "get_settings", lambda: Settings(database_url=f"sqlite:///{db}"))
    monkeypatch.setitem(sys.modules, "sergak_active", types.ModuleType("sergak_active"))
    assert cli.main(["release"]) == 1
    assert not db.exists()                                   # migratsiya qo'llanmadi
    assert "sergak_active" in capsys.readouterr().err


def test_research_import_disabled(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(cli, "get_settings", lambda: Settings(research_import=False))

    def no_db():
        raise AssertionError("bazaga ulanilmasligi kerak")
    pool = tmp_path / "pool.jsonl"
    pool.write_text("")
    assert cli.main(["import-research", str(pool)], session_factory=no_db) == 3
    assert "o'chirilgan" in capsys.readouterr().err


# --- heroku.yml va Dockerfile ----------------------------------------------

def test_heroku_yml():
    text = (ROOT / "heroku.yml").read_text(encoding="utf-8")
    assert re.search(r'SERGAK_API_RESEARCH_IMPORT:\s*"false"', text)
    assert re.search(r'SERGAK_API_REQUIRE_TLS:\s*"true"', text)
    assert "- sergak-api release" in text
    assert re.search(r"^  web: sergak-api serve-all$", text, re.M)
    assert re.search(r'SERGAK_API_WORKER_MAX_JOBS:\s*"2"', text)
    assert "arq sergak_api.worker.WorkerSettings" in text


def test_dockerfile_installs_only_core_and_api():
    text = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    copies = re.findall(r"^COPY (\S+)", text, re.M)
    assert copies == ["pyproject.toml", "LICENSE", "NOTICE", "sergak",
                      "api/pyproject.toml", "api/LICENSE", "api/NOTICE", "api/sergak_api"]
    assert "RUN sergak-api check-image" in text
    assert "ARG SERGAK_API_RESEARCH_IMPORT=true" in text


# --- Xavfsizlik header'lari --------------------------------------------------

API_HEADERS = {
    "content-security-policy": "default-src 'none'; frame-ancestors 'none'",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "permissions-policy": "camera=(), microphone=(), geolocation=()",
    "cross-origin-opener-policy": "same-origin",
}


def _assert_security_headers(r):
    for k, v in API_HEADERS.items():
        assert r.headers.get_list(k) == [v], k              # bitta, takrorsiz
    assert "server" not in r.headers


@pytest.mark.parametrize("method,path,kw", [
    ("get", "/health", {}),
    ("get", "/scan/00000000-0000-4000-8000-000000000000", {}),          # 404
    ("get", "/yoq", {}),                                                # marshrut yo'q
    ("post", "/scan", {"json": {"url": "https://a.uz", "mode": "x"}}),  # 422
    ("post", "/scan", {"json": {"url": "https://a.uz"}}),               # 202
    ("get", "/stats?pool=public", {}),
])
def test_security_headers_on_all_responses(client, method, path, kw):
    _assert_security_headers(getattr(client, method)(path, **kw))


def test_security_headers_on_429_and_cors_preflight(client):
    for d in ("a.uz", "b.uz", "c.uz"):
        client.post("/scan", json={"url": f"https://{d}"})
    r = client.post("/scan", json={"url": "https://d.uz"})
    assert r.status_code == 429
    _assert_security_headers(r)
    pre = client.options("/scan", headers={"Origin": "http://localhost:5173",
                                           "Access-Control-Request-Method": "POST"})
    assert pre.status_code == 200
    _assert_security_headers(pre)


def test_app_server_header_removed():
    """Ilova `Server` qo'ysa ham olib tashlanadi (uvicorn'niki — --no-server-header)."""
    import asyncio
    from sergak_api.app import SecurityHeaders

    async def inner(scope, receive, send):
        await send({"type": "http.response.start", "status": 200,
                    "headers": [(b"server", b"uvicorn/0.54.0"), (b"x-a", b"1")]})
    sent = []

    async def send(m):
        sent.append(m)
    asyncio.run(SecurityHeaders(inner)({"type": "http"}, None, send))
    names = [k for k, _ in sent[0]["headers"]]
    assert b"server" not in names and b"x-a" in names


def test_uvicorn_without_server_header():
    for f in ("heroku.yml", "Dockerfile", "docker-compose.yml"):
        text = (ROOT / f).read_text(encoding="utf-8")
        for line in text.splitlines():
            if "uvicorn --factory" in line and not line.lstrip().startswith("#"):
                assert "--no-server-header" in line, f


def test_acceptance_test_mirrors_api_headers():
    """tests/test_acceptance_scan.py dagi API_HEADERS ilovaning header'lari bilan bir xil."""
    from sergak_api.app import SECURITY_HEADERS
    text = (ROOT / "tests" / "test_acceptance_scan.py").read_text(encoding="utf-8")
    for name, value in SECURITY_HEADERS:
        assert value.decode() in text, name


# --- /docs va /redoc: faqat dev'da ----------------------------------------------

def test_docs_disabled_in_production(client):
    assert client.get("/docs").status_code == 404
    assert client.get("/redoc").status_code == 404
    r = client.get("/openapi.json")
    assert r.status_code == 200 and r.json()["info"]["title"] == "Sergak API"
    _assert_security_headers(r)


def test_docs_enabled_in_dev(settings, session_factory, queue):
    dev = settings.model_copy(update={"env": "dev"})
    with TestClient(create_app(dev, session_factory, queue)) as c:
        assert c.get("/docs").status_code == 200
        assert c.get("/redoc").status_code == 200
        assert c.get("/openapi.json").status_code == 200


# --- HTTP -> HTTPS: X-Forwarded-Proto (faqat TRUST_PROXY=true) -------------------

@pytest.fixture
def proxied(settings, session_factory, queue):
    trusting = settings.model_copy(update={"trust_proxy": True})
    with TestClient(create_app(trusting, session_factory, queue),
                    base_url="http://api.sergak.dev") as c:
        yield c


@pytest.mark.parametrize("method,path,location", [
    ("get", "/health", "https://api.sergak.dev/health"),
    ("get", "/stats?pool=public&x=%20y", "https://api.sergak.dev/stats?pool=public&x=%20y"),
    ("post", "/scan", "https://api.sergak.dev/scan"),
    ("get", "/scan/00000000-0000-4000-8000-000000000000",
     "https://api.sergak.dev/scan/00000000-0000-4000-8000-000000000000"),
    ("get", "/yo%27q/%D0%B0", "https://api.sergak.dev/yo%27q/%D0%B0"),
])
def test_http_redirected_with_308(proxied, method, path, location):
    kw = {"json": {"url": "https://a.uz"}} if method == "post" else {}
    r = getattr(proxied, method)(path, headers={"X-Forwarded-Proto": "http"},
                                 follow_redirects=False, **kw)
    assert r.status_code == 308 and r.headers["location"] == location
    assert r.content == b""
    _assert_security_headers(r)


def test_https_and_no_header_not_redirected(proxied):
    assert proxied.get("/health", headers={"X-Forwarded-Proto": "https"}).status_code == 200
    assert proxied.get("/health").status_code == 200                # header yo'q
    # oxirgi qiymat — ishonchli proksiniki (mijoz oldiga "http" qo'shgan)
    r = proxied.get("/health", headers={"X-Forwarded-Proto": "http, https"},
                    follow_redirects=False)
    assert r.status_code == 200
    r = proxied.get("/health", headers={"X-Forwarded-Proto": "https, HTTP"},
                    follow_redirects=False)
    assert r.status_code == 308


def test_post_redirect_creates_no_scan(proxied, session_factory):
    r = proxied.post("/scan", json={"url": "https://a.uz"},
                     headers={"X-Forwarded-Proto": "http"}, follow_redirects=False)
    assert r.status_code == 308
    with session_factory() as s:
        assert s.scalars(select(Scan)).all() == []


@pytest.mark.parametrize("host,location", [
    ("api.sergak.dev:80", "https://api.sergak.dev/health"),          # port tashlanadi
    ("API.Sergak.dev", "https://api.sergak.dev/health"),
    ("[2001:db8::1]:80", "https://[2001:db8::1]/health"),
])
def test_redirect_host_normalized(proxied, host, location):
    r = proxied.get("/health", headers={"X-Forwarded-Proto": "http", "Host": host},
                    follow_redirects=False)
    assert r.status_code == 308 and r.headers["location"] == location


@pytest.mark.parametrize("host", ["evil.uz/x", "a b", "a@b.uz", "", "-a.uz", "a.uz:"])
def test_redirect_bad_host_400(proxied, host):
    r = proxied.get("/health", headers={"X-Forwarded-Proto": "http", "Host": host},
                    follow_redirects=False)
    assert r.status_code == 400 and "location" not in r.headers
    _assert_security_headers(r)


def test_forwarded_proto_ignored_without_trust(client):
    r = client.get("/health", headers={"X-Forwarded-Proto": "http"}, follow_redirects=False)
    assert r.status_code == 200


# --- GET / va HEAD /: minimal JSON, redirect yo'q ---------------------------------

def test_root_minimal_json(client):
    r = client.get("/", follow_redirects=False)
    assert r.status_code == 200
    assert r.json() == {"service": "sergak-api", "web": "https://www.sergak.dev"}
    assert r.headers["content-type"].startswith("application/json")
    assert "location" not in r.headers
    _assert_security_headers(r)


def test_root_head(client):
    r = client.head("/", follow_redirects=False)
    assert r.status_code == 200 and r.content == b""
    assert r.headers["content-type"].startswith("application/json")
    _assert_security_headers(r)


def test_root_has_no_version_or_config(client, settings):
    text = client.get("/").text
    for leak in ("version", "rules", "schema", settings.vantage, "passive", "sqlite"):
        assert leak not in text


def test_root_cors_and_not_in_openapi(client):
    r = client.get("/", headers={"Origin": "http://localhost:5173"})
    assert r.headers["access-control-allow-origin"] == "http://localhost:5173"
    assert "/" not in client.get("/openapi.json").json()["paths"]


@pytest.mark.parametrize("method", ["get", "head"])
def test_root_http_redirected_308(proxied, method):
    r = getattr(proxied, method)("/", headers={"X-Forwarded-Proto": "http"}, follow_redirects=False)
    assert r.status_code == 308 and r.headers["location"] == "https://api.sergak.dev/"
    _assert_security_headers(r)
    r = getattr(proxied, method)("/", headers={"X-Forwarded-Proto": "https"}, follow_redirects=False)
    assert r.status_code == 200
