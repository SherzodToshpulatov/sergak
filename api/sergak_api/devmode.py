"""Dev ma'lumotlarini production va statistikadan ajratish.

  - SERGAK_API_ENV: "production" (standart) yoki "dev". Dev vositalari
    (scripts/dev_seed_scan.py) va sinov domenlari bilan research importi faqat
    ENV=dev VA lokal bazada ishlaydi.
  - dev_seed_scan yozgan skanlar source="dev" bilan belgilanadi; /stats ularni
    hisobga olmaydi (stats_service.latest_usable). Cooldown uchun ular odatdagidek
    ishlaydi — /skan sahifasi shu skanni qaytaradi.
"""
from __future__ import annotations

from sqlalchemy.engine import make_url

DEV_SOURCE = "dev"
LOCAL_HOSTS = {None, "", "localhost", "127.0.0.1", "::1"}

# Ochiq sinov saytlari va zaxira domenlar (scripts/review_hosts_allowlist.txt dagi
# test_sites va reserved toifalari): bunday domenlar research natijasi emas.
TEST_DOMAINS = ("badssl.com", "example.com", "example.net", "example.org")
TEST_TLDS = ("example", "test", "invalid", "localhost")


class DevOnly(RuntimeError):
    pass


def is_test_host(host: str | None) -> bool:
    h = (host or "").lower().rstrip(".")
    return (any(h == d or h.endswith("." + d) for d in TEST_DOMAINS)
            or h.rsplit(".", 1)[-1] in TEST_TLDS)


def is_local_db(database_url: str) -> bool:
    url = make_url(database_url)
    return url.get_backend_name() == "sqlite" or url.host in LOCAL_HOSTS


def same_database(a: str, b: str) -> bool:
    """Ikki URL bitta bazaga ishora qiladimi (parol va driver farqi hisobga olinmaydi)."""
    def key(u):
        backend = u.get_backend_name()
        if backend == "sqlite":
            return backend, u.database or ":memory:"
        host = "local" if u.host in LOCAL_HOSTS else u.host
        return backend, host, u.port or 5432, u.database
    return key(make_url(a)) == key(make_url(b))


def dev_allowed(settings) -> bool:
    return settings.env == "dev" and is_local_db(settings.database_url)


def require_dev(settings, what: str) -> None:
    if settings.env != "dev":
        raise DevOnly(f"{what} faqat dev muhitida: SERGAK_API_ENV=dev kerak "
                      f"(hozir {settings.env!r})")
    if not is_local_db(settings.database_url):
        raise DevOnly(f"{what} faqat lokal bazada (localhost/SQLite) ishlaydi")
