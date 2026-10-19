"""scripts/dev_reset_db.sh himoyalari: dev bo'lmasa, baza lokal bo'lmasa, SQLite,
test bazasi yoki --yes yo'q — skript bazaga ulanmasdan to'xtaydi.

URL'lardagi bazalar mavjud emas (port 1): himoya o'tkazib yuborilsa, ulanish xatosi
boshqa chiqish kodi beradi — test buni ham ushlaydi."""
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "dev_reset_db.sh"
LOCAL = "postgresql+psycopg://u:p@localhost:1/sergak_dev_reset_guard"


def run(*args, **env):
    clean = {k: v for k, v in os.environ.items()
             if not k.startswith("SERGAK_API_") and k != "SERGAK_TEST_DATABASE_URL"}
    return subprocess.run(["bash", str(SCRIPT), *args], capture_output=True, text=True,
                          env={**clean, "PYTHON": sys.executable, **env}, timeout=60)


@pytest.mark.parametrize("env,match", [
    ({"SERGAK_API_DATABASE_URL": LOCAL}, "SERGAK_API_ENV=dev"),                     # production
    ({"SERGAK_API_ENV": "production", "SERGAK_API_DATABASE_URL": LOCAL}, "SERGAK_API_ENV=dev"),
    ({"SERGAK_API_ENV": "dev",
      "SERGAK_API_DATABASE_URL": "postgresql+psycopg://u:p@db.example.org:1/sergak"}, "lokal"),
    ({"SERGAK_API_ENV": "dev", "SERGAK_API_DATABASE_URL": "sqlite:///dev.db"}, "PostgreSQL"),
    ({"SERGAK_API_ENV": "dev", "SERGAK_API_DATABASE_URL": LOCAL,
      "SERGAK_TEST_DATABASE_URL": LOCAL.replace("u:p", "t:x").replace("localhost", "127.0.0.1")},
     "test bazasi"),
])
def test_refused(env, match):
    r = run("--yes", **env)
    assert r.returncode == 3, r.stderr
    assert match in r.stderr and "baza o'zgartirilmadi" in r.stderr
    assert "1/4" not in r.stderr


def test_requires_yes():
    r = run(SERGAK_API_ENV="dev", SERGAK_API_DATABASE_URL=LOCAL)
    assert r.returncode == 4, r.stderr
    assert "sergak_dev_reset_guard" in r.stderr and "--yes" in r.stderr
    assert "1/4" not in r.stderr


def test_unknown_argument():
    assert run("--force", SERGAK_API_ENV="dev", SERGAK_API_DATABASE_URL=LOCAL).returncode == 2
