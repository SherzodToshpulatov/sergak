#!/usr/bin/env bash
# Faqat dev: lokal sergak dev bazasini tozalaydi va qayta to'ldiradi.
#
#   SERGAK_API_ENV=dev \
#   SERGAK_API_DATABASE_URL=postgresql+psycopg://sergak:PAROL@localhost:5432/sergak \
#       scripts/dev_reset_db.sh --yes
#
# Bosqichlar:
#   1. DROP SCHEMA public CASCADE; CREATE SCHEMA public — baza egasining huquqi
#      yetadi: baza o'chirilmaydi, rol huquqlari o'zgartirilmaydi;
#   2. sergak-api migrate;
#   3. review/*.badssl.com.json -> research hovuzi (import-research, disclosure=open),
#      keyin shu partiya import-research --reanalyze bilan: sxema 2 skanlar joyida
#      joriy qoidalar bilan tarmoqsiz qayta baholanadi (status/q farqi bo'lsa rad);
#   4. scripts/dev_seed_scan.py — /skan uchun public dev skani (source=dev,
#      /stats'ga kirmaydi).
#
# Himoyalar — birortasi bajarilmasa chiqish kodi 3, bazaga ulanilmaydi:
#   - SERGAK_API_ENV=dev va lokal baza (sergak_api/devmode.py: require_dev);
#   - baza PostgreSQL (SQLite emas);
#   - baza SERGAK_TEST_DATABASE_URL bilan bir xil emas.
# --yes berilmasa, baza nomi ko'rsatiladi va hech narsa qilinmaydi (chiqish kodi 4).
# Tarmoqqa chiqilmaydi: worker ishga tushirilmaydi, qayta baholash saqlangan dalil ustida.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PY="${PYTHON:-$ROOT/.venv/bin/python}"
cd "$ROOT"
export PYTHONPATH="$ROOT:$ROOT/api${PYTHONPATH:+:$PYTHONPATH}"

YES=0
for arg in "$@"; do
  case "$arg" in
    --yes) YES=1 ;;
    *) echo "Foydalanish: scripts/dev_reset_db.sh [--yes]" >&2; exit 2 ;;
  esac
done

# 0. Himoyalar (bazaga ulanmasdan)
DB="$("$PY" - <<'PYEOF'
import os
import sys

from sqlalchemy.engine import make_url

from sergak_api.config import Settings
from sergak_api.devmode import DevOnly, require_dev, same_database


def refuse(msg):
    print(f"Xato: {msg} — baza o'zgartirilmadi", file=sys.stderr)
    sys.exit(3)


s = Settings()
try:
    require_dev(s, "dev_reset_db")
except DevOnly as e:
    refuse(str(e))
url = make_url(s.database_url)
if url.get_backend_name() != "postgresql" or not url.database:
    refuse(f"faqat PostgreSQL dev bazasi uchun (berilgan: {url.get_backend_name()})")
test_url = os.environ.get("SERGAK_TEST_DATABASE_URL")
if test_url and same_database(s.database_url, test_url):
    refuse("SERGAK_API_DATABASE_URL test bazasi (SERGAK_TEST_DATABASE_URL) bilan bir xil")
print(f"{url.database} ({url.host or 'localhost'}:{url.port or 5432})")
PYEOF
)"

if [ "$YES" != 1 ]; then
  echo "dev_reset_db: '$DB' bazasidagi BARCHA ma'lumot o'chiriladi (public sxemasi)." >&2
  echo "Davom etish uchun: scripts/dev_reset_db.sh --yes" >&2
  exit 4
fi

api() { "$PY" -c 'import sys; from sergak_api.cli import main; sys.exit(main(sys.argv[1:]))' "$@"; }

echo "1/4 $DB: public sxemasi qayta yaratilmoqda" >&2
"$PY" - <<'PYEOF'
from sqlalchemy import create_engine, text

from sergak_api.config import Settings

with create_engine(Settings().database_url).begin() as c:
    c.execute(text("DROP SCHEMA public CASCADE"))
    c.execute(text("CREATE SCHEMA public"))
PYEOF

echo "2/4 migratsiya" >&2
api migrate

echo "3/4 review/ -> research hovuzi (--reanalyze)" >&2
POOL="$(mktemp --suffix=.jsonl)"
trap 'rm -f "$POOL"' EXIT
"$PY" - "$POOL" <<'PYEOF'
import json
import sys
from pathlib import Path

with open(sys.argv[1], "w", encoding="utf-8") as out:
    for p in sorted(Path("review").glob("*.badssl.com.json")):
        report = json.loads(p.read_text(encoding="utf-8"))
        out.write(json.dumps({"report": report, "sector": "sinov",
                              "vantage": "review/ lokal skani"}, ensure_ascii=False) + "\n")
PYEOF
api import-research "$POOL" --disclosure open \
    --note "dev_reset_db: review/ ochiq sinov saytlari (faqat lokal dev)" >/dev/null
api import-research "$POOL" --reanalyze >/dev/null

echo "4/4 dev_seed_scan (/skan)" >&2
"$PY" scripts/dev_seed_scan.py frontend/tests/fixtures/reports/incomplete-chain.sinov.example.json

echo "tayyor: $DB" >&2
