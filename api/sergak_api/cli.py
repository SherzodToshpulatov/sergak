"""`sergak-api` buyrug'i.

    sergak-api migrate
    sergak-api import-research research/pool.jsonl [--replace] [--disclosure open --note "..."]
                               [--reanalyze [--allow-rules-diff]] [--update-sector]
    sergak-api set-disclosure example.uz open --note "egasi rozilik berdi"
    sergak-api check-image
    sergak-api release        # deploy release bosqichi: check-image, keyin migrate
    sergak-api serve-all      # API va worker — bitta dyno'da ikki jarayon (supervisor.py)
"""
from __future__ import annotations

import argparse
import json
import sys

# Og'ir importlar (pydantic, SQLAlchemy, yadro) — faqat kerakli buyruqda: `serve-all`
# supervisor jarayoni yengil qolsin (Heroku Eco dyno — 512 MB, bolalar bilan birga).


def get_settings():
    from sergak_api.config import get_settings as _get_settings
    return _get_settings()


def _cmd_migrate(args) -> int:
    from sergak_api.migrate import upgrade
    upgrade(get_settings().database_url)
    print("migratsiyalar qo'llandi", file=sys.stderr)
    return 0


RESEARCH_IMPORT_DISABLED = 3


def _cmd_import(args, session_factory) -> int:
    from sergak_api.importer import ImportRejected, import_research, summary_text
    try:
        from sergak_api.devmode import dev_allowed
        result = import_research(session_factory, args.path, disclosure=args.disclosure,
                                 note=args.note, replace=args.replace,
                                 allow_test_hosts=dev_allowed(get_settings()),
                                 reanalyze=args.reanalyze,
                                 allow_rules_diff=args.allow_rules_diff,
                                 update_sector=args.update_sector)
    except ImportRejected as e:
        print(f"Xato: {e}", file=sys.stderr)
        return 1
    print(json.dumps(result, ensure_ascii=False, indent=2))
    print(summary_text(result), file=sys.stderr)
    return 0 if not result["skipped"] else 2


def _cmd_set_disclosure(args, session_factory) -> int:
    from sergak_api.sites import set_disclosure
    with session_factory() as s:
        try:
            change = set_disclosure(s, args.domain, args.value, args.note, pool=args.pool)
        except (ValueError, LookupError) as e:
            print(f"Xato: {e}", file=sys.stderr)
            return 1
        s.commit()
        print(f"{args.domain}: {change.old} -> {change.new} ({change.changed_at:%Y-%m-%d %H:%M} UTC)",
              file=sys.stderr)
    return 0


def _cmd_check_image(args) -> int:
    from sergak_api.passive import check_image
    problems = check_image()
    for p in problems:
        print(f"XATO: {p}", file=sys.stderr)
    if not problems:
        print("image tekshiruvi: faqat passiv komponentlar (sergak_active yo'q)", file=sys.stderr)
    return 1 if problems else 0


def _cmd_release(args) -> int:
    """Heroku release phase: avval passivlik (image'da aktiv komponent bo'lsa —
    deploy to'xtaydi, migratsiya qo'llanmaydi), keyin Alembic migratsiyalari."""
    if _cmd_check_image(args) != 0:
        return 1
    return _cmd_migrate(args)


def main(argv=None, session_factory=None) -> int:
    p = argparse.ArgumentParser(prog="sergak-api")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("migrate", help="Alembic migratsiyalarini qo'llash")

    pi = sub.add_parser("import-research", help="research hovuzini (pool.jsonl) import qilish")
    pi.add_argument("path")
    pi.add_argument("--disclosure", choices=("open", "anonymized"), default="anonymized",
                    help="yangi saytlar uchun (standart: anonymized)")
    pi.add_argument("--note", default=None, help="disclosure=open uchun majburiy")
    pi.add_argument("--replace", action="store_true",
                    help="butun research hovuzini shu partiya bilan almashtirish "
                         "(qisman qo'shish mumkin emas)")
    pi.add_argument("--reanalyze", action="store_true",
                    help="mavjud research skanlarini joyida qayta baholash (tarmoqsiz; "
                         "skan id'si va attempts o'zgarmaydi); moslanmagan yozuv yoki "
                         "status/q farqi bo'lsa partiya rad etiladi")
    pi.add_argument("--allow-rules-diff", action="store_true",
                    help="--reanalyze dagi status/q farqlarini ataylab qabul qilish "
                         "(yangi qoidalar versiyasi uchun); farqlar jurnalga yoziladi")
    pi.add_argument("--update-sector", action="store_true",
                    help="bazadagi sektor partiyadagidan farq qilsa ataylab yangilash "
                         "(aks holda partiya rad etiladi); o'zgarishlar jurnalga yoziladi")

    pd = sub.add_parser("set-disclosure", help="saytning disclosure holatini o'zgartirish")
    pd.add_argument("domain")
    pd.add_argument("value", choices=("open", "anonymized"))
    pd.add_argument("--note", required=True, help="o'zgarish sababi (majburiy)")
    pd.add_argument("--pool", choices=("research", "public"), default="research")

    sub.add_parser("check-image", help="image'da aktiv komponent yo'qligini tekshirish")
    sub.add_parser("release", help="deploy release bosqichi: check-image, keyin migrate")
    sub.add_parser("serve-all", help="API (uvicorn) va arq worker'ni ikki jarayon sifatida "
                                     "ishga tushirish va kuzatish ($PORT)")
    args = p.parse_args(argv)

    if args.cmd == "import-research" and args.disclosure == "open" and not (args.note or "").strip():
        p.error("--disclosure open uchun --note majburiy")
    if args.cmd == "migrate":
        return _cmd_migrate(args)
    if args.cmd == "check-image":
        return _cmd_check_image(args)
    if args.cmd == "release":
        return _cmd_release(args)
    if args.cmd == "serve-all":
        from sergak_api.supervisor import serve_all
        return serve_all()
    if args.cmd == "import-research" and not get_settings().research_import:
        # Bazaga ulanilmaydi: bu muhitda (Heroku) research hovuzi umuman yuritilmaydi.
        print("Xato: research importi bu muhitda o'chirilgan "
              "(SERGAK_API_RESEARCH_IMPORT=false)", file=sys.stderr)
        return RESEARCH_IMPORT_DISABLED
    if session_factory is None:
        from sergak_api.db import make_session_factory
        session_factory = make_session_factory(get_settings().database_url)
    if args.cmd == "import-research":
        return _cmd_import(args, session_factory)
    return _cmd_set_disclosure(args, session_factory)


if __name__ == "__main__":
    raise SystemExit(main())
