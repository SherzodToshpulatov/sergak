"""`sergak` buyrug'i. Faqat argumentlarni o'qiydi va natijani chiqaradi;
biznes mantiq yadroda.

    sergak passive https://example.uz
    sergak passive https://example.uz --json
    sergak passive http://localhost:8080 --allow-private   # lokal sinov stendi
    sergak passive https://example.uz --research --vantage Toshkent   # research hovuziga
                                    # (skan to'liq bo'lmasa yozilmaydi, chiqish kodi 4;
                                    #  canary tekshiruvi o'tmasa skan boshlanmaydi, kod 5)
    sergak stats research/pool.jsonl --by-sector           # statistika (tarmoqsiz)
    sergak active https://example.uz --scope example.uz    # sergak-active kerak
"""
from __future__ import annotations

import argparse
import json
import sys

from sergak.checks.base import Phase, Status, tls_chain_completed
from sergak import config, research
from sergak.engine import Engine

def _mark(f) -> str:
    if f.status == Status.MISSING:
        return "[ YO'Q ]"
    if f.status == Status.NOT_APPLICABLE:
        return "[  --  ]"
    if f.status == Status.NOT_MEASURED:
        return "[  ??  ]"
    if f.quality >= 1:
        return "[  OK  ]"
    return "[ ZAIF ]" if f.quality > 0 else "[ XATO ]"


def _short(text: str, limit: int = 58) -> str:
    return text if len(text) <= limit else text[:limit - 3] + "..."


def _print_report(rep) -> None:
    ev = rep.evidence
    v2, v1 = rep.scores["sergak-v2"], rep.scores["sergak-v1"]
    print(f"\nSkan: {ev.final_url}  (HTTP {ev.status_code})")
    if len(ev.redirect_chain) > 1:
        print("Redirect: " + " -> ".join(ev.redirect_chain))
    tls, dns = ev.tls or {}, ev.dns or {}
    if tls.get("issuer"):
        print(f"TLS: {tls.get('protocol')} {tls.get('cipher')}; sertifikat beruvchi: {tls['issuer']}")
    if not rep.http_tls_verified:
        reason = "; ".join(e.get("error", "") for e in ev.tls_errors[-1:])
        if tls_chain_completed(ev):
            print(f"DIQQAT: sertifikat tekshiruvdan o'tmadi ({reason}): server oraliq "
                  "sertifikatni yubormaydi. Zanjir AIA orqali ishonchli ildizgacha "
                  "quriladi — Chrome/Firefox sahifani ochadi, boshqa mijozlar ulanmaydi.")
        else:
            print(f"DIQQAT: sertifikat tekshiruvdan o'tmadi ({reason}). Header'lar "
                  "tekshiruvsiz ulanish orqali yig'ildi — brauzer foydalanuvchiga "
                  "xavfsizlik ogohlantirishi ko'rsatadi.")
    elif ev.tls_errors:
        print("DIQQAT: redirect zanjirida sertifikat xatosi: "
              + "; ".join(f"{e.get('url')}: {e.get('error')}" for e in ev.tls_errors))
    if tls.get("interception_suspected"):
        print("DIQQAT: sertifikat oraliq proksi (TLS inspeksiya) tomonidan berilgan bo'lishi "
              "mumkin — TLS natijalari saytni emas, proksini ifodalaydi va baholanmadi.")
    if dns and dns.get("reliable") is False:
        print(f"DIQQAT: DNS resolver ishonchsiz — {dns.get('unreliable_reason')}; "
              "DNS check'lari baholanmadi.")
    if not rep.complete:
        print("DIQQAT: skan to'liq emas — ayrim nazoratlarni o'lchab bo'lmadi ([  ??  ]). "
              "Ular ballga kirmaydi; natija research hovuziga yozilmaydi:")
        for f in rep.not_measured:
            print(f"    {f.check_id}: {_short(f.issues[0] if f.issues else '', 66)}")
    if not rep.valid:
        print(f"DIQQAT: {rep.invalid_reason} — xato yoki challenge sahifasi baholandi, "
              "natija saytni ifodalamasligi mumkin va statistikaga kiritilmaydi.")
    print("-" * 78)
    for f in rep.findings:
        q = f"q={f.quality:.2f}" if f.present else "      "
        detail = "; ".join(f.issues) if f.issues else (f.observed[0] if f.observed else "")
        print(f"{_mark(f)} {f.name:<28} {q}  {_short(detail)}")
    print("-" * 78)

    def fmt_t(t):
        return "aniqlanmagan" if t is None else f"{t:.2f}"

    verdict = "  -> SOXTA XAVFSIZLIK" if v2.is_theater else ""
    print(f"sergak-v2   P = {v2.P:5.1f}   E = {v2.E:5.1f}   T = {fmt_t(v2.T)}{verdict}")
    for name, layer in v2.layers.items():
        print(f"  {name:<9} P = {layer.P:5.1f}   E = {layer.E:5.1f}   T = {fmt_t(layer.T)}")
    if v2.breakdown:
        parts = ", ".join(f"{k} {v}" for k, v in v2.breakdown.items())
        print(f"            P−E ga hissa: {parts}")
    if v2.not_applicable:
        print(f"            taalluqli emas: {', '.join(v2.not_applicable)}")
    if v2.not_measured:
        print(f"            o'lchanmadi: {', '.join(v2.not_measured)}")
    for h in v2.hygiene_issues:
        print(f"            gigiyena: {_short(h, 64)}")
    nm = f"  (o'lchanmadi: {', '.join(v1.not_measured)})" if v1.not_measured else ""
    print(f"sergak-v1   Sₙ = {v1.present_points} − 5×{v1.n} = {v1.sn}{nm}")
    methods = {r.method for r in ev.requests}
    unverified = sum(1 for r in ev.requests if not r.verified)
    extra = f", tekshiruvsiz: {unverified} ta" if unverified else ""
    print(f"So'rovlar: {len(ev.requests)} ta, usullar: {', '.join(sorted(methods))}{extra}\n")


def _run_canaries(args) -> tuple[list[dict], list[dict]]:
    """Research rejimi: canary tekshiruvi. (hammasi, yiqilganlar)."""
    hosts = config.load(args.config)["research"]["canaries"]
    results = research.check_canaries(hosts)
    failed = [r for r in results if not r["ok"]]
    if failed:
        print("DIQQAT: canary tekshiruvi muvaffaqiyatsiz — research skani boshlanmadi. "
              "Skan joyidagi tarmoq TLS ulanishlarini o'zgartirayotgan bo'lishi mumkin "
              "(proksi, antivirus, filtr):", file=sys.stderr)
        for r in failed:
            print(f"    {r['host']}: {r['reason']}; issuer: {r['issuer'] or 'noma`lum'}",
                  file=sys.stderr)
    return results, failed


def _print_or_json(args, rep) -> None:
    if args.json:
        print(json.dumps(rep.to_dict(), ensure_ascii=False, indent=2, default=str))
    else:
        _print_report(rep)


def _scan(args, network: dict | None = None):
    net = config.load(args.config)["network"]
    return Engine().scan(args.url, block_private=not args.allow_private, vantage=args.vantage,
                         min_interval=net["per_host_min_interval"], network=network)


def _cmd_research(args) -> int:
    """Research rejimi: har bir urinish (natijasidan qat'i nazar) jurnalga yoziladi."""
    def attempt(result, **kw):
        research.record_attempt(args.attempts, url=args.url, vantage=args.vantage,
                                sector=args.sector, result=result, **kw)

    net = config.load(args.config)["network"]
    paused = research.batch_pause(args.attempts, net["batch_pause"], net["batch_jitter"])
    if paused:
        print(f"Pauza: {paused:.1f} s (research skanlari orasida, batch_pause)", file=sys.stderr)
    network = {"batch_pause": net["batch_pause"], "batch_jitter": net["batch_jitter"],
               "batch_paused_seconds": paused}
    canaries = None
    try:
        canaries, failed = _run_canaries(args)
        if failed:
            err = research.CanaryFailed("; ".join(
                f"{r['host']}: {r['reason']} (issuer: {r['issuer'] or 'noma`lum'})"
                for r in failed))
            attempt(research.FAILED, stage="canary", error=err, canaries=canaries)
            return 5
        rep = _scan(args, network)
    except Exception as e:
        attempt(research.FAILED, stage="canary" if canaries is None else "scan",
                error=e, canaries=canaries)
        raise
    _print_or_json(args, rep)
    if not rep.complete:
        attempt(research.INCOMPLETE, report=rep, canaries=canaries)
        ids = ", ".join(f.check_id for f in rep.not_measured)
        print(f"DIQQAT: skan to'liq emas (o'lchanmadi: {ids}): research hovuziga "
              "yozilmadi — skanni qayta bajaring", file=sys.stderr)
        return 4
    try:
        research.append(rep, args.pool, canaries=canaries, sector=args.sector)
    except Exception as e:
        attempt(research.FAILED, stage="pool", report=rep, error=e, canaries=canaries)
        raise
    attempt(research.COMPLETE, report=rep, canaries=canaries)
    print(f"Research hovuziga yozildi: {args.pool} (vantage: {rep.evidence.vantage})",
          file=sys.stderr)
    return 0


def _cmd_passive(args) -> int:
    if args.research:
        return _cmd_research(args)
    _print_or_json(args, _scan(args))
    return 0


def _cmd_stats(args) -> int:
    from sergak.analysis import stats
    result = stats.compute(stats.load(args.source), by_sector=args.by_sector,
                           source=str(args.source))
    render = {"table": stats.render_table, "json": stats.render_json,
              "csv": stats.render_csv}[args.format]
    text = render(result)
    if args.output:
        with open(args.output, "w", encoding="utf-8", newline="") as f:
            f.write(text)
        print(f"Yozildi: {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(text)
    return 0


ACTIVE_DESCRIPTION = """\
Aktiv skan: nishonga cheklangan sondagi so'rov yuboradi. Hamma so'rov GET, HEAD yoki
OPTIONS, tanasiz; forma yuborilmaydi. Standart rejimda (A0, A1) payload yo'q;
--active-vuln A2 payload'larini ham yoqadi (bayroq izohiga qarang).
  A0.1-A0.5  header izchilligi va qamrov: host variantlari (apex/www, http/https),
             ichki sahifalar va xato sahifa bosh sahifadagi xavfsizlik header'larini
             saqlaydimi; ichki yo'llar HTTPS'ga yo'naltiradimi; cookie bayroqlari
             hamma sahifada bir xilmi (T_cov(page))
  A1.1-A1.5  konfiguratsiya nuqsonlari: e'lon qilingan HTTP metodlari (Allow; metodlar
             chaqirilmaydi), CORS siyosati, ochiq qolgan xizmat fayllari (qat'iy
             ro'yxat), katalog ro'yxati, batafsil xato xabarlari
A1.3-A1.5 javob tanasining faqat BOSHINI (ilk 4 KB) imzo bilan tekshiradi; tana
mazmuni SAQLANMAYDI - hisobotda faqat yo'l, status, hajm va imzo nomi.
Faqat lokal ishlaydi; sergak-active plagini kerak (pip install sergak-active)."""

ACTIVE_EPILOG = """\
scope sintaksisi:
  --scope example.uz                    faqat example.uz (www.example.uz KIRMAYDI)
  --scope example.uz,www.example.uz     ikkala host
  --scope 'example.uz,*.example.uz'     example.uz va uning bir darajali subdomenlari

misollar:
  Payload'siz aktiv skan (A0/A1 — qamrov va konfiguratsiya):
    sergak active https://example.uz --scope example.uz,www.example.uz --i-understand

  Xuddi shu, natija JSON ko'rinishida (stdout):
    sergak active https://example.uz --scope example.uz,www.example.uz --i-understand --json

  Zaiflik aniqlash bilan (A2 — XSS, SQLi, redirect, traversal, buyruq inyeksiyasi):
    sergak active https://example.uz --scope example.uz --active-vuln --i-understand

  Lokal sinov stendi (xususiy IP):
    sergak active http://localhost:3000 --scope localhost --allow-private --i-understand --active-vuln --budget 500

  Interaktiv rejim (faqat terminalda): savollarga javob berasiz, oxirida tuzilgan
  buyruq ko'rsatiladi va tasdiqdan keyin ishga tushadi:
    sergak active

chiqish kodlari:
  0    skan to'liq bajarildi (PASS ham, FAIL ham — natija)
  1    kutilmagan xato (xabar stderr'da)
  2    rad etildi: scope, nishon, ichki manzil, DNS yoki chegaradan yuqori bayroq
  3    rozilik yo'q, natija yo'q yoki plagin o'rnatilmagan
  4    natija bor, lekin skan to'liq emas
  130  foydalanuvchi to'xtatdi (Ctrl+C); shu paytgacha yig'ilgan natija chiqariladi

ETIKA: aktiv skan nishonga so'rov yuboradi. Faqat o'zingizga tegishli yoki yozma
ruxsat berilgan saytlarni skanerlang. Skaner haqida: https://sergak.dev/scanner"""


def _cmd_active(args) -> int:
    engine = Engine(allowed_phases={Phase.PASSIVE, Phase.ACTIVE})
    if not any(c.phase == Phase.ACTIVE for c in engine.checks()):
        print("Aktiv skan uchun plagin o'rnatilmagan: pip install sergak-active",
              file=sys.stderr)
        return 3
    # Boshqaruv plaginga: yadro uni nomi bilan import qilmaydi — "sergak.checks"
    # entry point'i yuklagan obyektdan run_active olinadi.
    from sergak.registry import plugins
    for plugin in plugins().values():
        run = getattr(plugin, "run_active", None)
        if callable(run):
            return run(args)
    print("Aktiv skan hali tatbiq etilmagan (2-bosqich).", file=sys.stderr)
    return 3


# URL'siz `sergak active` (interaktiv rejim) bilan birga berilmaydigan bayroqlar.
_ACTIVE_FLAG_DEFAULTS = {"scope": None, "i_understand": False, "allow_private": False,
                         "rate": None, "budget": None, "timeout": None, "json": False,
                         "active_vuln": False}


def build_parser() -> argparse.ArgumentParser:
    """`sergak` buyruq satri parseri. sergak-active interaktiv rejimi ham tuzgan
    buyrug'ini shu parser orqali o'tkazadi (ko'rsatilgan buyruq = ishga tushgani)."""
    return _build_parsers()[0]


def _build_parsers():
    p = argparse.ArgumentParser(
        prog="sergak", description="Veb xavfsizlik auditi",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Har buyruq bo'yicha batafsil yordam: sergak <buyruq> --help\n"
               "Masalan:  sergak active --help")
    sub = p.add_subparsers(dest="cmd", required=True)

    pp = sub.add_parser("passive", help="passiv skan (faqat GET)",
                        formatter_class=argparse.RawDescriptionHelpFormatter,
                        epilog="Misol:  sergak passive https://example.uz")
    pp.add_argument("url", help="nishon, masalan https://example.uz")
    pp.add_argument("--json", action="store_true",
                    help="natijani JSON ko'rinishida chiqarish (stdout)")
    pp.add_argument("--allow-private", action="store_true",
                    help="ichki manzillarga ruxsat (lokal sinov stendi uchun)")
    pp.add_argument("--vantage", default="", help="skan joyi, masalan 'Toshkent'")
    pp.add_argument("--research", action="store_true",
                    help="natijani research hovuziga yozish (--vantage majburiy)")
    pp.add_argument("--sector", default=None,
                    help="sayt sektori (ixtiyoriy, faqat --research): masalan 'ta'lim', 'bank'")
    pp.add_argument("--attempts", default=str(research.DEFAULT_ATTEMPTS),
                    help=f"research urinishlari jurnali (standart: {research.DEFAULT_ATTEMPTS})")
    pp.add_argument("--config", default=None,
                    help=f"konfiguratsiya fayli (standart: ./{config.DEFAULT_PATH}, bo'lsa)")
    pp.add_argument("--pool", default=str(research.DEFAULT_POOL),
                    help=f"research hovuzi fayli (standart: {research.DEFAULT_POOL})")
    pp.set_defaults(func=_cmd_passive)

    ps = sub.add_parser("stats", help="hovuz yoki review papkasi bo'yicha statistika (tarmoqsiz)")
    ps.add_argument("source", help="pool.jsonl, hisobotlar papkasi (review/) yoki bitta .json")
    ps.add_argument("--by-sector", action="store_true",
                    help="research yozuvidagi sector maydoni bo'yicha guruhlash")
    ps.add_argument("--format", choices=("table", "json", "csv"), default="table")
    ps.add_argument("--output", "-o", default=None, help="faylga yozish (standart: stdout)")
    ps.set_defaults(func=_cmd_stats)

    pa = sub.add_parser(
        "active", help="aktiv skan (faqat ruxsat etilgan scope; sergak-active plagini kerak)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=ACTIVE_DESCRIPTION, epilog=ACTIVE_EPILOG)
    pa.add_argument("url", nargs="?", default=None,
                    help="nishon, masalan https://example.uz (yo'l e'tiborga olinmaydi); "
                         "berilmasa - interaktiv rejim (faqat terminalda)")
    pa.add_argument("--scope", metavar="HOSTLAR",
                    help="URL bilan majburiy. So'rov yuborish mumkin bo'lgan host'lar, vergul "
                         "bilan: aniq host (example.uz) yoki bir darajali wildcard "
                         "(*.example.uz). www va subdomenlar avtomatik kirmaydi; nishon ham shu "
                         "ro'yxatda bo'lishi shart")
    pa.add_argument("--i-understand", action="store_true",
                    help="ogohlantirishni o'qidim: sayt menga tegishli yoki ruxsat berilgan "
                         "(bu bayroqsiz terminalda tasdiq so'raladi; terminal bo'lmasa - "
                         "skript, CI - skan boshlanmaydi)")
    pa.add_argument("--allow-private", action="store_true",
                    help="ichki tarmoq manzillariga ruxsat (faqat o'z lokal sinov stendingiz "
                         "uchun); --scope tekshiruvini chetlab o'tmaydi")
    pa.add_argument("--rate", type=float, default=None, metavar="N",
                    help="soniyasiga so'rovlar (standart 2, ko'pi 5); so'rovlar parallel "
                         "emas, navbat bilan yuboriladi")
    pa.add_argument("--budget", type=int, default=None, metavar="N",
                    help="bir skandagi so'rovlar soni (standart 150, ko'pi 500); tugasa "
                         "skan to'xtaydi va natija to'liq emas deb belgilanadi (kod 4)")
    pa.add_argument("--timeout", type=float, default=None, metavar="S",
                    help="har so'rov uchun soniya (standart 10, ko'pi 30); javob kelmasa "
                         "o'sha o'lchov \"o'lchanmadi\" deb belgilanadi")
    pa.add_argument("--json", action="store_true",
                    help="natijani JSON ko'rinishida chiqarish (stdout; xabarlar stderr'ga)")
    pa.add_argument("--active-vuln", action="store_true",
                    help="A2 zaiflik signallarini yoqish (standart o'chiq): bosh sahifa "
                         "havolalaridagi mavjud GET parametrlariga sinov qiymatlari yuboradi "
                         "- inert XSS belgisi, SQL tirnoq/mantiq va SLEEP(3) payload'lari, "
                         "open redirect probe URL, ../ path traversal, sleep/timeout buyruq "
                         "payload'lari. Natija - ishonch darajali signal, isbot emas. Zaif "
                         "saytda payload server tomonida bajarilishi mumkin (SQL so'rovi, "
                         "sleep): faqat ruxsat berilgan nishonda. Rozilik kerak "
                         "(--i-understand yoki terminalda tasdiq)")
    pa.set_defaults(func=_cmd_active)
    return p, pp, pa


def main(argv: list[str] | None = None) -> int:
    p, pp, pa = _build_parsers()
    args = p.parse_args(argv)
    if args.cmd == "active":
        if args.url is not None and args.scope is None:
            pa.error("the following arguments are required: --scope")   # argparse matni
        if args.url is None:
            given = sorted("--" + k.replace("_", "-") for k, v in _ACTIVE_FLAG_DEFAULTS.items()
                           if getattr(args, k) != v)
            if given:
                pa.error(f"URL'siz (interaktiv rejimda) bayroq berilmaydi: {', '.join(given)}. "
                         "To'g'ridan-to'g'ri skan uchun: sergak active <url> --scope <host,...>")
            # Argumentsiz: boshqaruv plaginga (interaktiv rejim; TTY ni plagin tekshiradi).
    # Skan boshlanishidan oldin: tarmoqqa chiqib, keyin yozolmay qolmaslik uchun.
    if getattr(args, "sector", None) is not None and not args.research:
        pp.error("--sector faqat --research rejimida ishlatiladi (u research yozuviga saqlanadi)")
    if args.cmd == "passive":
        try:
            if args.research:
                research.require_vantage(args.vantage)
            config.load(args.config)            # [research] va [network] — skandan oldin
        except (research.ResearchPoolError, config.ConfigError) as e:
            pp.error(str(e))
    try:
        return args.func(args)
    except Exception as e:  # foydalanuvchiga tushunarli xabar
        print(f"Xato: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
