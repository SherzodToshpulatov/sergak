"""`sergak active` (URL'siz) — interaktiv rejim: savollar bilan buyruq tuzish.

Interaktiv rejim faqat ARGUMENTLARNI TO'PLAYDI. Oxirida tuzilgan buyruq to'liq
ko'rsatiladi va tasdiqdan keyin yadroning o'sha parseri (sergak.cli.build_parser)
orqali o'tkazilib, oddiy run_active ga beriladi. Demak skan qo'lda yozilgan buyruq
bilan aynan bir yo'ldan o'tadi: prepare -> WARNING -> has_consent -> validate_limits ->
ScopeGate (DNS mahkamlash, ichki manzil siyosati). Hech bir himoya chetlab o'tilmaydi.

Rozilik ikki bosqichli: umumiy (aktiv skan nishonga so'rov yuboradi; 'ha' bo'lmasa —
bekor) va A2 uchun alohida (payload; 'ha' bo'lmasa A2 o'chadi, A0/A1 davom etadi).
Ko'rsatilgan buyruqdagi --i-understand shu berilgan rozilikni ifodalaydi.

Faqat odam terminali oldida (stdin va stdout — TTY). Quvur/CI/skript: savol
berilmaydi, kod 2.

Chiqish kodlari (skan boshlanishidan oldin): Ctrl+C — 130; EOF (Ctrl+D), rozilik
yo'q yoki yakuniy 'n' — 3. Skan boshlangach — run_active ning kodlari.
"""
from __future__ import annotations

import ipaddress
import shlex
import sys

from sergak import target as targets

from sergak_active.scope import Scope, ScopeGateError
from sergak_active.transport import DEFAULT_BUDGET, MAX_BUDGET

EXIT_REFUSED, EXIT_NO_RESULT, EXIT_INTERRUPTED = 2, 3, 130
CONSENT_WORD = "ha"
YES = {"y", "yes", "h", "ha"}
NO = {"n", "no", "yo'q", "yoq"}

NOT_A_TERMINAL = ("Xato: interaktiv rejim terminal talab qiladi; argumentlar bilan "
                  "ishlating, masalan:\n"
                  "  sergak active https://example.uz --scope example.uz --i-understand\n"
                  "Batafsil: sergak active --help")
A2_WARNING = (
    "DIQQAT — A2 (zaiflik aniqlash) nishonga PAYLOAD yuboradi: XSS belgisi, SQL tirnoq/\n"
    "mantiq va SLEEP(3), open redirect probe URL, ../ path traversal, sleep/timeout\n"
    "buyruq payload'lari. Zaif saytda payload server tomonida BAJARILISHI mumkin (SQL\n"
    "so'rovi, sleep). FAQAT o'zingizga tegishli yoki YOZMA RUXSAT berilgan saytlarda.\n"
    "Natijalar — ishonch darajali signal, isbot emas.")
PRIVATE_WARNING = ("Eslatma: --allow-private ichki tarmoq manzillariga ruxsat beradi — faqat "
                   "o'zingizning (ruxsat etilgan) lokal sinov nishoningiz uchun. --scope "
                   "tekshiruvi baribir ishlaydi.")


class Cancelled(Exception):
    """Interaktiv rejim bekor qilindi — skan boshlanmaydi."""

    def __init__(self, message: str, code: int):
        super().__init__(message)
        self.code = code


def _is_terminal() -> bool:
    return sys.stdin.isatty() and sys.stdout.isatty()


def _yes_no(ask, prompt: str, default: bool) -> bool:
    while True:
        answer = ask(prompt).strip().lower()
        if not answer:
            return default
        if answer in YES:
            return True
        if answer in NO:
            return False
        print("  'y' (ha) yoki 'n' (yo'q) deb javob bering.")


def _looks_local(host: str) -> bool:
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback or ip.is_link_local


def ask_url(ask):
    while True:
        raw = ask("Nishon URL (masalan https://example.uz): ").strip()
        if not raw:
            print("  URL kerak.")
            continue
        if not raw.lower().startswith(("http://", "https://")):
            print("  Sxema bilan yozing: http:// yoki https:// (masalan https://example.uz).")
            continue
        if any(ch.isspace() for ch in raw):
            print("  URL ichida bo'shliq bo'lmasligi kerak.")
            continue
        try:
            return raw, targets.parse(raw)
        except targets.InvalidTarget as e:
            print(f"  Yaroqsiz nishon: {e}.")


def scope_suggestion(host: str) -> str | None:
    if _looks_local(host) or "." not in host:
        return None
    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        pass
    if host.startswith("www."):
        return f"{host[4:]},{host}"
    return f"{host},www.{host}"


def ask_scope(ask, host: str) -> str:
    print("\nScope — skaner shu host(lar)dan tashqariga chiqmaydi, vergul bilan.")
    print(f"  Nishon host: {host}. www va subdomenlar avtomatik KIRMAYDI.")
    suggestion = scope_suggestion(host)
    if suggestion:
        print(f"  www ni ham qo'shasizmi? Taklif: {suggestion}")
    print(f"  Wildcard: *.{host.removeprefix('www.')} — bir darajali subdomenlar (apex kirmaydi).")
    print(f"  Bo'sh qoldirsangiz — faqat {host}.")
    while True:
        raw = ask("> ").strip()
        text = ",".join(p.strip() for p in raw.split(",")) if raw else host
        try:
            scope = Scope.parse(text)
        except ScopeGateError as e:
            print(f"  Yaroqsiz scope: {e}.")
            continue
        if not scope.in_scope(host):
            print(f"  Nishon {host} bu scope ichida emas — uni ham yozing.")
            continue
        return text


def ask_scan_type(ask) -> bool:
    print("\nSkan turi:\n"
          "  1) Payload'siz (A0+A1 — qamrov va konfiguratsiya) [standart]\n"
          "  2) Zaiflik aniqlash bilan (A2 — payload yuboradi: XSS, SQLi, redirect, "
          "traversal,\n     buyruq inyeksiyasi)")
    while True:
        answer = ask("Tanlov [1]: ").strip()
        if answer in ("", "1"):
            return False
        if answer == "2":
            return True
        print("  1 yoki 2 ni tanlang.")


def ask_consent(ask) -> None:
    from sergak_active.cli import WARNING
    print("\n" + WARNING)
    answer = ask(f"Aktiv skanga rozimisiz? Davom etish uchun '{CONSENT_WORD}' deb yozing: ")
    if answer.strip().lower() != CONSENT_WORD:
        raise Cancelled("Rozilik berilmadi: skan boshlanmadi.", EXIT_NO_RESULT)


def ask_a2_consent(ask) -> bool:
    print("\n" + A2_WARNING)
    answer = ask(f"A2 uchun alohida rozilik: davom etish uchun '{CONSENT_WORD}' deb yozing: ")
    if answer.strip().lower() == CONSENT_WORD:
        return True
    print("A2 o'chirildi: skan payload'siz (A0+A1) davom etadi.")
    return False


def ask_private(ask, host: str) -> bool:
    if _looks_local(host):
        print(f"\n{host} — lokal/xususiy manzilga o'xshaydi.")
    else:
        print()
    allow = _yes_no(ask, "Nishon lokal yoki xususiy IP (localhost, 192.168.x, 10.x)? [y/N]: ",
                    False)
    if allow:
        print(PRIVATE_WARNING)
    return allow


def ask_budget(ask, vuln: bool) -> int:
    hint = f" (A2 uchun {MAX_BUDGET} tavsiya)" if vuln else ""
    while True:
        raw = ask(f"\nSo'rovlar budjeti{hint} [{DEFAULT_BUDGET}]: ").strip()
        if not raw:
            return DEFAULT_BUDGET
        try:
            value = int(raw)
        except ValueError:
            value = None
        if value is not None and 1 <= value <= MAX_BUDGET:
            return value
        print(f"  1..{MAX_BUDGET} oralig'idagi butun son kiriting.")


def collect(ask) -> list[str]:
    """Savollar -> `sergak` argv (birinchi element "active"). Bekor — Cancelled."""
    url, target = ask_url(ask)
    scope = ask_scope(ask, target.host)
    vuln = ask_scan_type(ask)
    ask_consent(ask)
    if vuln:
        vuln = ask_a2_consent(ask)
    allow_private = ask_private(ask, target.host)
    budget = ask_budget(ask, vuln)
    as_json = _yes_no(ask, "\nNatijani JSON ko'rinishida (stdout)? [y/N]: ", False)
    argv = ["active", url, "--scope", scope]
    if allow_private:
        argv.append("--allow-private")
    if vuln:
        argv.append("--active-vuln")
    argv.append("--i-understand")                      # rozilik yuqorida berildi
    if budget != DEFAULT_BUDGET:
        argv += ["--budget", str(budget)]
    if as_json:
        argv.append("--json")
    return argv


def render(argv: list[str]) -> str:
    return "sergak " + shlex.join(argv)


def run(*, ask=None, is_terminal=None, launch=None, **scan_kwargs) -> int:
    """Interaktiv rejim. ask/is_terminal/launch — testlar uchun injeksiya; launch
    berilmasa — sergak_active.cli.run_active (scan_kwargs bilan)."""
    if not (is_terminal or _is_terminal)():
        print(NOT_A_TERMINAL, file=sys.stderr)
        return EXIT_REFUSED
    ask = ask or input
    print("sergak active — interaktiv rejim (bekor qilish: Ctrl+C)\n")
    try:
        argv = collect(ask)
        command = render(argv)
        print(f"\nIshga tushiriladigan buyruq:\n  {command}")
        if not _yes_no(ask, "Davom etamizmi? [Y/n]: ", True):
            print("Bekor qilindi: skan boshlanmadi. Keyingi safar shu buyruqni o'zingiz "
                  "yozishingiz mumkin.")
            return EXIT_NO_RESULT
    except Cancelled as e:
        print(str(e), file=sys.stderr)
        return e.code
    except KeyboardInterrupt:
        print("\nBekor qilindi (Ctrl+C): skan boshlanmadi.", file=sys.stderr)
        return EXIT_INTERRUPTED
    except EOFError:
        print("\nBekor qilindi (kirish tugadi): skan boshlanmadi.", file=sys.stderr)
        return EXIT_NO_RESULT
    # Ko'rsatilgan buyruq = ishga tushadigani: qo'lda yozilgandagi parser orqali.
    from sergak.cli import build_parser
    args = build_parser().parse_args(argv)
    if launch is None:
        from sergak_active.cli import run_active
        return run_active(args, **scan_kwargs)
    return launch(args)
