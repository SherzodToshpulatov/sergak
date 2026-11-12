"""Aktiv check'lar — "sergak.checks" entry point'i shu modulni yuklaydi.

Import paytida check'lar yadro registriga @register orqali yoziladi. Hozircha
bitta placeholder: u faqat ulanish ishlashini ko'rsatadi (registr, CLI, server
qo'riqlashi) va hech narsani o'lchamaydi.

run_active — `sergak active` buyrug'i boshqaruvni shu funksiyaga beradi
(yadro uni yuklangan plagin modulidan nomi bo'yicha oladi). Tartib:
    1. scope tahlili va nishon scope ichidami (tarmoqsiz);
    2. ogohlantirish va rozilik (--i-understand yoki "ha");
    3. tezlik/budjet/timeout bayroqlari tekshiriladi;
    4. ScopeGate: DNS mahkamlash va ichki manzillar siyosati — faqat rozilikdan keyin.
Aktiv check'lar hali yo'q: sababsiz so'rov yuborilmaydi — haqiqiy CLI bu bosqichda
tarmoqqa chiqmaydi (DNS ham so'ralmaydi). Transport — sergak_active.transport."""
from __future__ import annotations

import sys

from sergak import target as targets
from sergak.checks.base import Check, Finding, Phase
from sergak.evidence import Evidence
from sergak.registry import available_checks, register

from sergak_active import __version__
from sergak_active.scope import OutOfScope, Scope, ScopeGate, ScopeGateError
from sergak_active.transport import ActiveTransport, validate_limits

NOT_STARTED_EXIT = 3          # skan bajarilmadi: rozilik yo'q yoki check'lar hali yo'q
REFUSED_EXIT = 2              # scope, DNS yoki ichki manzil siyosati rad etdi

WARNING = ("OGOHLANTIRISH: Aktiv skan nishonga so'rov yuboradi. Faqat o'zingizga tegishli "
           "yoki ruxsat berilgan saytlarni skanerlang.")
CONSENT_WORD = "ha"


@register
class ActivePlaceholder(Check):
    """Placeholder: har doim "o'lchanmadi". Tarmoqqa chiqmaydi."""
    check_id = "active_placeholder"
    name = "Aktiv faza (placeholder)"
    phase = Phase.ACTIVE

    def run(self, evidence: Evidence) -> Finding:
        return self.unmeasured("hali tatbiq etilmagan")


def ask_on_terminal() -> bool:
    """Interaktiv tasdiq. Terminal bo'lmasa (skript, CI, quvur) so'ralmaydi —
    rozilik yo'q deb hisoblanadi: u yerda --i-understand aniq berilishi kerak."""
    if not sys.stdin.isatty():
        return False
    try:
        answer = input(f"Davom etish uchun '{CONSENT_WORD}' deb yozing: ")
    except EOFError:
        return False
    return answer.strip().lower() == CONSENT_WORD


def has_consent(args, confirm=None) -> bool:
    """Ogohlantirish har safar chiqadi; rozilik — --i-understand yoki tasdiq.
    Rozilik hech qayerga saqlanmaydi; token yoki yozma ruxsat talab qilinmaydi."""
    print(WARNING, file=sys.stderr)
    if getattr(args, "i_understand", False):
        return True
    return bool((confirm or ask_on_terminal)())


def begin_scan(scope: Scope, target_host: str, *, resolver=None, allow_private=False,
               rate=None, budget=None, timeout=None, port=None):
    """Rozilikdan KEYIN chaqiriladi. Avval tezlik/budjet/timeout chegaralari
    (ValueError). resolver berilmasa DNS so'ralmaydi (bu bosqichda haqiqiy CLI
    shunday): NotImplementedError. Resolver berilsa (hozircha faqat testlarda) —
    ScopeGate (mahkamlash, ichki manzillar) va ActiveTransport quriladi; undan
    keyin ham NotImplementedError: aktiv check'lar yo'q, so'rov yuborilmaydi."""
    rate, budget, timeout = validate_limits(rate, budget, timeout)
    if resolver is None:
        raise NotImplementedError(
            "aktiv check'lar hali yo'q: DNS so'ralmadi, so'rov yuborilmadi")
    gate = ScopeGate(scope, resolver, allow_private=allow_private)
    pinned = gate.start(target_host)
    for host, ip in sorted(pinned.items()):
        print(f"mahkamlandi: {host} -> {ip}")
    ports = (80, 443) if port is None else (80, 443, port)
    transport = ActiveTransport(gate, rate=rate, budget=budget, timeout=timeout,
                                allowed_ports=ports)
    print(f"transport: {transport.rate:g} so'rov/s, budjet {transport.budget}, "
          f"timeout {transport.timeout:g} s")
    raise NotImplementedError("aktiv check'lar hali yo'q: so'rov yuborilmadi")


def run_active(args, resolver=None, confirm=None) -> int:
    """`sergak active <url> --scope <host,...> [--allow-private] [--i-understand]
    [--rate N] [--budget N] [--timeout S]`.

    Chiqish kodi: 2 — scope/DNS/ichki manzil siyosati yoki chegaradan yuqori
    sozlama rad etdi; 3 — skan bajarilmadi (rozilik yo'q yoki check'lar hali yo'q)."""
    active = sorted(c.check_id for c in available_checks() if c.phase == Phase.ACTIVE)
    print(f"sergak-active {__version__}: plagin topildi")
    print(f"aktiv check'lar: {', '.join(active)}")
    try:
        scope = Scope.parse(args.scope)
        try:
            target = targets.parse(args.url)
        except targets.InvalidTarget as e:
            raise ScopeGateError(f"yaroqsiz nishon {args.url!r}: {e}") from e
        if not scope.in_scope(target.host):
            raise OutOfScope(
                f"nishon scope ichida emas: {target.host} (scope: {scope.describe()}). "
                f"www va subdomenlar avtomatik kirmaydi — ularni scope'ga aniq yozing")
        print(f"scope: {scope.describe()}")
        if not has_consent(args, confirm):
            print("Rozilik berilmadi: skan boshlanmadi. Tasdiqlash uchun so'ralganda "
                  f"'{CONSENT_WORD}' deb yozing yoki --i-understand bering.", file=sys.stderr)
            return NOT_STARTED_EXIT
        begin_scan(scope, target.host, resolver=resolver,
                   allow_private=getattr(args, "allow_private", False),
                   rate=getattr(args, "rate", None), budget=getattr(args, "budget", None),
                   timeout=getattr(args, "timeout", None), port=target.port)
    except (ScopeGateError, ValueError) as e:
        print(f"Xato: {e}. Skan boshlanmadi.", file=sys.stderr)
        return REFUSED_EXIT
    except NotImplementedError as e:
        print(f"Skan bajarilmadi: {e}.", file=sys.stderr)
        return NOT_STARTED_EXIT
    return NOT_STARTED_EXIT
