"""`sergak active` — plagin tomoni (yadro boshqaruvni run_active ga beradi).

Tartib:
    1. scope tahlili va nishon scope ichidami (tarmoqsiz);
    2. ogohlantirish va rozilik (--i-understand yoki terminalda "ha");
    3. tezlik/budjet/timeout bayroqlari (chegaradan yuqori qiymat — rad etiladi);
    4. ScopeGate.start: har bir host bir marta resolve qilinadi va mahkamlanadi,
       ichki manzillar siyosati;
    5. ActiveTransport orqali A0 oilasi: A0.1 (host variantlari — checks/a0_1),
       keyin sahifa yig'uvchi (survey.py) va undan A0.2–A0.5 + T_cov(page);
       oxirida A1 (A1.1 HTTP metodlari, A1.2 CORS, A1.5 batafsil xato, A1.4 katalog
       ro'yxati, A1.3 ochiq fayllar) — alohida NUQSONLAR ro'yxati,
       P/E/T va T_cov(page) ga kirmaydi (AD-9);
    6. natija: jadval yoki --json; to'liq bo'lmasa — aniq ko'rsatiladi.

Chiqish kodi:
    0 — skan to'liq bajarildi (PASS ham, FAIL ham, "taalluqli emas" ham — natija);
    2 — rad etildi: scope, nishon, ichki manzil, DNS yoki chegaradan yuqori bayroq;
    3 — rozilik yo'q yoki natija yo'q (BARCHA check'lar o'lchanmadi);
    4 — natija bor, lekin skan to'liq emas;
    130 — Ctrl+C (shu paytgacha yig'ilgan natija chiqariladi).
"""
from __future__ import annotations

import json
import sys
from dataclasses import asdict

from sergak import RULES_VERSION, target as targets
from sergak.checks.base import Phase, Status
from sergak.engine import finding_to_dict
from sergak.registry import available_checks

from sergak_active import __version__, coverage
from sergak_active.checks.a0_1 import (CORE_CHECK_IDS, ERROR_PAGE, PAGE, REDIRECT,
                                       HeaderConsistencyCheck, _describe)
from sergak_active.checks.a0_2 import InnerPageHeadersCheck
from sergak_active.checks.a0_3 import ErrorPageHeadersCheck
from sergak_active.checks.a0_4 import DeepHttpsRedirectCheck
from sergak_active.checks.a0_5 import CookieConsistencyCheck
from sergak_active.checks.a1_1 import HttpMethodsCheck
from sergak_active.checks.a1_2 import CorsCheck
from sergak_active.checks.a1_3 import ExposedFilesCheck
from sergak_active.checks.a1_4 import DirectoryListingCheck
from sergak_active.checks.a1_5 import VerboseErrorsCheck
from sergak_active.checks.a2_1 import ReflectedXssCheck, hits as xss_hits
from sergak_active.checks.a2_2 import SqlInjectionCheck, hits as sqli_hits
from sergak_active.checks.a2_2 import overall_confidence as sqli_confidence
from sergak_active.checks.a2_3 import OpenRedirectCheck, hits as redirect_hits
from sergak_active.checks.a2_4 import PathTraversalCheck, hits as traversal_hits
from sergak_active.checks.a2_5 import CommandInjectionCheck, hits as cmdinj_hits
from sergak_active.core_rules import PAGE_CONTROL_IDS
from sergak_active.rules import ACTIVE_RULES_VERSION
from sergak_active.resolver import system_resolver
from sergak_active.survey import REDIRECT_HTTPS, Survey, collect
from sergak_active.scope import (OutOfScope, PrivateAddressBlocked, ResolutionError, Scope,
                                 ScopeError, ScopeGate, ScopeGateError)
from sergak_active.transport import ActiveTransport, collecting, validate_limits

EXIT_OK, EXIT_REFUSED, EXIT_NO_RESULT, EXIT_INCOMPLETE, EXIT_INTERRUPTED = 0, 2, 3, 4, 130

WARNING = ("OGOHLANTIRISH: Aktiv skan nishonga so'rov yuboradi. Faqat o'zingizga tegishli "
           "yoki ruxsat berilgan saytlarni skanerlang.")
CONSENT_WORD = "ha"


class Refused(Exception):
    """Skan boshlanmaydi: foydalanuvchiga xabar va chiqish kodi 2."""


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


def _hint(e: Exception) -> str:
    """Xatodan keyin nima qilish kerakligi (begona foydalanuvchi uchun)."""
    if isinstance(e, OutOfScope):
        return ("Nishon host'ini --scope ga aniq yozing, masalan: "
                "--scope example.uz,www.example.uz")
    if isinstance(e, ScopeError):
        return ("--scope — vergul bilan ajratilgan host'lar, sxema/yo'l/portsiz, masalan: "
                "--scope example.uz,www.example.uz yoki --scope 'example.uz,*.example.uz'")
    if isinstance(e, PrivateAddressBlocked):
        return ("Bu ichki tarmoq manzili. O'zingizning lokal sinov stendingiz bo'lsa, "
                "--allow-private qo'shing")
    if isinstance(e, ResolutionError):
        return ("Domen nomini va internet/DNS ulanishini tekshiring; mavjud bo'lmagan "
                "host'ni (masalan, www) --scope dan olib tashlang")
    if isinstance(e, ValueError):
        return "Bayroq qiymatini chegaradan oshirmang (sergak active --help)"
    return ""


def prepare(args) -> tuple[Scope, object]:
    """1-qadam (tarmoqsiz): scope va nishon. Xato — Refused."""
    try:
        scope = Scope.parse(args.scope)
        try:
            target = targets.parse(args.url)
        except targets.InvalidTarget as e:
            raise Refused(f"yaroqsiz nishon {args.url!r}: {e}. Manzilni https://example.uz "
                          f"ko'rinishida yozing") from e
        if not scope.in_scope(target.host):
            raise OutOfScope(f"nishon scope ichida emas: {target.host} (scope: "
                             f"{scope.describe()}). www va subdomenlar avtomatik kirmaydi")
    except ScopeGateError as e:
        raise Refused(f"{e}. {_hint(e)}") from e
    return scope, target


def build_transport(args, scope, target, *, resolver, connector=None, clock=None,
                    ssl_context=None, info=print) -> ActiveTransport:
    """3–4-qadam: bayroqlar, ScopeGate.start (DNS — faqat shu yerda), transport."""
    try:
        rate, budget, timeout = validate_limits(
            getattr(args, "rate", None), getattr(args, "budget", None),
            getattr(args, "timeout", None))
        gate = ScopeGate(scope, resolver, allow_private=getattr(args, "allow_private", False))
        pinned = gate.start(target.host)
    except (ScopeGateError, ValueError) as e:
        raise Refused(f"{e}. {_hint(e)}") from e
    for host, ip in sorted(pinned.items()):
        info(f"mahkamlandi: {host} -> {ip}")
    ports = (80, 443) if target.port is None else (80, 443, target.port)
    transport = ActiveTransport(gate, rate=rate, budget=budget, timeout=timeout,
                                allowed_ports=ports, connector=connector, clock=clock,
                                ssl_context=ssl_context)
    info(f"transport: {transport.rate:g} so'rov/s, budjet {transport.budget}, "
         f"timeout {transport.timeout:g} s")
    return transport


# --- chiqish -----------------------------------------------------------------

STATE_LABEL = {PAGE: "sahifa", REDIRECT: "redirect", ERROR_PAGE: "sahifa emas"}
VERDICT = {Status.OK: "PASS", Status.MISCONFIGURED: "FAIL", Status.MISSING: "FAIL",
           Status.NOT_MEASURED: "O'LCHANMADI", Status.NOT_APPLICABLE: "TAALLUQLI EMAS"}
# Sahifa yig'uvchidan baholanadigan check'lar (A0.1 — alohida: host variantlari).
SURVEY_CHECKS = (InnerPageHeadersCheck, ErrorPageHeadersCheck, DeepHttpsRedirectCheck,
                 CookieConsistencyCheck)
# A1 — konfiguratsiya nuqsonlari: alohida ro'yxat, P/E/T va T_cov(page) ga kirmaydi (AD-9).
DEFECT_CHECKS = (HttpMethodsCheck, CorsCheck, ExposedFilesCheck, DirectoryListingCheck,
                 VerboseErrorsCheck)
# A2 — zaiflik aniqlash: faqat --active-vuln bilan yuritiladi (AD-18). Registratsiya
# har doim bor (server qo'riqlashi ko'rishi uchun), lekin CLI uni faqat bayroq bilan chaqiradi.
VULN_CHECKS = (ReflectedXssCheck, SqlInjectionCheck, OpenRedirectCheck, PathTraversalCheck,
               CommandInjectionCheck)
# D2: ogohlantirish A2.1-A2.5 yuboradigan BARCHA so'rov oilalarini aytadi (faqat inert belgini
# emas) va "hech narsa o'zgarmaydi" deb da'vo qilmaydi. Payload satrlari matnga yozilmaydi.
VULN_WARNING = ("DIQQAT: --active-vuln yoqildi. A2 bosh sahifa havolalaridagi mavjud GET "
                "parametrlariga sinov qiymatlari yuboradi: inert XSS belgisi (sgk...), SQL "
                "tirnoq va mantiqiy shartlar (doim-rost shart asl qiymatga AND bilan qo'shiladi) "
                "hamda 3 soniyalik kechikish funksiyalari, open redirect probe URL, path "
                "traversal yo'llari, shell kechikish buyruqlari (sleep/timeout). Zaif saytda bu "
                "qiymatlar server tomonida bajarilishi mumkin: SQL so'rovi, fayl o'qish, "
                "kechikish (fayl mazmuni saqlanmaydi). Faqat ruxsat berilgan nishonda ishlating.")
CONFIDENCE_LABEL = {"high": "yuqori", "medium": "o'rta", "low": "past"}
DEFECT_VERDICT = {**VERDICT, Status.OK: "TOZA", Status.MISCONFIGURED: "NUQSON",
                  Status.MISSING: "NUQSON"}
DEFECTS_HEADING = "NUQSONLAR (A1 — P/E/T va T_cov(page) ga kirmaydi)"
TITLES = {"a1_1_http_methods": "a1.1 e'lon qilingan HTTP metodlari",
          "a1_2_cors": "a1.2 CORS siyosati",
          "a1_3_exposed_files": "a1.3 ochiq qolgan xizmat fayllari",
          "a1_4_directory_listing": "a1.4 katalog ro'yxati",
          "a1_5_verbose_errors": "a1.5 batafsil xato xabarlari",
          "a2_1_reflected_xss": "a2.1 aks etgan XSS signali",
          "a2_2_sql_injection": "a2.2 SQL injection signali",
          "a2_3_open_redirect": "a2.3 open redirect signali",
          "a2_4_path_traversal": "a2.4 path traversal signali",
          "a2_5_command_injection": "a2.5 command injection signali",
          "a0_1_header_consistency": "a0.1 header izchilligi",
          "a0_2_inner_page_headers": "a0.2 ichki sahifalar header'lari",
          "a0_3_error_page_headers": "a0.3 xato sahifa header'lari",
          "a0_4_deep_https_redirect": "a0.4 ichki yo'llarda HTTPS'ga yo'naltirish",
          "a0_5_cookie_consistency": "a0.5 cookie bayroqlari izchilligi"}


def _variant_row(v) -> tuple[str, str, str, str]:
    if v.state == PAGE:
        result = f"{v.status} · " + ", ".join(
            f"{c} {_describe(v.results[c])}" for c in CORE_CHECK_IDS)
    elif v.state == REDIRECT:
        result = f"{v.status} → {v.location} (scope ichida)"
    elif v.state == ERROR_PAGE:
        result = v.reason
    elif v.location is not None:
        result = f"{v.status} → {v.location} (scope'dan TASHQARI): kuzatilmadi"
    else:
        result = v.reason or "o'lchanmadi"
    return STATE_LABEL.get(v.state, "o'lchanmadi"), "a0.1", v.url, result


def _controls(page) -> str:
    return ", ".join(f"{c} {_describe(page.results[c])}" for c in PAGE_CONTROL_IDS)


def _compared(page) -> str:
    """Sahifa bo'yicha q (v0 darajasidagi nazoratlar ulushi) — c_k emas."""
    text = f"{page.status} · q = {round(page.q, 2):g}"
    if page.weakened:
        text += f" · zaiflashgan: {', '.join(page.weakened)}"
    if page.stronger:
        text += f" · kuchliroq: {', '.join(page.stronger)}"
    return text


def _survey_rows(survey) -> list[tuple[str, str, str, str]]:
    rows = []
    home = survey.home
    if home is None:
        return rows
    if home.state == PAGE:
        rows.append(("sahifa", "v0", home.url, f"{home.status} · {_controls(home)}"))
    else:
        rows.append((STATE_LABEL.get(home.state, "o'lchanmadi"), "v0", home.url,
                     home.reason or "o'lchanmadi"))
    e = survey.error
    if e is not None:
        if e.state == ERROR_PAGE:
            rows.append(("xato sahifa", "a0.3", e.url, _compared(e)))
        elif e.state == REDIRECT:
            rows.append(("redirect", "a0.3", e.url, f"{e.status} → {e.location}"))
        else:
            rows.append(("o'lchanmadi", "a0.3", e.url, e.reason or "o'lchanmadi"))
    for p in survey.pages:
        if p.state == PAGE:
            rows.append(("sahifa", "a0.2", p.url, _compared(p)))
        elif p.state == REDIRECT:
            rows.append(("redirect", "a0.2", p.url, f"{p.status} → {p.location} (scope ichida)"))
        elif p.state == ERROR_PAGE:
            rows.append(("sahifa emas", "a0.2", p.url, p.reason))
        elif p.location is not None:
            rows.append(("o'lchanmadi", "a0.2", p.url,
                         f"{p.status} → {p.location} (scope'dan TASHQARI): kuzatilmadi"))
        else:
            rows.append(("o'lchanmadi", "a0.2", p.url, p.reason or "o'lchanmadi"))
    for h in survey.http:
        if h.state == REDIRECT_HTTPS:
            rows.append(("redirect", "a0.4", h.url, f"{h.status} → {h.location} (https)"))
        else:
            rows.append(("o'lchanmadi" if not h.measured else "http", "a0.4", h.url,
                         h.reason or "o'lchanmadi"))
    o = survey.options
    if o is not None:
        if not o.measured:
            rows.append(("o'lchanmadi", "a1.1", f"OPTIONS {o.url}", o.reason or "o'lchanmadi"))
        elif o.allow:
            rows.append(("javob", "a1.1", f"OPTIONS {o.url}",
                         f"{o.status} · Allow: {', '.join(o.allow)}"))
        else:
            rows.append(("javob", "a1.1", f"OPTIONS {o.url}", o.reason))
    c = survey.cors
    if c is not None:
        if not c.measured:
            rows.append(("o'lchanmadi", "a1.2", f"GET+Origin {c.url}", c.reason or "o'lchanmadi"))
        else:
            none = "yo'q"
            rows.append(("javob", "a1.2", f"GET+Origin {c.url}",
                         f"{c.status} · ACAO: {', '.join(c.acao) or none}; "
                         f"ACAC: {', '.join(c.acac) or none}"))
    # A1.5, A1.4, A1.3 — tana boshidagi imzo: jadvalda faqat status, hajm va imzo NOMI
    e = survey.verbose_error
    if e is not None:
        rows.append(_body_row("a1.5", e, f"imzo {e.signature}", "toza xato javobi",
                              flag="NUQSON"))
    for d in survey.dirs or []:
        rows.append(_body_row("a1.4", d, f"ro'yxat imzosi {d.signature}", "ro'yxat yo'q"))
    for p in survey.files or []:
        if p.positive:
            rows.append(_body_row("a1.3", p, "mavjud (yaxshi belgi)", "yo'q", flag="javob"))
        else:
            rows.append(_body_row("a1.3", p, f"imzo {p.signature} mos", "ochiq emas"))
    for p in survey.params or []:
        if not p.measured:
            rows.append(("o'lchanmadi", "a2.1", f"{p.parameter} @ {p.url}",
                         p.reason or "o'lchanmadi"))
        elif p.confidence:
            rows.append(("SIGNAL", "a2.1", f"{p.parameter} @ {p.url}",
                         f"{p.status} · reflection {p.context} · ishonch "
                         f"{CONFIDENCE_LABEL[p.confidence]}"))
        else:
            ct = "html" if p.html else "html emas"
            rows.append(("javob", "a2.1", f"{p.parameter} @ {p.url}",
                         f"{p.status} · {ct} · reflection yo'q"))
    for p in survey.sqli or []:
        if not p.measured:
            rows.append(("o'lchanmadi", "a2.2", f"{p.parameter} @ {p.url}",
                         p.reason or "o'lchanmadi"))
        elif p.signal:
            db = f", DB {p.db}" if p.db else ""
            rows.append(("SIGNAL", "a2.2", f"{p.parameter} @ {p.url}",
                         f"{p.status} · usul: {', '.join(p.methods)}{db} · ishonch "
                         f"{CONFIDENCE_LABEL.get(p.confidence, p.confidence)}"))
        else:
            tail = " · shubhali (tasdiqlanmadi)" if p.suspicious else ""
            rows.append(("javob", "a2.2", f"{p.parameter} @ {p.url}",
                         f"{p.status} · signal yo'q{tail}"))
    for p in survey.redirects or []:
        if not p.measured:
            rows.append(("o'lchanmadi", "a2.3", f"{p.parameter} @ {p.url}",
                         p.reason or "o'lchanmadi"))
        elif p.signal:
            rows.append(("SIGNAL", "a2.3", f"{p.parameter} @ {p.url}",
                         f"{p.status} · probe domenga ({p.mechanism}) · ishonch "
                         f"{CONFIDENCE_LABEL.get(p.confidence, p.confidence)}"))
        else:
            rows.append(("javob", "a2.3", f"{p.parameter} @ {p.url}",
                         f"{p.status} · probe e'tiborsiz"))
    for p in survey.traversal or []:
        if not p.measured:
            rows.append(("o'lchanmadi", "a2.4", f"{p.parameter} @ {p.url}",
                         p.reason or "o'lchanmadi"))
        elif p.signal:
            rows.append(("SIGNAL", "a2.4", f"{p.parameter} @ {p.url}",
                         f"{p.status} · fayl imzosi {p.signature} · ishonch yuqori"))
        else:
            rows.append(("javob", "a2.4", f"{p.parameter} @ {p.url}",
                         f"{p.status} · imzo yo'q"))
    for p in survey.cmdinj or []:
        if not p.measured:
            rows.append(("o'lchanmadi", "a2.5", f"{p.parameter} @ {p.url}",
                         p.reason or "o'lchanmadi"))
        elif p.signal:
            rows.append(("SIGNAL", "a2.5", f"{p.parameter} @ {p.url}",
                         f"{p.status} · kechikish [{p.variant}] {p.baseline_ms}→{p.payload_ms} ms "
                         f"· ishonch o'rta"))
        else:
            rows.append(("javob", "a2.5", f"{p.parameter} @ {p.url}",
                         f"{p.status} · kechikish yo'q"))
    return rows


def _body_row(check: str, p, hit: str, miss: str, flag: str = "OCHIQ") -> tuple:
    if not p.measured:
        return "o'lchanmadi", check, p.url, p.reason or "o'lchanmadi"
    if p.matched:
        return flag, check, p.url, f"{p.status} · {p.size} bayt · {hit}"
    return "javob", check, p.url, f"{p.status} · {miss}" + (" (A0 javobidan)" if p.reused else "")


def defect_lines(defects) -> list[str]:
    """A1 nuqsonlari — A0 izchillik natijalaridan ajratilgan, har satrda CWE."""
    lines = [DEFECTS_HEADING]
    for f in defects:
        lines.append(f"{DEFECT_VERDICT[f.status]}  {TITLES[f.check_id]} [{f.cwe}]")
        lines.extend(f"  - {issue}" for issue in f.issues)
        if f.status in (Status.MISCONFIGURED, Status.MISSING) and f.recommendation:
            lines.append(f"  Tavsiya: {f.recommendation}")
    return lines


VULN_VERDICT = {Status.OK: "TOZA", Status.MISCONFIGURED: "SIGNAL", Status.MISSING: "SIGNAL",
                Status.NOT_MEASURED: "O'LCHANMADI", Status.NOT_APPLICABLE: "TAALLUQLI EMAS"}
VULNS_HEADING = "ZAIFLIKLAR (A2 — signal + ishonch darajasi; P/E/T va T_cov(page) ga kirmaydi)"


def _vuln_confidence(check_id, survey):
    if check_id == "a2_1_reflected_xss":
        return "high" if any(p.confidence == "high" for p in xss_hits(survey)) else "low"
    if check_id == "a2_2_sql_injection":
        return sqli_confidence(survey)
    if check_id == "a2_3_open_redirect":
        hits = redirect_hits(survey)
        return "high" if any(p.confidence == "high" for p in hits) else "medium" if hits else None
    if check_id == "a2_4_path_traversal":
        return "high" if traversal_hits(survey) else None
    if check_id == "a2_5_command_injection":
        return "medium" if cmdinj_hits(survey) else None
    return None


def vuln_lines(vulns, survey) -> list[str]:
    """A2 — signal + ishonch darajasi (AD-16: signal != tasdiq), A1 NUQSONLAR'dan alohida."""
    lines = [VULNS_HEADING]
    for f in vulns:
        conf = ""
        if f.status == Status.MISCONFIGURED:
            level = _vuln_confidence(f.check_id, survey)
            conf = f" · ishonch {CONFIDENCE_LABEL.get(level, level)}" if level else ""
        lines.append(f"{VULN_VERDICT[f.status]}  {TITLES[f.check_id]} [{f.cwe}]{conf}")
        lines.extend(f"  - {issue}" for issue in f.issues)
        if f.status == Status.MISCONFIGURED and f.recommendation:
            lines.append(f"  Tavsiya: {f.recommendation}")
    return lines


def completeness_line(budget: dict, variants) -> str:
    line = f"So'rovlar: {budget['used']}/{budget['limit']} · "
    if budget["complete"]:
        return line + "TO'LIQ"
    reason = budget["stop_reason"] or "ayrim so'rovlar o'lchanmadi (yuqoridagi jadvalga qarang)"
    return line + f"TO'LIQ EMAS (sabab: {reason})"


def _summary(finding, variants) -> list[str]:
    summary = f"{VERDICT[finding.status]}  {TITLES[finding.check_id]}"
    if finding.check_id == "a0_1_header_consistency":
        if finding.status == Status.OK:
            pages = sum(v.state == PAGE for v in variants)
            summary += f": {pages} ta variant bir xil (q = 1)"
        elif finding.status == Status.MISCONFIGURED:
            differing = ", ".join(i.split(" ", 1)[0] for i in finding.issues)
            summary += f": {differing} farq qiladi (q = {finding.quality:g})"
    elif finding.present or finding.status == Status.MISSING:
        summary += f" (q = {finding.quality:g})"
    lines = [summary] + [f"  - {issue}" for issue in finding.issues]
    if finding.status in (Status.MISCONFIGURED, Status.MISSING) and finding.recommendation:
        lines.append(f"  Tavsiya: {finding.recommendation}")
    return lines


def coverage_lines(cov: dict) -> list[str]:
    """T_cov(page) — har doim ko'lami bilan: bu sahifa nazoratlari, passiv T emas."""
    if cov["t_cov_page"] is None:
        return [f"{cov['label']}: hisoblanmadi ({cov['reason']}) · ko'lam: faqat sahifa "
                f"nazoratlari"]
    c = ", ".join(f"{k} {v['c']:g} ({v['consistent']}/{v['measured']})"
                  for k, v in cov["c"].items())
    return [f"{cov['label']} = {cov['t_cov_page']:g} · E = {cov['E']:g}, E_act = "
            f"{cov['E_act']:g} · ko'lam: faqat sahifa nazoratlari (TLS/DNS kirmaydi)",
            f"  c_k (nazorat bo'yicha, {cov['variants']} ta variant): {c}"]


def render_table(target, scope, variants, survey, findings, defects, vulns, cov, evidence) -> str:
    lines = [f"sergak-active {__version__} · nishon {target.host} · scope {scope.describe()}", ""]
    rows = ([("HOLAT", "CHECK", "VARIANT", "NATIJA")] + [_variant_row(v) for v in variants]
            + _survey_rows(survey))
    widths = [max(len(r[i]) for r in rows) for i in range(3)]
    for r in rows:
        lines.append("  ".join(r[i].ljust(widths[i]) for i in range(3)) + "  " + r[3])
    lines.append("")
    for finding in findings:
        lines.extend(_summary(finding, variants))
    lines.extend(coverage_lines(cov))
    lines.append("")
    lines.extend(defect_lines(defects))
    if vulns:
        lines.append("")
        lines.extend(vuln_lines(vulns, survey))
    lines.append("")
    lines.append(completeness_line(evidence.budget, variants))
    return "\n".join(lines) + "\n"


def a2_findings_json(vulns, survey) -> list:
    """A2 findinglari: yadro Finding + ishonch darajasi va strukturaviy tafsilot (AD-16).
    A2.1 — reflections (parametr, url, kontekst); A2.2 — injections (parametr, url, usullar,
    ishonch, DB). coverage ga kirmaydi."""
    out = []
    for f in vulns:
        if f.check_id == "a2_1_reflected_xss":
            refl = [{"parameter": p.parameter, "url": p.url, "context": p.context,
                     "confidence": p.confidence, "cwe": f.cwe} for p in xss_hits(survey)]
            conf = ("high" if any(r["confidence"] == "high" for r in refl)
                    else "low" if refl else None)
            out.append({**finding_to_dict(f), "confidence": conf, "reflections": refl})
        elif f.check_id == "a2_2_sql_injection":
            inj = [{"parameter": p.parameter, "url": p.url, "methods": list(p.methods),
                    "confidence": p.confidence, "db": p.db, "cwe": f.cwe}
                   for p in sqli_hits(survey)]
            out.append({**finding_to_dict(f), "confidence": sqli_confidence(survey),
                        "injections": inj})
        elif f.check_id == "a2_3_open_redirect":
            red = [{"parameter": p.parameter, "url": p.url, "mechanism": p.mechanism,
                    "confidence": p.confidence, "cwe": f.cwe} for p in redirect_hits(survey)]
            conf = _vuln_confidence("a2_3_open_redirect", survey)
            out.append({**finding_to_dict(f), "confidence": conf, "redirects": red})
        elif f.check_id == "a2_4_path_traversal":
            trav = [{"parameter": p.parameter, "url": p.url, "signature": p.signature,
                     "confidence": p.confidence, "cwe": f.cwe} for p in traversal_hits(survey)]
            conf = "high" if trav else None
            out.append({**finding_to_dict(f), "confidence": conf, "traversals": trav})
        elif f.check_id == "a2_5_command_injection":
            cmds = [{"parameter": p.parameter, "url": p.url, "variant": p.variant,
                     "confidence": p.confidence, "cwe": f.cwe} for p in cmdinj_hits(survey)]
            conf = "medium" if cmds else None
            out.append({**finding_to_dict(f), "confidence": conf, "commands": cmds})
        else:
            out.append(finding_to_dict(f))
    return out


def render_json(target, variants, survey, findings, defects, vulns, cov, evidence) -> str:
    """Mashina uchun. Bu yadroning to'liq Report'i EMAS (passiv dalil yo'q):
    findings — A0 (yadro finding_to_dict formati), a1_findings — A1 nuqsonlari
    (alohida: P/E/T va coverage ga kirmaydi), active — ActiveEvidence.
    coverage — T_cov(page): scope = "page_controls" (passiv T emas).
    Ikki qoida manbai, ikki versiya: rules_version — yadro qoidalari (A0 shularga
    tayanadi), active_rules_version — plaginning o'z qoidalari (A1)."""
    doc = {
        "plugin_version": __version__,
        "rules_version": RULES_VERSION,
        "active_rules_version": ACTIVE_RULES_VERSION,
        "target": {"requested": target.requested, "host": target.host, "port": target.port},
        "complete": evidence.budget["complete"],
        "stop_reason": evidence.budget["stop_reason"],
        "variants": [v.to_dict() for v in variants],
        "survey": survey.to_dict(),
        "coverage": cov,
        "findings": [finding_to_dict(f) for f in findings],
        "a1_findings": [finding_to_dict(f) for f in defects],
        "a2_findings": a2_findings_json(vulns, survey),
        "active": asdict(evidence),
    }
    return json.dumps(doc, ensure_ascii=False, indent=2) + "\n"


def exit_code(findings, evidence) -> int:
    """not_applicable ≠ not_measured: "taalluqli emas" — o'lchangan natija (kod 0),
    "o'lchanmadi" — natija yo'q. Hammasi o'lchanmagan bo'lsagina 3; birortasi
    natija bergan, lekin skan to'liq bo'lmasa — 4."""
    if not any(f.measured for f in findings):
        return EXIT_NO_RESULT
    return EXIT_OK if evidence.budget["complete"] else EXIT_INCOMPLETE


# --- kirish nuqtasi ----------------------------------------------------------

def run_active(args, resolver=None, confirm=None, connector=None, clock=None,
               ssl_context=None) -> int:
    """`sergak active <url> --scope <host,...>` (bayroqlar: sergak active --help).
    resolver/confirm/connector/clock/ssl_context — testlar uchun injeksiya;
    berilmasa tizim resolver'i va standart (mahkamlangan IP'ga) ulanish.
    URL berilmagan bo'lsa (`sergak active`) — interaktiv rejim (sergak_active.interactive):
    u faqat argumentlarni to'playdi va shu funksiyani qayta chaqiradi."""
    if getattr(args, "url", None) is None:
        from sergak_active import interactive
        return interactive.run(resolver=resolver, confirm=confirm, connector=connector,
                               clock=clock, ssl_context=ssl_context)
    as_json = bool(getattr(args, "json", False))
    info_stream = sys.stderr if as_json else sys.stdout      # --json: stdout faqat JSON

    def info(text):
        print(text, file=info_stream)

    active_vuln = bool(getattr(args, "active_vuln", False))
    active = sorted(c.check_id for c in available_checks() if c.phase == Phase.ACTIVE)
    info(f"sergak-active {__version__}: plagin topildi")
    shown = active if active_vuln else [c for c in active if not c.startswith("a2_")]
    info(f"aktiv check'lar: {', '.join(shown)}"
         + ("" if active_vuln else "  (A2 o'chiq: --active-vuln kerak)"))
    try:
        scope, target = prepare(args)
        info(f"scope: {scope.describe()}")
        if active_vuln:
            print(VULN_WARNING, file=sys.stderr)
        if not has_consent(args, confirm):
            print("Rozilik berilmadi: skan boshlanmadi. Tasdiqlash uchun so'ralganda "
                  f"'{CONSENT_WORD}' deb yozing yoki --i-understand bering.", file=sys.stderr)
            return EXIT_NO_RESULT
        transport = build_transport(args, scope, target, resolver=resolver or system_resolver,
                                    connector=connector, clock=clock, ssl_context=ssl_context,
                                    info=info)
    except Refused as e:
        print(f"Xato: {e}. Skan boshlanmadi.", file=sys.stderr)
        return EXIT_REFUSED

    a0_1 = HeaderConsistencyCheck()
    variants: list = []
    survey = Survey()
    saved: list = []
    interrupted = failure = None
    try:
        with collecting(transport, saved.append):       # Ctrl+C / xatoda ham dalil olinadi
            a0_1.measure(transport, target, variants)
            collect(transport, target, survey, active_vuln=active_vuln)
    except KeyboardInterrupt:
        interrupted = True
    except Exception as e:  # noqa: BLE001  yig'ilgan natija chiqariladi, xato qayta ko'tariladi
        failure = e
    evidence = saved[-1]
    checks = [check() for check in SURVEY_CHECKS]
    defect_checks = [check() for check in DEFECT_CHECKS]
    vuln_checks = [check() for check in VULN_CHECKS] if active_vuln else []
    findings = [a0_1.evaluate(variants)] + [check.evaluate(survey) for check in checks]
    defects = [check.evaluate(survey) for check in defect_checks]     # coverage ga berilmaydi
    vulns = [check.evaluate(survey) for check in vuln_checks]         # A2: faqat --active-vuln
    cov = coverage.for_survey(survey)
    if interrupted or failure is not None:
        why = "foydalanuvchi to'xtatdi (Ctrl+C)" if interrupted else f"xato: {failure}"
        for group, group_checks in ((findings, [a0_1] + checks), (defects, defect_checks),
                                    (vulns, vuln_checks)):
            for i, (check, finding) in enumerate(zip(group_checks, group)):
                if finding.measured:                     # qisman natija — baholanmaydi
                    partial = check.unmeasured(f"skan uzildi — {why}",
                                               observed=finding.observed)
                    partial.probe_ids = finding.probe_ids
                    group[i] = partial
                else:
                    finding.issues.insert(0, f"skan uzildi — {why}")
        cov = {**cov, "E": None, "E_act": None, "t_cov_page": None, "c": {},
               "reason": f"skan uzildi — {why}"}

    sys.stdout.write(render_json(target, variants, survey, findings, defects, vulns, cov,
                                 evidence) if as_json else
                     "\n" + render_table(target, scope, variants, survey, findings, defects,
                                         vulns, cov, evidence))
    sys.stdout.flush()
    if failure is not None:
        raise failure
    if interrupted:
        print("To'xtatildi (Ctrl+C): yuqorida shu paytgacha yig'ilgan natija.", file=sys.stderr)
        return EXIT_INTERRUPTED
    if not any(f.measured for f in findings + defects + vulns):
        print("Natija yo'q: hech narsa solishtirilmadi (sabab yuqorida).", file=sys.stderr)
    elif not evidence.budget["complete"]:
        print("Diqqat: skan TO'LIQ EMAS — natija qisman.", file=sys.stderr)
    return exit_code(findings + defects + vulns, evidence)
