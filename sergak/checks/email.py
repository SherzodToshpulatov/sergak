"""Email qatlami: domen nomidan soxta xat yuborishga qarshi nazoratlar.

q qiymati qabul qiluvchi pochta serverining amaldagi xatti-harakatiga
asoslanadi: server yozuvni e'tiborsiz qoldirsa (permerror, bir nechta yozuv)
yoki nazorat soxta xatni umuman ajratmasa (+all, p=none), q = 0.

Har bir check faqat o'z yozuvi bo'yicha baholanadi. SPF — qaysi serverlar
ruxsat etilganini e'lon qilish; uni majburiy qo'llash (soxta xatni rad
etish yoki karantinga yuborish) masalasi faqat DMARC'da.

Check'lar Evidence.dns ustida ishlaydi; resolver ishonchsiz bo'lsa yoki
so'rovda xato bo'lsa, o'lchanmagan deb belgilanadi (DnsCheck).
"""
from __future__ import annotations

import re

from sergak.checks.base import DnsCheck, Finding
from sergak.collectors.dnsrec import spf_lookup_targets
from sergak.evidence import Evidence
from sergak.registry import register

CWE_SPOOF = "CWE-290"

# --- SPF (RFC 7208) ----------------------------------------------------------

SPF_LOOKUP_LIMIT = 10
SPF_VOID_LIMIT = 2              # RFC 7208 §4.6.4: 2 tadan ko'p void lookup -> permerror
SPF_MECHANISMS = {"all", "include", "a", "mx", "ptr", "ip4", "ip6", "exists"}
SPF_LOOKUP_MECHANISMS = {"include", "a", "mx", "ptr", "exists"}
_MODIFIER = re.compile(r"^([a-z][a-z0-9_.-]*)=(.*)$", re.IGNORECASE)


class SpfPermError(Exception):
    """Qabul qiluvchi server SPF'ni yaroqsiz deb e'tiborsiz qoldiradi."""


class SpfIncomplete(Exception):
    """Baholash uchun kerakli include/redirect yozuvi o'qilmagan."""


def _spf_target(name: str, includes: dict) -> str:
    sub = includes.get(name)
    if sub is None:
        raise SpfIncomplete(f"{name} yozuvi o'qilmagan")
    if sub.get("status") == "error":
        raise SpfIncomplete(f"{name} so'rovida xato: {sub.get('error', '')}")
    records = sub.get("records") or []
    if sub.get("status") != "ok" or len(records) != 1:
        raise SpfPermError(f"{name} da yagona SPF yozuvi yo'q")
    return records[0]


def spf_evaluate(record: str, includes: dict, void: dict | None = None,
                 domain: str = "") -> tuple[str | None, int]:
    """Yuqori darajadagi (yoki redirect orqali) 'all' kvalifikatori va DNS
    lookup'lar soni. include ichidagi 'all' natijaga ta'sir qilmaydi.

    void — a/mx/exists so'rovlari natijasi (kollektordan). Bo'sh javob (void)
    2 tadan oshsa — permerror. Kalit yo'q bo'lsa (makro, eski dalil) —
    hisoblanmaydi."""
    lookups = 0
    voids = 0
    void = void or {}

    def count_void(rec: str, rec_domain: str) -> None:
        nonlocal voids
        for key in spf_lookup_targets(rec, rec_domain):
            res = void.get(key)
            if res is None:
                continue
            if res.get("status") == "error":
                raise SpfIncomplete(f"{key} so'rovida xato: {res.get('error', '')}")
            if res.get("status") == "none":
                voids += 1
                if voids > SPF_VOID_LIMIT:
                    raise SpfPermError(f"void lookup'lar {SPF_VOID_LIMIT} tadan oshdi "
                                       f"({key} — yozuv yo'q)")

    def count() -> None:
        nonlocal lookups
        lookups += 1
        if lookups > SPF_LOOKUP_LIMIT:
            raise SpfPermError(f"DNS lookup'lar {SPF_LOOKUP_LIMIT} tadan oshdi")

    def walk(rec: str, seen: frozenset, rec_domain: str) -> str | None:
        count_void(rec, rec_domain)
        all_q, redirect = None, None
        for term in rec.split()[1:]:
            m = _MODIFIER.match(term)
            if m:
                if m.group(1).lower() == "redirect":
                    redirect = m.group(2).lower().rstrip(".")
                continue                        # exp va noma'lum modifikatorlar e'tiborsiz
            qualifier = term[0] if term[0] in "+-~?" else "+"
            mech = re.split(r"[:/]", term.lstrip("+-~?"), maxsplit=1)[0].lower()
            if mech not in SPF_MECHANISMS:
                raise SpfPermError(f"noma'lum mexanizm: {term}")
            if mech in SPF_LOOKUP_MECHANISMS:
                count()
            if mech == "include":
                target = term.split(":", 1)[1].lower().rstrip(".") if ":" in term else ""
                if not target or target in seen:
                    raise SpfPermError(f"yaroqsiz yoki aylanma include: {term}")
                walk(_spf_target(target, includes), seen | {target}, target)
            if mech == "all" and all_q is None:
                all_q = qualifier
        if all_q is None and redirect:
            if redirect in seen:
                raise SpfPermError(f"aylanma redirect: {redirect}")
            count()
            return walk(_spf_target(redirect, includes), seen | {redirect}, redirect)
        return all_q

    return walk(record, frozenset(), domain), lookups


@register
class SPFCheck(DnsCheck):
    check_id = "spf"
    name = "SPF"
    recommendation = "v=spf1 <ruxsat etilgan serverlar> -all (xat yubormasa: v=spf1 -all)"
    cwe = CWE_SPOOF
    owasp = "RFC 7208"

    def run(self, evidence: Evidence) -> Finding:
        spf = self.dns_query(evidence, "spf")
        if isinstance(spf, Finding):
            return spf
        records = spf.get("records") or []
        cname = evidence.dns.get("cname") or {}
        if cname.get("status") == "ok":
            return self._cname(evidence, spf, cname)
        if spf.get("status") != "ok" or not records:
            return self.finding(present=False, issues=[
                "SPF yo'q: istalgan server domen nomidan xat yubora oladi"])
        if len(records) > 1:
            return self.finding(present=True, quality=0.0, observed=records, issues=[
                "bir nechta SPF yozuvi (permerror): qabul qiluvchi SPF'ni e'tiborsiz qoldiradi"])

        try:
            all_q, lookups = spf_evaluate(records[0], evidence.dns.get("spf_includes") or {},
                                          evidence.dns.get("spf_void") or {},
                                          spf.get("domain") or evidence.dns.get("domain", ""))
        except SpfIncomplete as e:
            return self.unmeasured(f"SPF to'liq o'qilmadi: {e}", observed=records)
        except SpfPermError as e:
            return self.finding(present=True, quality=0.0, observed=records, issues=[
                f"permerror — {e}: qabul qiluvchi SPF'ni e'tiborsiz qoldiradi"])

        observed = records + [f"DNS lookup'lar: {lookups}/{SPF_LOOKUP_LIMIT}"]
        # -all (fail) va ~all (softfail): ro'yxatdan tashqari server aniq
        # "ruxsat etilmagan" deb belgilanadi. Bu natijani qanday qo'llash
        # (rad etish yoki karantin) — DMARC vazifasi.
        if all_q in ("-", "~"):
            return self.finding(present=True, quality=1.0, observed=observed)
        if all_q == "+":
            return self.finding(present=True, quality=0.0, observed=observed, issues=[
                "+all: istalgan server ruxsat etilgan"])
        # ?all va 'all' yo'qligi bir xil: natija neutral (RFC 7208 §4.7) —
        # ruxsat etilgan serverlar e'lon qilingan, begonalari esa ajratilmaydi.
        issue = ("?all (neutral)" if all_q == "?" else "'all' yo'q: standart natija neutral")
        return self.finding(present=True, quality=0.5, observed=observed, issues=[
            f"{issue}: ro'yxatda bo'lmagan server ruxsat etilmagan deb belgilanmaydi"])


    def _cname(self, evidence: Evidence, spf: dict, cname: dict) -> Finding:
        """rules-v2.3: domen CNAME — unga TXT/SPF qo'yib bo'lmaydi (RFC 1034 §3.6.2).
        CNAME maqsadining SPF'i (TXT javobida bo'lsa ham) saytniki emas va hech
        qachon SPF sifatida baholanmaydi — faqat observed'da ko'rsatiladi.
        DMARC (o'zi yoki meros, amaldagi p/sp) majburiy bo'lsa — soxta xatni DMARC
        to'xtatadi: SPF taalluqli emas. Aks holda — SPF yo'q (avvalgidek)."""
        name = spf.get("domain") or cname.get("domain") or evidence.dns.get("domain", "")
        target = cname.get("target") or "?"
        observed = [f"{name} CNAME {target}"]
        observed += [f"{target} TXT (CNAME maqsadiniki, baholanmadi): {r}"
                     for r in spf.get("records") or []]
        dmarc = evidence.dns.get("dmarc") or {}
        if dmarc.get("status") == "error":
            return self.unmeasured(f"{name} CNAME: SPF taalluqliligi DMARC'ga bog'liq, "
                                   f"DMARC so'rovida xato: {dmarc.get('error', '')}",
                                   observed=observed)
        if dmarc_enforced(dmarc):
            policy, pct = dmarc_policy(dmarc)
            where = dmarc.get("inherited_from") or dmarc.get("domain") or name
            observed.append(f"DMARC ({where}): {policy}" + (f", pct={pct}" if pct < 100 else ""))
            return self.finding(present=False, applicable=False, observed=observed, issues=[
                "CNAME'ga TXT/SPF qo'yib bo'lmaydi; himoyani DMARC ta'minlaydi"])
        return self.finding(present=False, observed=observed, issues=[
            "SPF yo'q: istalgan server domen nomidan xat yubora oladi (domen CNAME — "
            "SPF qo'yib bo'lmaydi, DMARC esa majburiy emas: p/sp=quarantine yoki reject kerak)"])


# --- DMARC (RFC 7489) --------------------------------------------------------

# quarantine va reject — ikkalasi ham majburiy qo'llash siyosati: soxta xat
# foydalanuvchining kirish qutisiga yetmaydi. T "nazorat ishlamaydi"
# ma'nosini bildirgani uchun ular orasida farq qilinmaydi.
# pct < 100 bo'lsa, tanlanmagan xatlarga bir pog'ona past siyosat qo'llanadi
# (RFC 7489 §6.6.4): reject -> quarantine (baribir majburiy), quarantine ->
# none (xatlarning bir qismi himoyasiz).
DMARC_POLICIES = {"none", "quarantine", "reject"}


def parse_dmarc(record: str) -> dict[str, str]:
    tags = {}
    for part in record.split(";"):
        k, sep, v = part.partition("=")
        if sep and k.strip():
            tags.setdefault(k.strip().lower(), v.strip())
    return tags


def dmarc_policy(dmarc: dict) -> tuple[str | None, int]:
    """Amaldagi siyosat va pct. Yozuv yaroqsiz bo'lsa siyosat None."""
    records = dmarc.get("records") or []
    if dmarc.get("status") != "ok" or len(records) != 1:
        return None, 100
    tags = parse_dmarc(records[0])
    policy = tags.get("p", "").lower()
    if policy not in DMARC_POLICIES:
        return None, 100
    sp = tags.get("sp", "").lower()
    if (dmarc.get("inherited_from") or dmarc.get("inherited")) and sp in DMARC_POLICIES:
        policy = sp                             # subdomen uchun sp= amal qiladi
    try:
        pct = max(0, min(100, int(tags.get("pct", "100"))))
    except ValueError:
        pct = 100
    return policy, pct


def dmarc_enforced(dmarc: dict) -> bool:
    """DMARC soxta xatni haqiqatan to'xtatadimi: amaldagi siyosat (meros bo'lsa sp=,
    bo'lmasa p=) reject yoki quarantine, va quarantine pct=0 emas (pct=0 — amalda
    p=none, DMARCCheck q=0 bilan bir xil)."""
    policy, pct = dmarc_policy(dmarc)
    return policy == "reject" or (policy == "quarantine" and pct > 0)


@register
class DMARCCheck(DnsCheck):
    """p=reject (har qanday pct) -> 1; p=quarantine pct=100 -> 1;
    p=quarantine 0<pct<100 -> 0.5; p=quarantine pct=0 -> 0 (barcha xatlarga
    p=none qo'llanadi); p=none -> 0 (faqat monitoring).
    Xom yozuv dalilda (Evidence.dns) va observed'da saqlanadi."""
    check_id = "dmarc"
    name = "DMARC"
    recommendation = "v=DMARC1; p=reject; rua=mailto:dmarc@example.com"
    cwe = CWE_SPOOF
    owasp = "RFC 7489"

    def run(self, evidence: Evidence) -> Finding:
        dmarc = self.dns_query(evidence, "dmarc")
        if isinstance(dmarc, Finding):
            return dmarc
        records = dmarc.get("records") or []
        if dmarc.get("status") != "ok" or not records:
            return self.finding(present=False, issues=[
                "DMARC yo'q: soxta From: manzilli xat bo'yicha siyosat yo'q"])

        where = f"_dmarc.{dmarc.get('domain')}"
        inherited_from = dmarc.get("inherited_from") or (
            dmarc.get("domain") if dmarc.get("inherited") else None)
        if inherited_from:
            where += f" (asosiy domendan meros: {inherited_from}; subdomen uchun sp=, bo'lmasa p=)"
        observed = [f"{where}: {r}" for r in records]
        if len(records) > 1:
            return self.finding(present=True, quality=0.0, observed=observed, issues=[
                "bir nechta DMARC yozuvi: qabul qiluvchi DMARC'ni qo'llamaydi"])

        policy, pct = dmarc_policy(dmarc)
        if policy is None:
            return self.finding(present=True, quality=0.0, observed=observed, issues=[
                "p= yo'q yoki yaroqsiz: siyosat qo'llanilmaydi"])

        if policy == "none":
            return self.finding(present=True, quality=0.0, observed=observed, issues=[
                f"{'sp' if inherited_from else 'p'}=none: faqat monitoring, "
                "soxta xatlar yetkaziladi"])
        if policy == "quarantine" and pct == 0:
            return self.finding(present=True, quality=0.0, observed=observed, issues=[
                "pct=0: quarantine hech bir xatga qo'llanmaydi — amalda p=none "
                "(RFC 7489 §6.6.4)"])
        if policy == "quarantine" and pct < 100:
            return self.finding(present=True, quality=0.5, observed=observed, issues=[
                f"pct={pct}: quarantine xatlarning faqat {pct}% iga qo'llanadi, "
                "qolganiga p=none (RFC 7489 §6.6.4)"])
        return self.finding(present=True, quality=1.0, observed=observed)
