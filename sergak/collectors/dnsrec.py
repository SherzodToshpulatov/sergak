"""Passiv DNS kollektori (fayl nomi dns.py emas: dnspython bilan to'qnashadi).

Faqat ochiq yozuvlar o'qiladi: A/AAAA, MX, CNAME, TXT (SPF, DMARC), CAA. Har
bir so'rov dalilga yoziladi.

Ishonchlilik himoyasi: resolver ishlamasa (tarmoq yo'q, filtr, timeout),
hamma so'rov "yozuv yo'q" bo'lib ko'rinadi va soxta topilma paydo bo'ladi.
Shuning uchun avval saytning o'z manzili (A/AAAA) so'raladi: topilmasa,
natija ishonchsiz (reliable=False) va boshqa so'rov yuborilmaydi. Bundan
tashqari har bir so'rov uch holatdan birini oladi:
    ok    — javob bor
    none  — NXDOMAIN yoki NoAnswer: yozuv haqiqatan yo'q
    error — timeout, SERVFAIL va h.k.: natija noma'lum
"error" holatidagi yozuvga tayanadigan check o'lchanmagan deb belgilanadi.
"error" faqat bitta qayta urinishdan keyin qo'yiladi (timeout, SERVFAIL).

Subdomen o'z yozuvi bo'lmagani uchun asosiy domen yozuvidan foydalansa
(DMARC, CAA), dalilda inherited_from = asosiy domen.

Tashkilot (asosiy) domeni Public Suffix List bo'yicha aniqlanadi — DMARC
qabul qiluvchilari ham shunday qiladi (RFC 7489 §3.2). Ro'yxat
publicsuffixlist paketi bilan birga keladi, tarmoqqa chiqilmaydi. Masalan,
.uz zonasida co.uz, com.uz, net.uz, org.uz — ochiq suffiks, gov.uz esa
oddiy ro'yxatdan o'tgan domen.
"""
from __future__ import annotations

import ipaddress
import re
from functools import lru_cache

from sergak.collectors import retry
from sergak.evidence import RequestLog

# Qabul qiluvchi server bajaradigan DNS lookup'lar chegarasi (RFC 7208 §4.6.4).
SPF_LOOKUP_LIMIT = 10
_SPF_TARGET = re.compile(r"^(?:[+\-~?]?include:|redirect=)(\S+)$", re.IGNORECASE)
# a, mx, exists — manzili bor yoki yozuvning o'z domeni; /cidr qismi tashlanadi.
_SPF_LOOKUP = re.compile(r"^[+\-~?]?(a|mx|exists)(?::([^/\s]+))?(?:/\S*)?$", re.IGNORECASE)


def spf_lookup_targets(record: str, domain: str) -> list[str]:
    """Void lookup hisoblanadigan so'rovlar kalitlari ("a:dom", "mx:dom", "exists:dom").

    Makro (%{i} va h.k.) bor manzillar va ptr tashlanadi: ular jo'natuvchining
    IP manziliga bog'liq, passiv o'lchab bo'lmaydi.
    """
    out = []
    for term in record.split()[1:]:
        m = _SPF_LOOKUP.match(term)
        if not m:
            continue
        mech, target = m.group(1).lower(), m.group(2)
        if mech == "exists" and not target:
            continue
        target = (target or domain).lower().rstrip(".")
        if "%" not in target:
            out.append(f"{mech}:{target}")
    return out


def email_domain(host: str) -> str:
    host = host.lower().rstrip(".")
    return host[4:] if host.startswith("www.") else host


@lru_cache(maxsize=1)
def _psl():
    from publicsuffixlist import PublicSuffixList
    return PublicSuffixList()


def org_domain(domain: str) -> str:
    """PSL bo'yicha ro'yxatdan o'tgan domen (ochiq suffiks + bitta label).
    Domenning o'zi ochiq suffiks bo'lsa, o'zi qaytariladi."""
    return _psl().privatesuffix(domain.lower().rstrip(".")) or domain


def is_spf(txt: str) -> bool:
    return txt.lower() == "v=spf1" or txt.lower().startswith("v=spf1 ")


def is_dmarc(txt: str) -> bool:
    return re.match(r"^v\s*=\s*DMARC1\s*(;|$)", txt, re.IGNORECASE) is not None


def _rdata_text(rdtype: str, r) -> str | dict:
    if rdtype in ("A", "AAAA"):
        return r.address
    if rdtype == "MX":
        return f"{r.preference} {r.exchange.to_text()}"
    if rdtype == "TXT":
        return b"".join(r.strings).decode("utf-8", "replace")
    if rdtype == "CNAME":
        return r.target.to_text()
    if rdtype == "CAA":
        return {"flags": r.flags, "tag": r.tag.decode("ascii", "replace").lower(),
                "value": r.value.decode("utf-8", "replace")}
    return r.to_text()


class _Querier:
    def __init__(self, resolver, log: list[RequestLog]):
        self.resolver, self.log = resolver, log

    def __call__(self, name: str, rdtype: str) -> dict:
        import dns.resolver

        def resolve():
            try:
                return self.resolver.resolve(name, rdtype)
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
                return None                     # javob bor: yozuv yo'q
        try:
            answer, _ = retry.call(
                resolve, log=self.log,
                entry=lambda: RequestLog("DNS", f"dns:{name}?type={rdtype}", None))
        except Exception as e:  # noqa: BLE001  timeout, SERVFAIL — qayta urinishdan keyin
            return {"status": "error", "records": [], "error": retry.describe(e)}
        if answer is None:
            return {"status": "none", "records": []}
        return {"status": "ok", "records": [_rdata_text(rdtype, r) for r in answer]}


def _filtered(result: dict, pred) -> dict:
    """TXT natijasidan faqat kerakli yozuvlarni qoldiradi (SPF yoki DMARC)."""
    if result["status"] != "ok":
        return result
    records = [t for t in result["records"] if pred(t)]
    return {"status": "ok" if records else "none", "records": records}


def _void_query(query, key: str) -> dict:
    """a: A, bo'sh bo'lsa AAAA (ikkalasi bo'sh — void); mx: MX; exists: A."""
    mech, target = key.split(":", 1)
    if mech == "mx":
        res = query(target, "MX")
    else:
        res = query(target, "A")
        if mech == "a" and res["status"] == "none":
            res = query(target, "AAAA")
    out = {"status": res["status"]}
    if res.get("error"):
        out["error"] = res["error"]
    return out


def _spf_walk(query, domain: str, record: str) -> tuple[dict, dict]:
    """include/redirect manzillarini (TXT) va a/mx/exists manzillarini (void
    lookup uchun) rekursiv o'qiydi, har biri ko'pi bilan 10 ta. Lookup'larni
    hisoblash va baholash check'da bajariladi."""
    includes: dict[str, dict] = {}
    void: dict[str, dict] = {}
    queue = [(domain, record)]
    while queue:
        rec_domain, rec = queue.pop(0)
        for key in spf_lookup_targets(rec, rec_domain):
            if key not in void and len(void) < SPF_LOOKUP_LIMIT:
                void[key] = _void_query(query, key)
        for term in rec.split()[1:]:
            m = _SPF_TARGET.match(term)
            if not m or m.group(1).lower() in includes or len(includes) >= SPF_LOOKUP_LIMIT:
                continue
            target = m.group(1).lower().rstrip(".")
            res = _filtered(query(target, "TXT"), is_spf)
            includes[target] = res
            if res["status"] == "ok" and len(res["records"]) == 1:
                queue.append((target, res["records"][0]))
    return includes, void


def _cname(query, name: str) -> dict:
    """Nomning o'zidagi CNAME: {status, records, domain, target}. target — maqsad
    (kichik harf, oxirgi nuqtasiz) yoki None."""
    res = query(name, "CNAME")
    target = None
    if res["status"] == "ok" and res["records"]:
        target = str(res["records"][0]).lower().rstrip(".")
    elif res["status"] == "ok":
        res = {"status": "none", "records": []}
    return {**res, "domain": name, "target": target}


def _caa(query, host: str) -> dict:
    """CAA daraxt bo'ylab qidiriladi (RFC 8659 §3): birinchi topilgan to'plam
    amal qiladi. Qidiruv asosiy domenda (PSL) to'xtaydi: ochiq suffiks
    (masalan, co.uz) sayt egasining nazoratida emas."""
    labels = host.split(".")
    depth = len(org_domain(host).split("."))
    for i in range(len(labels) - depth + 1):
        name = ".".join(labels[i:])
        res = query(name, "CAA")
        if res["status"] != "none":
            return {**res, "domain": name, "inherited_from": name if name != host else None}
    return {"status": "none", "records": [], "domain": None, "inherited_from": None}


def default_resolver(timeout: float):
    import dns.resolver
    r = dns.resolver.Resolver()
    r.lifetime = timeout
    return r


def collect(host: str, *, resolver=None,
            timeout: float = 5.0) -> tuple[dict, list[RequestLog]]:
    """resolver — dns.resolver.Resolver ga o'xshash, .resolve(name, rdtype)
    metodi bor obyekt. Testlarda soxta resolver beriladi."""
    log: list[RequestLog] = []
    host = (host or "").lower().rstrip(".")
    try:
        ipaddress.ip_address(host)
        return {"skipped": "sayt IP manzil orqali ochilgan: DNS yozuvlari yo'q"}, log
    except ValueError:
        pass

    try:
        query = _Querier(resolver or default_resolver(timeout), log)
        address = {t: query(host, t) for t in ("A", "AAAA")}
        reliable = any(r["status"] == "ok" for r in address.values())
        domain = email_domain(host)
        data: dict = {"host": host, "domain": domain, "reliable": reliable, "address": address}
        if not reliable:
            errors = [r.get("error") for r in address.values() if r.get("error")]
            data["unreliable_reason"] = (f"saytning o'z manzili topilmadi ({host}): "
                                         + ("; ".join(errors) or "javob bo'sh"))
            return data, log

        data["mx"] = query(domain, "MX")

        # CNAME bo'lgan nomda boshqa yozuv (TXT ham) bo'lishi mumkin emas (RFC 1034
        # §3.6.2). TXT so'rovi resolver'da CNAME maqsadiga o'tadi — u boshqa
        # domenning (masalan, hosting provayderining) SPF'i, saytniki emas. Shuning
        # uchun CNAME bo'lsa SPF o'qilmaydi: o'z TXT'i yo'q (status none).
        data["cname"] = _cname(query, domain)
        if data["cname"]["status"] == "ok":
            spf = {"status": "none", "records": [], "cname": data["cname"]["target"]}
        else:                                     # CNAME yo'q yoki so'rov xatosi — avvalgidek
            spf = _filtered(query(domain, "TXT"), is_spf)
        data["spf"] = {**spf, "domain": domain}
        if spf["status"] == "ok" and len(spf["records"]) == 1:
            data["spf_includes"], data["spf_void"] = _spf_walk(query, domain,
                                                                spf["records"][0])

        dmarc = _filtered(query(f"_dmarc.{domain}", "TXT"), is_dmarc)
        dmarc_domain, org = domain, org_domain(domain)
        if dmarc["status"] == "none" and org != domain:
            fallback = _filtered(query(f"_dmarc.{org}", "TXT"), is_dmarc)
            if fallback["status"] != "none":      # topildi yoki xato — asosiy domenniki
                dmarc, dmarc_domain = fallback, org
        # Meros faqat yozuv asosiy domendan haqiqatan olinganda.
        inherited = dmarc_domain != domain and dmarc["status"] == "ok"
        data["dmarc"] = {**dmarc, "domain": dmarc_domain, "inherited": inherited,
                         "inherited_from": dmarc_domain if inherited else None}

        data["caa"] = _caa(query, host)
        return data, log
    except Exception as e:  # noqa: BLE001  kollektor xatosi skanni to'xtatmaydi
        return {"host": host, "error": f"{type(e).__name__}: {e}"}, log
