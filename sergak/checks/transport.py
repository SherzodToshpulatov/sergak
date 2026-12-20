"""Transport qatlami check'lari (HSTS esa headers.py da, lekin profilda shu
qatlamga kiradi): HTTPS'ga yo'naltirish, TLS sertifikati, TLS protokoli va
CAA. TLS check'lari Evidence.tls, CAA esa Evidence.dns ustida ishlaydi.

Yaroqsiz sertifikatda HTTP kollektori skanni to'xtatmaydi: header'larni
tekshiruvsiz ulanish orqali yig'adi va Evidence.http_tls_verified = False qiladi.
tls_cert bunday holatda sertifikat xatosini q = 0 bilan baholaydi (TLS
kollektori dalili bo'lmasa ham).
"""
from __future__ import annotations

from urllib.parse import urlparse

from sergak.checks.base import (Check, DnsCheck, Finding, aia_port_policy_reason,
                                final_tls_error, tls_chain_completed)
from sergak.collectors.tls import NO_ISSUER_CODES
from sergak.evidence import Evidence
from sergak.registry import register


@register
class HTTPSRedirectCheck(Check):
    """HTTP so'rovi HTTPS'ga yo'naltiriladimi.

    Faqat skan http:// dan boshlanganda baholanadi. https:// dan boshlangan
    skanda HTTP versiyasining xatti-harakati noma'lum -> taalluqli emas.

    rules-v2.1: alohida HTTP tekshiruvi (evidence.http_probe, http://<host>/):
    HTTPS'ga yo'naltirsa — ok; HTTP'da kontent bersa — yo'q; javob bermasa
    (ulanish rad etildi yoki qayta urinishdan keyin timeout) HTTP orqali hech
    narsa ochilmaydi, yo'naltirish talab qilinmaydi -> taalluqli emas (Mozilla
    Observatory: redirection-not-needed-no-http); rules-v2.2: host unreachable
    (qayta urinishdan keyin) ham — taalluqli emas; boshqa xato — o'lchanmadi.
    Tekshiruv bo'lmasa (eski dalil, nostandart port) — avvalgi qoida (zanjir).
    """
    PROBE_REASONS = {"refused": "rad etildi", "timeout": "timeout"}
    # rules-v2.2: ICMP host unreachable (qayta urinishdan keyin) — ham taalluqli emas.
    HOST_UNREACHABLE = "HTTP xizmati yetib bo'lmaydi (host unreachable)"
    check_id = "https_redirect"
    name = "HTTPS'ga yo'naltirish"
    recommendation = "Barcha HTTP so'rovlarini 301 bilan HTTPS'ga yo'naltiring"
    cwe = "CWE-319"
    owasp = "ASVS 4.0 V9.1"

    def run(self, evidence: Evidence) -> Finding:
        probe = evidence.http_probe
        if probe:
            result, chain = probe.get("result"), probe.get("chain") or [probe.get("url")]
            if result == "redirect_https":
                return self.finding(present=True, quality=1.0, observed=[" -> ".join(chain)])
            if result == "content":
                return self.finding(present=False, observed=chain, issues=[
                    "sayt HTTP orqali ochiladi va HTTPS'ga yo'naltirmaydi"])
            if result == "host_unreachable":
                return self.finding(present=False, applicable=False,
                                    observed=[f"{probe.get('url')}: {probe.get('error')}"],
                                    issues=[self.HOST_UNREACHABLE])
            if result in self.PROBE_REASONS:
                return self.finding(present=False, applicable=False,
                                    observed=[f"{probe.get('url')}: {probe.get('error')}"],
                                    issues=[f"HTTP xizmati javob bermadi "
                                            f"({self.PROBE_REASONS[result]}) — "
                                            "yo'naltirish talab qilinmaydi"])
            return self.unmeasured(f"HTTP tekshiruvi xatosi: {probe.get('error')}",
                                   observed=chain)
        start = urlparse(evidence.url).scheme
        final = urlparse(evidence.final_url).scheme
        chain = evidence.redirect_chain or [evidence.url, evidence.final_url]
        if start != "http":
            return self.finding(present=False, applicable=False)
        if final != "https":
            return self.finding(present=False, observed=chain, issues=[
                "sayt HTTP orqali ochiladi va HTTPS'ga yo'naltirmaydi"])
        return self.finding(present=True, quality=1.0, observed=[" -> ".join(chain)])


# --- TLS ---------------------------------------------------------------------

TLS_OWASP = "ASVS 4.0 V9.1"

# OpenSSL tekshiruv kodlari (X509_V_ERR_*).
V_EXPIRED, V_NOT_YET_VALID, V_REVOKED, V_HOSTNAME = 10, 9, 23, 62
V_SELF_SIGNED = 18              # leaf o'zi imzolagan
V_UNTRUSTED_ROOT = 19           # server yuborgan zanjir ishonchsiz ildizda tugaydi
CHAIN_NOT_TRUSTED = "zanjir ishonchli ildizga yetmaydi"


class TLSCheck(Check):
    """TLS dalili ustidagi check'lar uchun umumiy mantiq."""

    HTTPS_REASONS = {"refused": "ulanish rad etildi", "timeout": "timeout",
                     "tls_error": "TLS handshake xatosi"}

    def tls_data(self, evidence: Evidence) -> dict | Finding:
        if evidence.https_error:
            # rules-v2.1: HTTPS'ga ulanib bo'lmadi — nazorat yo'q (missing, not_applicable emas).
            err = evidence.https_error
            why = self.HTTPS_REASONS.get(err.get("result"), err.get("result"))
            return self.finding(present=False, observed=[f"{err.get('url')}: {err.get('error')}"],
                                issues=[f"sayt HTTPS'ni qo'llab-quvvatlamaydi ({why})"])
        if (evidence.http_probe is not None
                and urlparse(evidence.final_url).scheme == "http"):
            # rules-v2.1: https://<host>/ ulanadi, lekin HTTP'ga yo'naltiradi — HTTPS
            # orqali kontent yo'q, amalda HTTPS'siz sayt (missing).
            return self.finding(present=False, observed=[" -> ".join(evidence.redirect_chain)],
                                issues=["sayt HTTPS'ni qo'llab-quvvatlamaydi (HTTPS'dan "
                                        "HTTP'ga yo'naltiradi)"])
        tls = evidence.tls
        if tls is None:
            return self.unmeasured("TLS dalili yig'ilmagan")
        if tls.get("skipped"):
            return self.finding(present=False, applicable=False, issues=[tls["skipped"]])
        if tls.get("error"):
            return self.unmeasured(f"TLS ulanishi xatosi: {tls['error']}")
        if tls.get("interception_suspected"):
            # Kollektor saytning emas, oraliq proksining sertifikati va
            # shifrini ko'rgan: natija saytni ifodalamaydi.
            return self.unmeasured(
                "TLS oraliq proksi orqali ko'rilgan bo'lishi mumkin (issuer: "
                f"{tls.get('issuer')}): natija saytni ifodalamaydi",
                observed=[f"issuer: {tls.get('issuer')}"])
        return tls


@register
class TLSCertificateCheck(TLSCheck):
    """Brauzer sertifikatni qabul qiladimi.

    Tekshiruvdan o'tmasa brauzer ogohlantirish beradi va foydalanuvchi uni
    o'tkazib yuborishga o'rgatiladi — himoya amalda yo'q (q = 0). Yagona
    istisno: server oraliq sertifikatni yubormagan, lekin zanjir AIA orqali
    ishonchli ildizgacha haqiqatan quriladi (TLS kollektori tasdiqlagan).
    Chrome (AIA) va Firefox (oldindan yuklangan oraliqlar) sahifani ochadi,
    boshqa mijozlar esa ulanmaydi -> q = 0.5. Xato kodining o'ziga
    tayanilmaydi: u noma'lum ildizda ham bir xil.

    AIA manzili yo'q, javob sertifikat emas yoki ichki manzilga olib boradi
    -> q = 0 (brauzer ham zanjirni qura olmaydi). AIA'ni tarmoq xatosi
    sababli yuklab bo'lmasa -> NOT_MEASURED (o'lchash xatosi).
    """
    check_id = "tls_cert"
    name = "TLS sertifikati"
    recommendation = "Ishonchli CA sertifikati, to'liq zanjir, domen nomi mos, muddati amalda"
    cwe = "CWE-295"
    owasp = TLS_OWASP

    def run(self, evidence: Evidence) -> Finding:
        tls = self.tls_data(evidence)
        if isinstance(tls, Finding):
            proxy = (evidence.tls or {}).get("interception_suspected")
            if tls.measured or evidence.http_tls_verified or proxy:
                return tls
            # TLS dalili yo'q, lekin HTTP kollektori sertifikat xatosini ko'rgan.
            return self._from_http_errors(evidence)
        if tls.get("handshake_error"):
            # Sertifikatgacha yetib bo'lmadi; protokol muammosi tls_protocol'da.
            return self.unmeasured(f"handshake muvaffaqiyatsiz: {tls['handshake_error']}")

        observed = [f"issuer: {tls.get('issuer')}", f"subject: {tls.get('subject')}",
                    f"amal qiladi: {tls.get('not_before')} — {tls.get('not_after')}"]
        if tls.get("verified"):
            if not evidence.http_tls_verified:
                # Ikki kollektor zid: sahifa header'lari xatoli ulanishda olingan.
                return self._from_http_errors(evidence, observed)
            return self.finding(present=True, quality=1.0, observed=observed)

        code, msg = tls.get("verify_code"), tls.get("verify_error") or ""
        if code in NO_ISSUER_CODES and not tls.get("self_signed"):
            aia = tls.get("aia") or {}
            observed += [f"AIA: {f['url']}" + (f" — {f['error']}" if f.get("error") else "")
                         for f in aia.get("fetched", [])]
            if tls_chain_completed(evidence):
                return self.finding(present=True, quality=0.5, observed=observed, issues=[
                    "oraliq sertifikat yuborilmagan: zanjir AIA orqali ishonchli ildizgacha "
                    "quriladi — Chrome/Firefox tiklaydi, boshqa mijozlar ulanmaydi"])
            if not aia:
                return self.unmeasured(f"AIA tekshirilmagan: zanjirni baholab bo'lmadi ({msg})",
                                       observed=observed)
            if aia.get("measured") is False:
                reason = (aia_port_policy_reason(evidence)
                          or f"AIA yuklashda tarmoq xatosi: {aia.get('error')}")
                return self.unmeasured(reason, observed=observed)
            detail = aia.get("error")
            if aia.get("verifier_reason") and aia["verifier_reason"] != detail:
                detail += f"; tekshiruvchi: {aia['verifier_reason']}"
            return self.finding(present=True, quality=0.0, observed=observed, issues=[
                f"{CHAIN_NOT_TRUSTED}: {detail} ({msg})"])

        reasons = {V_EXPIRED: "muddati o'tgan", V_NOT_YET_VALID: "hali amal qilmaydi",
                   V_REVOKED: "bekor qilingan", V_HOSTNAME: "domen nomiga mos emas"}
        if code == V_UNTRUSTED_ROOT and not tls.get("self_signed"):
            return self.finding(present=True, quality=0.0, observed=observed, issues=[
                f"{CHAIN_NOT_TRUSTED}: server yuborgan ildiz CA ishonch omborida yo'q ({msg})"])
        if code == V_SELF_SIGNED or tls.get("self_signed"):
            issue = "o'zi imzolagan (self-signed) sertifikat"
        else:
            issue = reasons.get(code, "tekshiruvdan o'tmadi")
        return self.finding(present=True, quality=0.0, observed=observed,
                            issues=[f"sertifikat {issue}: brauzer ogohlantirish beradi ({msg})"])

    def _from_http_errors(self, evidence: Evidence, observed=()) -> Finding:
        """TLS kollektori dalili yo'q yoki zid: HTTP kollektori ko'rgan xato."""
        error = final_tls_error(evidence) or {}
        reason = f"{error.get('url')}: {error.get('error')}"
        if error.get("code") in NO_ISSUER_CODES:
            # Oraliq sertifikat yo'qmi yoki ildiz noma'lummi — faqat AIA hal qiladi.
            return self.unmeasured(f"zanjirni AIA orqali tekshirib bo'lmadi ({reason})",
                                   observed=observed)
        return self.finding(present=True, quality=0.0, observed=list(observed), issues=[
            f"sertifikat tekshiruvdan o'tmadi: brauzer ogohlantirish beradi ({reason})"])


# rules-v2.4: server RFC 5746 xavfsiz qayta kelishuvini qo'llamaydi. Brauzerlar
# ulanadi (Firefox: security.ssl.require_safe_negotiation = false; Chromium:
# SSL_OP_LEGACY_SERVER_CONNECT), lekin ulanish CVE-2009-3555 sinfidagi
# hujumlarga ochiq. Muallif qarori: q = 0.5 (uz100 tahlil rejasida q = 0
# sezgirlik varianti).
LEGACY_RENEGOTIATION_Q = 0.5
LEGACY_RENEGOTIATION_ISSUE = ("server RFC 5746 xavfsiz qayta kelishuvini qo'llamaydi "
                              "(CVE-2009-3555 sinfi): ulanish faqat mijoz tomonidagi "
                              "legacy ruxsati bilan o'rnatildi")


@register
class TLSProtocolCheck(TLSCheck):
    """Server oddiy zamonaviy mijoz bilan kelishgan protokol va shifr.

    Faqat kelishilgan ulanish baholanadi: server qo'shimcha ravishda eski
    protokollarni ham qo'llab-quvvatlashini aniqlash ataylab past versiya
    bilan ulanishni talab qiladi (aktiv skan), shuning uchun bu yerda yo'q.
    """
    check_id = "tls_protocol"
    name = "TLS protokoli va shifr"
    recommendation = "TLS 1.3 (yoki TLS 1.2 + ECDHE va AEAD shifr: AES-GCM, ChaCha20)"
    cwe = "CWE-327"
    owasp = TLS_OWASP

    def run(self, evidence: Evidence) -> Finding:
        tls = self.tls_data(evidence)
        if isinstance(tls, Finding):
            return tls
        if tls.get("handshake_error"):
            if tls.get("protocol_rejected"):
                return self.finding(present=True, quality=0.0,
                                    observed=[tls["handshake_error"]], issues=[
                    "server faqat eskirgan protokol (TLS 1.0/1.1) taklif qiladi: "
                    "zamonaviy brauzer ulanmaydi"])
            return self.unmeasured(f"handshake muvaffaqiyatsiz: {tls['handshake_error']}")

        proto, cipher = tls.get("protocol") or "", tls.get("cipher") or ""
        observed = [f"{proto} {cipher}"]
        if proto == "TLSv1.3":
            q, issues = 1.0, []
        elif proto == "TLSv1.2":
            if any(a in cipher.upper() for a in ("GCM", "CHACHA20")):
                q, issues = 1.0, []
            else:
                q, issues = 0.5, [f"{cipher}: CBC rejimi (padding oracle sinfidagi hujumlar), "
                                  "AEAD shifr afzal"]
        else:
            q, issues = 0.0, [f"{proto}: eskirgan protokol"]
        if tls.get("legacy_renegotiation"):
            q, issues = min(q, LEGACY_RENEGOTIATION_Q), issues + [LEGACY_RENEGOTIATION_ISSUE]
        return self.finding(present=True, quality=q, observed=observed, issues=issues)


# --- CAA ---------------------------------------------------------------------

@register
class CAACheck(DnsCheck):
    """CAA: qaysi CA'lar domen uchun sertifikat berishi mumkin.

    CA'lar sertifikat berishdan oldin CAA'ni tekshirishi majburiy (CA/B
    Forum BR 3.2.2.8). issue/issuewild bo'lmasa, yozuv hech qaysi CA'ni
    cheklamaydi (masalan, faqat iodef) -> q = 0.
    """
    check_id = "caa"
    name = "CAA yozuvi"
    recommendation = 'example.com. CAA 0 issue "letsencrypt.org"'
    cwe = "CWE-295"
    owasp = TLS_OWASP

    def run(self, evidence: Evidence) -> Finding:
        caa = self.dns_query(evidence, "caa")
        if isinstance(caa, Finding):
            return caa
        records = caa.get("records") or []
        if caa.get("status") != "ok" or not records:
            return self.finding(present=False, issues=[
                "CAA yo'q: istalgan CA domen uchun sertifikat berishi mumkin"])
        observed = [f"{caa.get('domain')}: {r['flags']} {r['tag']} \"{r['value']}\""
                    for r in records]
        if caa.get("inherited_from"):
            observed.append(f"asosiy domendan meros: {caa['inherited_from']}")
        if any(r["tag"] in ("issue", "issuewild") for r in records):
            return self.finding(present=True, quality=1.0, observed=observed)
        return self.finding(present=True, quality=0.0, observed=observed, issues=[
            "issue/issuewild yo'q: hech qaysi CA cheklanmagan"])
