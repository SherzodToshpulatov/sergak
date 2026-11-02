"""TLS va DNS/email qatlamlari testlari. Tarmoqsiz: Evidence.tls/dns qo'lda
yaratiladi, kollektorlar soxta resolver yoki soxta handshake bilan sinaladi."""
import datetime
import json
import ssl
from types import SimpleNamespace

import dns.exception
import dns.resolver
import pytest

from sergak.checks.base import Status
from sergak.checks.email import DMARCCheck, SPFCheck
from sergak.checks.transport import CAACheck, TLSCertificateCheck, TLSProtocolCheck
from sergak.collectors import dnsrec, tls as tlscol
from sergak.engine import Engine
from sergak.evidence import Evidence

# --- Yordamchilar ------------------------------------------------------------

TLS_OK = {
    "host": "t.uz", "port": 443, "verified": True, "verify_error": None, "verify_code": None,
    "protocol": "TLSv1.3", "cipher": "TLS_AES_128_GCM_SHA256", "cipher_bits": 128,
    "issuer": "CN=R11,O=Let's Encrypt,C=US", "subject": "CN=t.uz", "san": ["t.uz"],
    "not_before": "2026-09-01T00:00:00+00:00", "not_after": "2026-11-30T00:00:00+00:00",
    "self_signed": False, "interception_suspected": False,
}


def ok(*records):
    return {"status": "ok", "records": list(records)}


NONE = {"status": "none", "records": []}
ERROR = {"status": "error", "records": [], "error": "LifetimeTimeout"}


def tls(**kw):
    return {**TLS_OK, **kw}


def dnsd(spf=("v=spf1 -all",), dmarc=("v=DMARC1; p=reject",), includes=None,
         caa=({"flags": 0, "tag": "issue", "value": "letsencrypt.org"},), inherited=False, **kw):
    def res(v):
        return v if isinstance(v, dict) else ok(*v)
    d = {
        "host": "t.uz", "domain": "t.uz", "reliable": True,
        "address": {"A": ok("203.0.113.5"), "AAAA": NONE},
        "mx": ok("10 mail.t.uz."),
        "spf": {**res(spf), "domain": "t.uz"},
        "spf_includes": includes or {},
        "dmarc": {**res(dmarc), "domain": "t.uz", "inherited": inherited},
        "caa": {**res(caa), "domain": "t.uz"},
    }
    d.update(kw)
    return d


def ev(tls=None, dns=None, headers=(), url="https://t.uz") -> Evidence:
    return Evidence(url=url, final_url=url, status_code=200, headers=list(headers),
                    tls=tls, dns=dns)


# --- TLS sertifikati ---------------------------------------------------------

@pytest.mark.parametrize("kw,q", [
    ({}, 1.0),
    ({"verified": False, "verify_code": 10, "verify_error": "certificate has expired"}, 0.0),
    ({"verified": False, "verify_code": 62, "verify_error": "Hostname mismatch"}, 0.0),
    ({"verified": False, "verify_code": 18, "self_signed": True}, 0.0),
    ({"verified": False, "verify_code": 19}, 0.0),                    # self-signed zanjirda
    # oraliq sertifikat yuborilmagan: 0.5 faqat AIA zanjirni haqiqatan to'ldirsa
    ({"verified": False, "verify_code": 20, "chain_len": 1,
      "aia": {"chain_completed": True, "fetched": []}}, 0.5),
    # AIA o'lchandi, zanjir ishonchli ildizga yetmaydi
    ({"verified": False, "verify_code": 20, "chain_len": 1,
      "aia": {"chain_completed": False, "measured": True, "error": "x", "fetched": []}}, 0.0),
    ({"verified": False, "verify_code": 20, "chain_len": 3,
      "aia": {"chain_completed": False, "measured": True, "error": "x", "fetched": []}}, 0.0),
    ({"verified": False, "verify_code": 20, "chain_len": 1, "self_signed": True}, 0.0),
])
def test_tls_cert(kw, q):
    f = TLSCertificateCheck().run(ev(tls=tls(**kw)))
    assert f.present and f.quality == q


@pytest.mark.parametrize("aia", [
    None,                                                              # AIA tekshirilmagan
    {"chain_completed": False, "measured": False, "error": "ConnectError", "fetched": []},
])
def test_tls_cert_no_issuer_without_aia_measurement_is_not_measured(aia):
    kw = {"verified": False, "verify_code": 20, "chain_len": 1}
    if aia:
        kw["aia"] = aia
    assert TLSCertificateCheck().run(ev(tls=tls(**kw))).status == Status.NOT_MEASURED


def test_tls_cert_issuer_always_in_observed():
    f = TLSCertificateCheck().run(ev(tls=tls(verified=False, verify_code=10)))
    assert "issuer: CN=R11,O=Let's Encrypt,C=US" in f.observed


@pytest.mark.parametrize("protocol,cipher,q", [
    ("TLSv1.3", "TLS_AES_256_GCM_SHA384", 1.0),
    ("TLSv1.2", "ECDHE-RSA-AES128-GCM-SHA256", 1.0),
    ("TLSv1.2", "ECDHE-ECDSA-CHACHA20-POLY1305", 1.0),
    ("TLSv1.2", "ECDHE-RSA-AES256-SHA384", 0.5),                    # CBC
    ("TLSv1.1", "ECDHE-RSA-AES128-SHA", 0.0),
])
def test_tls_protocol(protocol, cipher, q):
    assert TLSProtocolCheck().run(ev(tls=tls(protocol=protocol, cipher=cipher))).quality == q


def test_tls_protocol_rejected_old_only_server():
    t = {"host": "t.uz", "port": 443, "handshake_error": "UNSUPPORTED_PROTOCOL",
         "protocol_rejected": True}
    f = TLSProtocolCheck().run(ev(tls=t))
    assert (f.status, f.quality) == (Status.MISCONFIGURED, 0.0)
    # sertifikatgacha yetib bo'lmadi -> sertifikat o'lchanmagan
    assert not TLSCertificateCheck().run(ev(tls=t)).measured


@pytest.mark.parametrize("t,measured", [
    (None, False),                                                     # eski dalil
    ({"error": "ConnectionRefusedError"}, False),
    ({"host": "t.uz", "handshake_error": "SSLV3_ALERT_HANDSHAKE_FAILURE",
      "protocol_rejected": False}, False),
    ({"skipped": "sayt HTTPS orqali ochilmaydi"}, True),               # haqiqatan taalluqli emas
])
def test_tls_not_applicable_cases(t, measured):
    for check in (TLSCertificateCheck(), TLSProtocolCheck()):
        f = check.run(ev(tls=t))
        assert f.status == (Status.NOT_APPLICABLE if measured else Status.NOT_MEASURED)


def test_tls_interception_is_unmeasured_and_visible():
    t = tls(issuer="CN=Kaspersky Anti-Virus Personal Root Certificate,O=AO Kaspersky Lab",
            interception_suspected=True)
    for check in (TLSCertificateCheck(), TLSProtocolCheck()):
        f = check.run(ev(tls=t))
        assert f.status == Status.NOT_MEASURED and not f.measured
        assert "Kaspersky" in f.issues[0]


# --- TLS kollektori (soxta handshake bilan) ----------------------------------

def make_der(issuer_cn: str, subject_cn: str = "t.uz") -> bytes:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, subject_cn)]))
            .issuer_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, issuer_cn)]))
            .public_key(key.public_key()).serial_number(1)
            .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=90))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(subject_cn)]), False)
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.DER)


@pytest.mark.parametrize("issuer,suspected", [
    ("Kaspersky Anti-Virus Personal Root Certificate", True),
    ("ESET SSL Filter CA", True),
    ("FortiGate CA", True),
    ("R11", False),
    ("DigiCert Global G2 TLS RSA SHA256 2020 CA1", False),
    ("Sectigo RSA Domain Validation Secure Server CA", False),
])
def test_describe_cert_records_issuer_and_flags_interception(issuer, suspected):
    d = tlscol.describe_cert(make_der(issuer))
    assert d["issuer"] == f"CN={issuer}"
    assert d["interception_suspected"] is suspected
    assert d["san"] == ["t.uz"]


def test_tls_collector_reads_issuer_even_when_verification_fails(monkeypatch):
    calls = []

    def fake_handshake(host, port, ctx, timeout):
        calls.append(ctx.verify_mode)
        if ctx.verify_mode == ssl.CERT_REQUIRED:
            e = ssl.SSLCertVerificationError(1, "certificate verify failed")
            e.verify_code, e.verify_message = 20, "unable to get local issuer certificate"
            raise e
        return {"protocol": "TLSv1.3", "cipher": "TLS_AES_128_GCM_SHA256", "cipher_bits": 128,
                "der": make_der("Zscaler Root CA"), "chain_len": 1}

    monkeypatch.setattr(tlscol.netguard, "check_url", lambda url: None)
    monkeypatch.setattr(tlscol, "_handshake", fake_handshake)
    data, log = tlscol.collect("https://t.uz")
    assert calls == [ssl.CERT_REQUIRED, ssl.CERT_NONE]
    assert [(r.method, r.url) for r in log] == [("TLS", "tls://t.uz:443")] * 2
    assert data["verified"] is False and data["issuer"] == "CN=Zscaler Root CA"
    assert data["interception_suspected"] is True
    assert not TLSCertificateCheck().run(ev(tls=data)).measured


def test_tls_collector_netguard_runs_before_connecting(monkeypatch):
    monkeypatch.setattr(tlscol, "_handshake", lambda *a: pytest.fail("ulanish bo'lmasligi kerak"))
    data, log = tlscol.collect("https://127.0.0.1")
    assert "bloklandi" in data["error"] and log == []


def test_tls_collector_skips_plain_http():
    data, log = tlscol.collect("http://t.uz")
    assert "skipped" in data and log == []


# --- CAA ---------------------------------------------------------------------

@pytest.mark.parametrize("caa,status,q", [
    (({"flags": 0, "tag": "issue", "value": "letsencrypt.org"},), Status.OK, 1.0),
    (({"flags": 0, "tag": "issuewild", "value": ";"},), Status.OK, 1.0),
    (({"flags": 0, "tag": "iodef", "value": "mailto:x@t.uz"},), Status.MISCONFIGURED, 0.0),
    (NONE, Status.MISSING, 0.0),
])
def test_caa(caa, status, q):
    f = CAACheck().run(ev(dns=dnsd(caa=caa)))
    assert (f.status, f.quality) == (status, q)


def test_caa_query_error_is_unmeasured():
    f = CAACheck().run(ev(dns=dnsd(caa=ERROR)))
    assert f.status == Status.NOT_MEASURED


# --- SPF ---------------------------------------------------------------------

def lookups(n):
    return "v=spf1 " + " ".join(f"a:h{i}.t.uz" for i in range(n)) + " -all"


@pytest.mark.parametrize("spf,q", [
    ("v=spf1 -all", 1.0),
    ("v=spf1 ip4:203.0.113.0/24 ~all", 1.0),
    ("v=spf1 mx ?all", 0.5),
    ("v=spf1 mx", 0.5),                                    # all yo'q: standart neutral
    ("v=spf1 +all", 0.0),
    ("v=spf1 mx foo:bar -all", 0.0),                      # noma'lum mexanizm
    (lookups(10), 1.0),
    (lookups(11), 0.0),                                    # permerror
    ("v=spf1 exp=explain.t.uz unknown-mod=x -all", 1.0),
])
def test_spf(spf, q):
    f = SPFCheck().run(ev(dns=dnsd(spf=(spf,))))
    assert f.present and f.quality == q


@pytest.mark.parametrize("spf", ["v=spf1 ~all", "v=spf1 ?all", "v=spf1 +all"])
def test_spf_is_independent_of_dmarc(spf):
    # Majburiy qo'llash faqat DMARC'da: SPF bahosi DMARC siyosatiga bog'liq emas.
    qs = {SPFCheck().run(ev(dns=dnsd(spf=(spf,), dmarc=dmarc))).quality
          for dmarc in (("v=DMARC1; p=reject",), ("v=DMARC1; p=none",),
                        ("v=DMARC1; p=reject; pct=50",), NONE, ERROR)}
    assert len(qs) == 1


V_NONE, V_OK, V_ERR = {"status": "none"}, {"status": "ok"}, {"status": "error", "error": "Timeout"}


@pytest.mark.parametrize("record,void,status,q", [
    # 2 ta void — chegarada, ruxsat
    ("v=spf1 a:x1.t.uz a:x2.t.uz -all", {"a:x1.t.uz": V_NONE, "a:x2.t.uz": V_NONE},
     Status.OK, 1.0),
    # 3 ta void — permerror (RFC 7208 §4.6.4)
    ("v=spf1 a:x1.t.uz mx:x2.t.uz exists:x3.t.uz -all",
     {"a:x1.t.uz": V_NONE, "mx:x2.t.uz": V_NONE, "exists:x3.t.uz": V_NONE},
     Status.MISCONFIGURED, 0.0),
    # bare a/mx — yozuvning o'z domeni; /cidr tashlanadi
    ("v=spf1 a/24 mx a:x1.t.uz -all", {"a:t.uz": V_NONE, "mx:t.uz": V_NONE, "a:x1.t.uz": V_NONE},
     Status.MISCONFIGURED, 0.0),
    # javobi bor so'rovlar void emas
    ("v=spf1 a:x1.t.uz a:x2.t.uz a:x3.t.uz -all",
     {"a:x1.t.uz": V_OK, "a:x2.t.uz": V_NONE, "a:x3.t.uz": V_NONE}, Status.OK, 1.0),
    # so'rov xatosi — o'lchanmadi, void emas
    ("v=spf1 a:x1.t.uz -all", {"a:x1.t.uz": V_ERR}, Status.NOT_MEASURED, 0.0),
    # dalilda yo'q (makro yoki eski dalil) — hisoblanmaydi
    ("v=spf1 a:x1.t.uz a:x2.t.uz a:x3.t.uz -all", {}, Status.OK, 1.0),
])
def test_spf_void_lookups(record, void, status, q):
    f = SPFCheck().run(ev(dns=dnsd(spf=(record,), spf_void=void)))
    assert (f.status, f.quality) == (status, q)
    if q == 0.0 and status == Status.MISCONFIGURED:
        assert "void lookup" in f.issues[0] and "permerror" in f.issues[0]


def test_spf_void_lookups_counted_across_includes():
    # include ichidagi bare 'a' — include domenining o'zi uchun so'raladi.
    inc = {"_spf.mail.uz": ok("v=spf1 a mx ~all")}
    void = {"a:t.uz": V_NONE, "a:_spf.mail.uz": V_NONE, "mx:_spf.mail.uz": V_NONE}
    f = SPFCheck().run(ev(dns=dnsd(spf=("v=spf1 a include:_spf.mail.uz -all",),
                                   includes=inc, spf_void=void)))
    assert f.quality == 0.0 and "void" in f.issues[0]


@pytest.mark.parametrize("record,domain,keys", [
    ("v=spf1 a mx -all", "t.uz", ["a:t.uz", "mx:t.uz"]),
    ("v=spf1 +a:Mail.T.uz./24 -mx:x.uz//64 ?exists:e.uz -all", "t.uz",
     ["a:mail.t.uz", "mx:x.uz", "exists:e.uz"]),
    ("v=spf1 exists:%{i}.spf.t.uz ptr ip4:1.2.3.4 include:x.uz all", "t.uz", []),
])
def test_spf_lookup_targets(record, domain, keys):
    assert dnsrec.spf_lookup_targets(record, domain) == keys


def test_spf_multiple_records_is_permerror():
    f = SPFCheck().run(ev(dns=dnsd(spf=("v=spf1 -all", "v=spf1 mx -all"))))
    assert (f.status, f.quality) == (Status.MISCONFIGURED, 0.0)


def test_spf_include_lookups_are_counted_recursively():
    inc = {"_spf.mail.uz": ok("v=spf1 " + " ".join(f"a:m{i}.uz" for i in range(9)) + " ~all")}
    assert SPFCheck().run(ev(dns=dnsd(spf=("v=spf1 include:_spf.mail.uz -all",),
                                      includes=inc))).quality == 1.0          # 1 + 9 = 10
    f = SPFCheck().run(ev(dns=dnsd(spf=("v=spf1 mx include:_spf.mail.uz -all",),
                                   includes=inc)))                            # 11
    assert f.quality == 0.0 and "permerror" in f.issues[0]


def test_spf_redirect_uses_target_all():
    inc = {"spf.t.uz": ok("v=spf1 ip4:203.0.113.0/24 -all")}
    f = SPFCheck().run(ev(dns=dnsd(spf=("v=spf1 redirect=spf.t.uz",), includes=inc,
                                   dmarc=NONE)))
    assert f.quality == 1.0


def test_spf_include_without_record_is_permerror_but_error_is_unmeasured():
    rec = ("v=spf1 include:gone.uz -all",)
    f = SPFCheck().run(ev(dns=dnsd(spf=rec, includes={"gone.uz": NONE})))
    assert (f.status, f.quality) == (Status.MISCONFIGURED, 0.0)
    f = SPFCheck().run(ev(dns=dnsd(spf=rec, includes={"gone.uz": ERROR})))
    assert f.status == Status.NOT_MEASURED


def test_spf_missing_vs_query_error():
    assert SPFCheck().run(ev(dns=dnsd(spf=NONE))).status == Status.MISSING
    f = SPFCheck().run(ev(dns=dnsd(spf=ERROR)))
    assert f.status == Status.NOT_MEASURED


# --- DMARC -------------------------------------------------------------------

@pytest.mark.parametrize("record,q", [
    ("v=DMARC1; p=reject; rua=mailto:d@t.uz", 1.0),
    ("v=DMARC1; p=quarantine", 1.0),                  # ikkalasi ham majburiy qo'llash
    ("v=DMARC1; p=quarantine; pct=100", 1.0),
    ("v=DMARC1; p=none; rua=mailto:d@t.uz", 0.0),
    ("v=DMARC1; p=reject; pct=50", 1.0),              # qolganiga quarantine — baribir majburiy
    ("v=DMARC1; p=reject; pct=0", 1.0),
    ("v=DMARC1; p=quarantine; pct=99", 0.5),          # qolganiga p=none
    ("v=DMARC1; p=quarantine; pct=1", 0.5),
    ("v=DMARC1; p=quarantine; pct=0", 0.0),           # amalda p=none
    ("v=DMARC1; p=none; pct=50", 0.0),
    ("v=DMARC1; p=reject; sp=none", 1.0),             # o'z yozuvi: sp= faqat subdomenlarga
    ("v=DMARC1; p=none; sp=reject; pct=10", 0.0),     # real saytda uchragan shakl
    ("v=DMARC1; rua=mailto:d@t.uz", 0.0),             # p yo'q
    ("v=DMARC1; p=block", 0.0),                       # yaroqsiz p
])
def test_dmarc(record, q):
    f = DMARCCheck().run(ev(dns=dnsd(dmarc=(record,))))
    assert f.present and f.quality == q


def test_dmarc_multiple_records_ignored():
    f = DMARCCheck().run(ev(dns=dnsd(dmarc=("v=DMARC1; p=reject", "v=DMARC1; p=none"))))
    assert (f.status, f.quality) == (Status.MISCONFIGURED, 0.0)


def test_dmarc_inherited_uses_sp():
    d = dnsd(dmarc=("v=DMARC1; p=reject; sp=none",), inherited=True)
    assert DMARCCheck().run(ev(dns=d)).quality == 0.0
    d = dnsd(dmarc=("v=DMARC1; p=reject",), inherited=True)       # sp yo'q -> p
    f = DMARCCheck().run(ev(dns=d))
    assert f.quality == 1.0 and "meros" in f.observed[0]


def test_dmarc_missing():
    assert DMARCCheck().run(ev(dns=dnsd(dmarc=NONE))).status == Status.MISSING


# --- DNS kollektori va ishonchsiz resolver -----------------------------------

class FakeResolver:
    """{(nom, tur): javob ro'yxati yoki istisno}; ro'yxatda yo'q -> NXDOMAIN."""

    def __init__(self, answers=None, default=None):
        self.answers, self.default, self.asked = answers or {}, default, []

    def resolve(self, name, rdtype):
        self.asked.append((name, rdtype))
        a = self.answers.get((name, rdtype), self.default)
        if a is None:
            raise dns.resolver.NXDOMAIN()
        if isinstance(a, Exception):
            raise a
        return a


def txt(s):
    return SimpleNamespace(strings=[s.encode()])


def caa(tag, value):
    return SimpleNamespace(flags=0, tag=tag.encode(), value=value.encode())


A = [SimpleNamespace(address="203.0.113.5")]


@pytest.mark.parametrize("exc", [dns.exception.Timeout(), dns.resolver.NoNameservers()])
def test_broken_resolver_makes_dns_checks_unmeasured(exc):
    r = FakeResolver(default=exc)
    data, log = dnsrec.collect("www.t.uz", resolver=r)
    assert data["reliable"] is False and "topilmadi" in data["unreliable_reason"]
    # Har bir so'rov bir marta qayta uriniladi; manzil topilmagach boshqa
    # so'rov yuborilmaydi; har bir urinish xatosi bilan log'da.
    assert [x.url for x in log] == ["dns:www.t.uz?type=A"] * 2 + ["dns:www.t.uz?type=AAAA"] * 2
    assert all(x.error for x in log)
    for check in (SPFCheck(), DMARCCheck(), CAACheck()):
        f = check.run(ev(dns=data))
        assert f.status == Status.NOT_MEASURED
    s = Engine().analyze(ev(dns=data, tls=tls())).scores["sergak-v2"]
    assert "email" not in s.layers
    assert {"spf", "dmarc", "caa"} <= set(s.not_measured)


def test_resolver_returning_nxdomain_everywhere_is_also_unreliable():
    # Saytning o'zi ham "yo'q" bo'lsa — bu resolver muammosi, "yozuv yo'q" emas.
    data, _ = dnsrec.collect("t.uz", resolver=FakeResolver())
    assert data["reliable"] is False
    assert SPFCheck().run(ev(dns=data)).status == Status.NOT_MEASURED


def test_working_resolver_real_absence_is_missing():
    data, log = dnsrec.collect("www.t.uz", resolver=FakeResolver({("www.t.uz", "A"): A}))
    assert data["reliable"] is True and data["domain"] == "t.uz"
    assert SPFCheck().run(ev(dns=data)).status == Status.MISSING
    assert DMARCCheck().run(ev(dns=data)).status == Status.MISSING
    assert CAACheck().run(ev(dns=data)).status == Status.MISSING
    assert all(x.method == "DNS" and x.url.startswith("dns:") for x in log)


def test_partial_resolver_failure_only_affects_that_query():
    r = FakeResolver({
        ("t.uz", "A"): A,
        ("t.uz", "TXT"): dns.exception.Timeout(),
        ("_dmarc.t.uz", "TXT"): [txt("v=DMARC1; p=reject")],
        ("t.uz", "CAA"): [caa("issue", "letsencrypt.org")],
    })
    data, _ = dnsrec.collect("t.uz", resolver=r)
    assert not SPFCheck().run(ev(dns=data)).measured
    assert DMARCCheck().run(ev(dns=data)).status == Status.OK
    assert CAACheck().run(ev(dns=data)).status == Status.OK


def test_dns_collector_full_walk():
    r = FakeResolver({
        ("portal.example.uz", "A"): A,
        ("portal.example.uz", "TXT"): [txt("google-site-verification=x"),
                                       txt("v=spf1 include:_spf.mail.uz -all")],
        ("_spf.mail.uz", "TXT"): [txt("v=spf1 ip4:198.51.100.0/24 ~all")],
        ("_dmarc.example.uz", "TXT"): [txt("v=DMARC1; p=reject; sp=none")],
        ("example.uz", "CAA"): [caa("issue", "letsencrypt.org")],
    })
    data, log = dnsrec.collect("portal.example.uz", resolver=r)
    assert data["spf"]["records"] == ["v=spf1 include:_spf.mail.uz -all"]
    assert data["spf_includes"]["_spf.mail.uz"]["status"] == "ok"
    assert data["dmarc"]["domain"] == "example.uz" and data["dmarc"]["inherited"]
    assert data["caa"]["domain"] == "example.uz"                      # daraxt bo'ylab
    assert SPFCheck().run(ev(dns=data)).quality == 1.0
    assert DMARCCheck().run(ev(dns=data)).quality == 0.0               # subdomen: sp=none
    assert len(log) == len(r.asked)                                    # har so'rov log'da


def test_dns_collector_queries_void_targets():
    r = FakeResolver({
        ("t.uz", "A"): A,
        ("t.uz", "TXT"): [txt("v=spf1 a mx a:gone.t.uz exists:%{i}.e.t.uz include:_spf.t.uz -all")],
        ("t.uz", "MX"): [SimpleNamespace(preference=10, exchange=SimpleNamespace(
            to_text=lambda: "mail.t.uz."))],
        ("_spf.t.uz", "TXT"): [txt("v=spf1 mx -all")],
    })
    data, _ = dnsrec.collect("t.uz", resolver=r)
    assert {k: v["status"] for k, v in data["spf_void"].items()} == {
        "a:t.uz": "ok", "mx:t.uz": "ok", "a:gone.t.uz": "none", "mx:_spf.t.uz": "none"}
    # a: A bo'sh bo'lsa AAAA ham so'raladi; makroli exists so'ralmaydi
    assert ("gone.t.uz", "A") in r.asked and ("gone.t.uz", "AAAA") in r.asked
    assert not [q for q in r.asked if "%" in q[0]]
    assert SPFCheck().run(ev(dns=data)).quality == 1.0             # 2 void — chegarada


@pytest.mark.parametrize("domain,org", [
    ("example.uz", "example.uz"), ("my.example.uz", "example.uz"),
    ("example.co.uz", "example.co.uz"), ("www.example.co.uz", "example.co.uz"),
    ("example.com.uz", "example.com.uz"), ("mail.shop.example.com.uz", "example.com.uz"),
    ("example.org.uz", "example.org.uz"), ("example.net.uz", "example.net.uz"),
    # PSL'da gov.uz ochiq suffiks emas: gov.uz — oddiy ro'yxatdan o'tgan domen.
    ("my.gov.uz", "gov.uz"), ("portal.my.gov.uz", "gov.uz"),
    ("co.uz", "co.uz"),                                    # ochiq suffiksning o'zi
])
def test_org_domain(domain, org):
    assert dnsrec.org_domain(domain) == org


@pytest.mark.parametrize("host,domain,org", [
    ("shop.example.co.uz", "shop.example.co.uz", "example.co.uz"),
    ("www.example.com.uz", "example.com.uz", "example.com.uz"),
    ("api.example.com.uz", "api.example.com.uz", "example.com.uz"),
])
def test_dmarc_and_caa_stop_at_psl_org_domain(host, domain, org):
    r = FakeResolver({
        (host, "A"): A,
        (f"_dmarc.{org}", "TXT"): [txt("v=DMARC1; p=reject")],
        (org, "CAA"): [caa("issue", "letsencrypt.org")],
    })
    data, _ = dnsrec.collect(host, resolver=r)
    assert data["domain"] == domain
    assert data["dmarc"]["domain"] == org and data["dmarc"]["inherited"] == (domain != org)
    assert data["caa"]["domain"] == org
    assert DMARCCheck().run(ev(dns=data)).status == Status.OK
    assert CAACheck().run(ev(dns=data)).status == Status.OK
    # Ochiq suffiks (co.uz, com.uz) hech qachon so'ralmaydi.
    suffix = org.split(".", 1)[1]
    assert not [q for q in r.asked if q[0] in (suffix, f"_dmarc.{suffix}")]


def test_caa_absent_on_psl_domain_does_not_climb_to_suffix():
    r = FakeResolver({("www.example.co.uz", "A"): A})
    data, _ = dnsrec.collect("www.example.co.uz", resolver=r)
    assert data["caa"] == {"status": "none", "records": [], "domain": None,
                           "inherited_from": None}
    assert [q for q in r.asked if q[1] == "CAA"] == [("www.example.co.uz", "CAA"),
                                                    ("example.co.uz", "CAA")]
    assert CAACheck().run(ev(dns=data)).status == Status.MISSING


def test_ip_host_dns_not_applicable():
    data, log = dnsrec.collect("203.0.113.5", resolver=FakeResolver())
    assert "skipped" in data and log == []
    f = SPFCheck().run(ev(dns=data))
    assert f.status == Status.NOT_APPLICABLE and f.measured


# --- sergak-v2: qatlamlar bo'yicha P, E, T -----------------------------------

GOOD = [
    ("Content-Security-Policy", "default-src 'self'; script-src 'self' 'nonce-r4nd'"),
    ("Strict-Transport-Security", "max-age=31536000"),
    ("X-Frame-Options", "DENY"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "strict-origin-when-cross-origin"),
    ("Permissions-Policy", "camera=(), geolocation=(self)"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
    ("Set-Cookie", "sid=x; Secure; HttpOnly; SameSite=Lax"),
]


def v2(**kw):
    return Engine().analyze(ev(headers=GOOD, **kw)).scores["sergak-v2"]


def test_v2_all_layers_effective():
    s = v2(tls=tls(), dns=dnsd())
    assert set(s.layers) == {"browser", "transport", "email"}
    assert (s.P, s.E, s.T, s.is_theater) == (100.0, 100.0, 0.0, False)
    assert s.not_measured == []


def test_v2_transport_layer_with_tls():
    # tls_protocol q=0.5 (CBC); https_redirect taalluqli emas (https:// dan boshlangan).
    s = v2(tls=tls(protocol="TLSv1.2", cipher="ECDHE-RSA-AES256-SHA384"), dns=dnsd())
    t = s.layers["transport"]
    # og'irliklar: tls_cert 3 + tls_protocol 2 + hsts 2 + caa 1 = 8; yo'qotish 2×0.5 = 1
    assert (t.P, t.E, t.T) == (100.0, 87.5, 0.12)
    assert t.breakdown == {"tls_protocol": 12.5}


def test_v2_email_theater():
    # SPF va DMARC bor, lekin hech biri soxta xatni to'xtatmaydi.
    s = v2(tls=tls(), dns=dnsd(spf=("v=spf1 +all",), dmarc=("v=DMARC1; p=none",)))
    e = s.layers["email"]
    assert (e.P, e.E, e.T) == (100.0, 0.0, 1.0)
    assert e.breakdown == {"dmarc": 66.7, "spf": 33.3}
    # Email og'irligi 0.5: umumiy E = (100 + 100 + 0.5×0) / 2.5 = 80
    assert (s.P, s.E, s.T) == (100.0, 80.0, 0.2)
    assert s.breakdown == {"dmarc": 13.3, "spf": 6.7}


def test_v2_email_missing_is_not_theater():
    s = v2(tls=tls(), dns=dnsd(spf=NONE, dmarc=NONE))
    assert (s.layers["email"].P, s.layers["email"].E, s.layers["email"].T) == (0.0, 0.0, None)


def test_v2_whole_site_theater_across_layers():
    theater = [
        ("Content-Security-Policy", "default-src * 'unsafe-inline'"),
        ("Strict-Transport-Security", "max-age=0"),
        ("X-Frame-Options", "ALLOW-FROM https://a.uz"),
        ("X-Content-Type-Options", "sniff"),
    ]
    e = ev(headers=theater, tls=tls(verified=False, verify_code=10), dns=dnsd(
        spf=("v=spf1 +all",), dmarc=("v=DMARC1; p=none",),
        caa=({"flags": 0, "tag": "iodef", "value": "mailto:x@t.uz"},)))
    s = Engine().analyze(e).scores["sergak-v2"]
    assert s.layers["browser"].T == 1.0 and s.layers["email"].T == 1.0
    assert s.layers["transport"].T == pytest.approx(0.75, abs=0.01)   # faqat tls_protocol ishlaydi
    assert s.is_theater


# --- Eski dalil: yangi check'lar o'lchanmaydi, natijalar o'zgarmaydi ---------

def test_old_evidence_new_checks_unmeasured_scores_unchanged():
    old = Evidence("https://t.uz", "https://t.uz", 200, list(GOOD))
    rep = Engine().analyze(old)
    s = rep.scores["sergak-v2"]
    assert set(s.layers) == {"browser", "transport"}
    assert s.not_measured == ["tls_cert", "tls_protocol", "caa", "dmarc", "spf"]
    assert s.not_applicable == ["https_redirect"]
    assert (s.P, s.E, s.layers["transport"].P, s.layers["transport"].E) == (100, 100, 100, 100)
    new = {f.check_id: f for f in rep.findings
           if f.check_id in ("tls_cert", "tls_protocol", "caa", "dmarc", "spf")}
    assert all(f.status == Status.NOT_MEASURED for f in new.values())
    # sergak-v1 yangi check'larni umuman ko'rmaydi (30+25+20+15, xxp yo'q)
    assert rep.scores["sergak-v1"].sn == 90


def test_old_json_without_tls_dns_loads():
    d = Evidence("https://t.uz", "https://t.uz", 200, list(GOOD)).to_dict()
    del d["tls"], d["dns"]
    e = Evidence.from_dict(d)
    assert e.tls is None and e.dns is None


def test_evidence_roundtrip_with_tls_dns():
    e = ev(headers=GOOD, tls=tls(), dns=dnsd(spf=("v=spf1 ~all",)))
    e2 = Evidence.from_dict(json.loads(json.dumps(e.to_dict())))
    assert Engine().analyze(e2).scores == Engine().analyze(e).scores


# --- Dvigatel: kollektor xatosi skanni to'xtatmaydi --------------------------

def test_scan_survives_collector_failures(monkeypatch):
    from sergak.collectors import http

    def boom(*a, **kw):
        raise RuntimeError("kutilmagan xato")

    monkeypatch.setattr(http, "collect_site", lambda url, http_url, **kw: ev(headers=GOOD))
    monkeypatch.setattr(tlscol, "collect", boom)
    monkeypatch.setattr(dnsrec, "collect", boom)
    rep = Engine().scan("https://t.uz")
    assert "kutilmagan xato" in rep.evidence.tls["error"]
    assert "kutilmagan xato" in rep.evidence.dns["error"]
    assert set(rep.score.not_measured) == {"tls_cert", "tls_protocol", "caa", "dmarc", "spf"}
    assert (rep.score.P, rep.score.E) == (100.0, 100.0)


# --- rules-v2.3: SPF domeni CNAME --------------------------------------------

CNAME_OK = {"status": "ok", "records": ["app.paas.example."], "domain": "t.uz",
            "target": "app.paas.example"}
SPF_CNAME = {"status": "none", "records": [], "cname": "app.paas.example"}


@pytest.mark.parametrize("dmarc,inherited,status", [
    (("v=DMARC1; p=reject",), False, Status.NOT_APPLICABLE),
    (("v=DMARC1; p=quarantine",), False, Status.NOT_APPLICABLE),
    (("v=DMARC1; p=quarantine; pct=50",), False, Status.NOT_APPLICABLE),
    (("v=DMARC1; p=none; sp=reject",), True, Status.NOT_APPLICABLE),   # meros: sp
    (("v=DMARC1; p=reject",), True, Status.NOT_APPLICABLE),            # meros, sp yo'q: p
    (("v=DMARC1; p=reject; sp=none",), True, Status.MISSING),
    (("v=DMARC1; p=quarantine; pct=0",), False, Status.MISSING),       # amalda p=none
    (("v=DMARC1; p=none",), False, Status.MISSING),
    (("v=DMARC1; p=reject", "v=DMARC1; p=reject"), False, Status.MISSING),  # bir nechta
    (("v=DMARC1",), False, Status.MISSING),                             # p= yo'q
    (NONE, False, Status.MISSING),
    (ERROR, False, Status.NOT_MEASURED),
])
def test_spf_cname_depends_on_dmarc(dmarc, inherited, status):
    d = dnsd(spf=SPF_CNAME, dmarc=dmarc, inherited=inherited, cname=CNAME_OK)
    f = SPFCheck().run(ev(dns=d))
    assert f.status == status
    assert f.observed[0] == "t.uz CNAME app.paas.example"
    if status == Status.NOT_APPLICABLE:
        assert f.issues == ["CNAME'ga TXT/SPF qo'yib bo'lmaydi; himoyani DMARC ta'minlaydi"]


@pytest.mark.parametrize("cname", [None, {"status": "none", "records": []},
                                   {"status": "error", "records": [], "error": "x"}])
def test_spf_without_cname_unchanged(cname):
    """CNAME yo'q, so'rov xatosi yoki eski dalil (cname kaliti yo'q) — avvalgidek."""
    kw = {} if cname is None else {"cname": cname}
    assert SPFCheck().run(ev(dns=dnsd(spf=NONE, **kw))).status == Status.MISSING
    assert SPFCheck().run(ev(dns=dnsd(**kw))).quality == 1.0


class Chain(list):
    """dnspython Answer o'rnida: yozuvlar + CNAME zanjiri oxiri."""
    def __init__(self, records, canonical):
        super().__init__(records)
        self.canonical_name = canonical


def test_collector_cname_from_txt_chain():
    r = FakeResolver({
        ("api.t.uz", "A"): A,
        ("api.t.uz", "TXT"): Chain([txt("v=spf1 include:paas.example ~all")],   # maqsadniki
                                   "App.PaaS.example."),
        ("_dmarc.t.uz", "TXT"): [txt("v=DMARC1; p=reject")],
    })
    data, log = dnsrec.collect("api.t.uz", resolver=r)
    assert data["cname"] == {"status": "ok", "records": ["app.paas.example."],
                             "domain": "api.t.uz", "target": "app.paas.example"}
    assert data["spf"] == {"status": "ok", "records": ["v=spf1 include:paas.example ~all"],
                           "cname": "app.paas.example", "domain": "api.t.uz"}
    assert ("api.t.uz", "CNAME") not in r.asked                 # alohida so'rov yo'q
    assert ("paas.example", "TXT") not in r.asked                # maqsad include'i o'qilmaydi
    assert "spf_includes" not in data
    f = SPFCheck().run(ev(dns=data))
    assert f.status == Status.NOT_APPLICABLE                     # maqsad SPF'i baholanmadi
    assert f.observed == ["api.t.uz CNAME app.paas.example",
                          "app.paas.example TXT (CNAME maqsadiniki, baholanmadi): "
                          "v=spf1 include:paas.example ~all",
                          "DMARC (t.uz): reject"]


def test_cname_target_spf_never_evaluated_without_enforced_dmarc():
    r = FakeResolver({
        ("api.t.uz", "A"): A,
        ("api.t.uz", "TXT"): Chain([txt("v=spf1 -all")], "app.paas.example."),
        ("_dmarc.t.uz", "TXT"): [txt("v=DMARC1; p=none")],
    })
    data, _ = dnsrec.collect("api.t.uz", resolver=r)
    assert SPFCheck().run(ev(dns=data)).status == Status.MISSING   # v2.2 da q=1 bo'lardi


def test_collector_txt_error_spf_not_measured():
    r = FakeResolver({
        ("t.uz", "A"): A,
        ("t.uz", "TXT"): dns.exception.Timeout(),
        ("_dmarc.t.uz", "TXT"): [txt("v=DMARC1; p=reject")],
    })
    data, _ = dnsrec.collect("t.uz", resolver=r)
    assert data["cname"]["status"] == "error" and data["cname"]["target"] is None
    assert SPFCheck().run(ev(dns=data)).status == Status.NOT_MEASURED


def _response(text):
    import dns.message
    return dns.message.from_text(text)


CNAME_RESPONSE = """id 1
opcode QUERY
rcode NOERROR
flags QR RD RA
;QUESTION
api.t.uz. IN TXT
;ANSWER
api.t.uz. 300 IN CNAME App.PaaS.example.
{txt};AUTHORITY
;ADDITIONAL
"""


def test_canonical_name_from_real_dnspython_objects():
    import dns.name
    import dns.rdataclass
    import dns.rdatatype
    qname = dns.name.from_text("api.t.uz.")
    resp = _response(CNAME_RESPONSE.format(txt='App.PaaS.example. 300 IN TXT "v=spf1 -all"\n'))
    answer = dns.resolver.Answer(qname, dns.rdatatype.TXT, dns.rdataclass.IN, resp)
    assert dnsrec._canonical_name(answer) == "app.paas.example"
    # maqsadda TXT yo'q — NoAnswer, zanjir javobda
    empty = _response(CNAME_RESPONSE.format(txt=""))
    assert dnsrec._canonical_name(dns.resolver.NoAnswer(response=empty)) == "app.paas.example"
    # CNAME yo'q
    plain = _response(CNAME_RESPONSE.replace("api.t.uz. 300 IN CNAME App.PaaS.example.\n", "")
                      .format(txt='api.t.uz. 300 IN TXT "v=spf1 -all"\n'))
    answer = dns.resolver.Answer(qname, dns.rdatatype.TXT, dns.rdataclass.IN, plain)
    assert dnsrec._canonical_name(answer) == "api.t.uz"
    assert dnsrec._canonical_name(dns.resolver.NXDOMAIN()) is None   # parametrsiz
    assert dnsrec._canonical_name([]) is None                         # canonical_name yo'q


def test_collector_cname_via_noanswer():
    """Maqsadda TXT yo'q: NoAnswer javobidagi zanjirdan CNAME aniqlanadi."""
    empty = _response(CNAME_RESPONSE.format(txt=""))
    r = FakeResolver({("api.t.uz", "A"): A,
                      ("api.t.uz", "TXT"): dns.resolver.NoAnswer(response=empty)})
    data, _ = dnsrec.collect("api.t.uz", resolver=r)
    assert data["cname"]["target"] == "app.paas.example"
    assert data["spf"]["status"] == "none" and data["spf"]["cname"] == "app.paas.example"


def test_collector_no_cname():
    data, _ = dnsrec.collect("t.uz", resolver=FakeResolver({("t.uz", "A"): A}))
    assert data["cname"] == {"status": "none", "records": [], "domain": "t.uz", "target": None}
