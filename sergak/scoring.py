"""Versiyalangan ballash profillari. Aniqlash qoidalari hamma profil uchun
bitta (check'lar); profillar faqat natijalarni jamlash usuli bilan farq qiladi.

sergak-v1 — asl nominal formula:
    Sₙ = CSP×30 + HSTS×25 + XFO×20 + XCTO×15 + XXP×10 − 5×n
    n — noto'g'ri sozlangan header'lar soni (0..5)

sergak-v2 — qatlamli samaradorlik modeli. Har bir qatlam L uchun:
    P_L = Σ wᵢ·mavjudᵢ / Σ wᵢ × 100    nominal qamrov
    E_L = Σ wᵢ·qᵢ     / Σ wᵢ × 100    samarali himoya
    T_L = (P_L − E_L) / P_L            soxta xavfsizlik indeksi, 0..1
Umumiy P va E — qatlamlar P_L va E_L ning og'irlikli o'rtachasi, T esa
ulardan qayta hisoblanadi. Saytga taalluqli bo'lmagan nazoratlar
(NOT_APPLICABLE) maxrajga kirmaydi; butunlay taalluqli bo'lmagan qatlam
birlashtirishda qatnashmaydi.

Qatlamlar xavfsizlik vazifasi bo'yicha ajratiladi, header nomi bo'yicha emas:
HSTS header bo'lsa ham, transport qatlamiga tegishli.

O'lchab bo'lmagan nazoratlar (NOT_MEASURED: dalil yig'ilmagan, qayta
urinishdan keyin ham tarmoq xatosi, resolver ishonchsiz, TLS proksi orqali
ko'rilgan) ham maxrajga kirmaydi va alohida not_measured ro'yxatida
ko'rsatiladi. sergak-v1 da ular "yo'q" deb hisoblanmaydi (not_measured).

Soxta xavfsizlik chegaralari (theater_min_p, theater_min_t) dastlabki
qiymatlar: ular sinov stendi va ma'lumotlar taqsimoti bo'yicha kalibrlanadi.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from sergak.checks.base import Finding, Status


@dataclass(frozen=True)
class NominalProfile:
    name: str
    weights: dict[str, int]
    misconfig_penalty: int


@dataclass(frozen=True)
class EffectivenessProfile:
    name: str
    layers: dict[str, dict[str, float]]      # qatlam -> {check_id: og'irlik}
    layer_weights: dict[str, float]
    hygiene: tuple[str, ...] = ()
    theater_min_p: float = 50.0
    theater_min_t: float = 0.3

    @property
    def check_ids(self) -> list[str]:
        return [c for layer in self.layers.values() for c in layer]


@dataclass
class NominalScore:
    profile: str
    sn: int
    present_points: int
    n: int
    missing: list[str]
    misconfigured: list[str]
    not_measured: list[str] = field(default_factory=list)   # ballga kirmaydi


@dataclass
class LayerScore:
    P: float
    E: float
    T: float | None
    breakdown: dict[str, float] = field(default_factory=dict)   # P_L−E_L ga hissa


@dataclass
class TheaterScore:
    profile: str
    P: float
    E: float
    T: float | None                  # P = 0 bo'lsa aniqlanmagan
    is_theater: bool
    layers: dict[str, LayerScore] = field(default_factory=dict)
    breakdown: dict[str, float] = field(default_factory=dict)   # umumiy P−E ga hissa
    not_applicable: list[str] = field(default_factory=list)
    not_measured: list[str] = field(default_factory=list)        # o'lchab bo'lmadi
    hygiene_issues: list[str] = field(default_factory=list)


SERGAK_V1 = NominalProfile(
    name="sergak-v1",
    weights={"csp": 30, "hsts": 25, "xfo": 20, "xcto": 15, "xxp": 10},
    misconfig_penalty=5,
)

# Og'irliklar dastlabki qiymatlar: qatlam ichida nisbiy ahamiyatni bildiradi
# (qatlam ichida normallashtiriladi) va sezgirlik tahlili orqali kalibrlanadi.
#
# transport: tls_cert eng og'ir — sertifikat yaroqsiz bo'lsa, qolgan transport
#   nazoratlari ma'nosiz (MITM mumkin). tls_protocol, hsts, https_redirect
#   har biri alohida hujum yo'lini yopadi (zaif shifr, sslstrip, birinchi
#   HTTP so'rov) — teng. caa — noto'g'ri berilgan sertifikatga qarshi
#   qo'shimcha himoya (defense-in-depth), eng yengil.
# email: DMARC aynan From: soxtalashtirishni to'xtatadi; SPF o'zi From:
#   manzilni himoya qilmaydi, DMARC uchun asos bo'ladi -> 2:1.
# Qatlamlar: browser va transport veb sessiyani himoya qiladi — teng.
#   email domen nomidan fishingdan himoya qiladi, ilovaning o'zini emas,
#   shuning uchun 0.5: ikki DNS yozuvi yetti brauzer nazoratiga teng ta'sir
#   qilmasligi kerak.
SERGAK_V2 = EffectivenessProfile(
    name="sergak-v2",
    layers={
        "browser": {"csp": 25, "clickjacking": 15, "cookies": 15, "xcto": 10,
                    "referrer": 5, "permissions": 5, "coop": 5},
        "transport": {"tls_cert": 3, "tls_protocol": 2, "hsts": 2,
                      "https_redirect": 2, "caa": 1},
        "email": {"dmarc": 2, "spf": 1},
    },
    layer_weights={"browser": 1, "transport": 1, "email": 0.5},
    hygiene=("disclosure", "xxp"),
)

PROFILES = {p.name: p for p in (SERGAK_V2, SERGAK_V1)}
PRIMARY_PROFILE = SERGAK_V2.name


def _index(findings: list[Finding], ids, profile_name: str) -> dict[str, Finding]:
    by_id = {f.check_id: f for f in findings}
    missing = [i for i in ids if i not in by_id]
    if missing:
        raise ValueError(f"{profile_name} uchun check natijalari yo'q: {missing}")
    return by_id


def score_nominal(findings: list[Finding], profile: NominalProfile) -> NominalScore:
    by_id = _index(findings, profile.weights, profile.name)
    present_points, missing, misconfigured, not_measured = 0, [], [], []
    for check_id, weight in profile.weights.items():
        f = by_id[check_id]
        if f.status == Status.NOT_MEASURED:
            not_measured.append(check_id)       # o'lchash xatosi "yo'q" emas
            continue
        if not f.present:
            missing.append(check_id)
            continue
        present_points += weight
        if f.status == Status.MISCONFIGURED:
            misconfigured.append(check_id)
    n = len(misconfigured)
    return NominalScore(
        profile=profile.name,
        sn=present_points - profile.misconfig_penalty * n,
        present_points=present_points, n=n,
        missing=missing, misconfigured=misconfigured, not_measured=not_measured,
    )


def _theater_index(p: float, e: float) -> float | None:
    return (p - e) / p if p > 0 else None


def _score_layer(weights: dict[str, float], by_id: dict[str, Finding]):
    """Qatlam bo'yicha (P, E, hissalar) — yaxlitlanmagan; None: taalluqli emas."""
    applicable = {i: w for i, w in weights.items()
                  if by_id[i].status not in (Status.NOT_APPLICABLE, Status.NOT_MEASURED)}
    total = sum(applicable.values())
    if not total:
        return None
    p = 100 * sum(w for i, w in applicable.items() if by_id[i].present) / total
    e = 100 * sum(w * by_id[i].quality for i, w in applicable.items()) / total
    contrib = {i: 100 * w * (1 - by_id[i].quality) / total
               for i, w in applicable.items()
               if by_id[i].present and by_id[i].quality < 1}
    return p, e, contrib


def _sorted_rounded(d: dict[str, float]) -> dict[str, float]:
    return {k: round(v, 1) for k, v in sorted(d.items(), key=lambda kv: -kv[1])}


def score_effectiveness(findings: list[Finding], profile: EffectivenessProfile) -> TheaterScore:
    by_id = _index(findings, [*profile.check_ids, *profile.hygiene], profile.name)

    raw = {name: _score_layer(w, by_id) for name, w in profile.layers.items()}
    active = {name: r for name, r in raw.items() if r is not None}
    lw_total = sum(profile.layer_weights[name] for name in active) or 1.0

    p = sum(profile.layer_weights[n] * r[0] for n, r in active.items()) / lw_total
    e = sum(profile.layer_weights[n] * r[1] for n, r in active.items()) / lw_total
    t = _theater_index(p, e)

    # Umumiy hissa = qatlam ichidagi hissa × qatlam ulushi; yig'indisi P−E ga teng.
    breakdown: dict[str, float] = {}
    for n, (_, _, contrib) in active.items():
        share = profile.layer_weights[n] / lw_total
        for i, c in contrib.items():
            breakdown[i] = c * share

    layers = {}
    for n, (lp, le, contrib) in active.items():
        lt = _theater_index(lp, le)
        layers[n] = LayerScore(P=round(lp, 1), E=round(le, 1),
                               T=None if lt is None else round(lt, 2),
                               breakdown=_sorted_rounded(contrib))

    hygiene = [f"{by_id[i].name} — {', '.join(by_id[i].observed)}"
               for i in profile.hygiene if by_id[i].status == Status.MISCONFIGURED]

    return TheaterScore(
        profile=profile.name,
        P=round(p, 1), E=round(e, 1),
        T=None if t is None else round(t, 2),
        is_theater=t is not None and p >= profile.theater_min_p and t >= profile.theater_min_t,
        layers=layers,
        breakdown=_sorted_rounded(breakdown),
        not_applicable=[i for i in profile.check_ids
                        if by_id[i].status == Status.NOT_APPLICABLE],
        not_measured=[i for i in profile.check_ids if by_id[i].status == Status.NOT_MEASURED],
        hygiene_issues=hygiene,
    )


def score_all(findings: list[Finding]) -> dict[str, NominalScore | TheaterScore]:
    out = {}
    for name, profile in PROFILES.items():
        if isinstance(profile, NominalProfile):
            out[name] = score_nominal(findings, profile)
        else:
            out[name] = score_effectiveness(findings, profile)
    return out


def score_from_dict(d: dict, where: str = "scores") -> NominalScore | TheaterScore:
    """Saqlangan ballni tiklaydi (noma'lum kalitlarda qat'iy).
    Eski JSON: v2 da "unmeasured" kaliti."""
    from sergak.evidence import check_keys, field_names
    if "sn" in d:
        check_keys(d, field_names(NominalScore), where)
        return NominalScore(**d)
    d = dict(d)
    if "unmeasured" in d and "not_measured" not in d:
        d["not_measured"] = d.pop("unmeasured")
    check_keys(d, field_names(TheaterScore), where)
    layers = {}
    for k, v in d.get("layers", {}).items():
        check_keys(v, field_names(LayerScore), f"{where}.layers.{k}")
        layers[k] = LayerScore(**v)
    d["layers"] = layers
    return TheaterScore(**d)
