"""Izchillik koeffitsienti c_k va T_cov(page) (DECISIONS.md: AD-8).

    c_k         — nazorat k bo'yicha o'lchangan variantlardan q_k(v) >= q_k(v0)
                  bo'lganlari ulushi (v0 — bosh sahifa). Varianti yo'q yoki
                  solishtirib bo'lmaydigan nazorat uchun c_k = 1.
    E           — score_effectiveness(findings(v0), SERGAK_V2).E  (yadro funksiyasi);
    E_act       — xuddi shu funksiya, har finding'da quality = q_k · c_k;
    T_cov(page) — (E − E_act) / E;  E = 0 bo'lsa aniqlanmagan (None).

KO'LAM: faqat sahifa javobidan o'lchanadigan nazoratlar ("page_controls").
TLS va DNS nazoratlari bu yerda yo'q (v0 dalilida ular "o'lchanmadi" va yadro
ularni maxrajga kiritmaydi), shuning uchun ko'rsatkich har doim "T_cov(page)"
deb yoziladi — passiv hisobotdagi T bilan bir xil ko'lamda EMAS. Mavjud
T = (P − E) / P o'zgarmaydi: u yadroda va bu modul uni hisoblamaydi.

c_k — nazorat bo'yicha ko'rsatkich; A0.2/A0.3 Finding'idagi q esa sahifa
bo'yicha (o'sha sahifada nechta nazorat v0 darajasida). Bular ikki alohida son.

E hisobi nusxalanmagan: ikkala qiymat ham yadroning score_effectiveness
funksiyasidan olinadi (yaxlitlash ham yadroniki: E — 0.1 gacha).
"""
from __future__ import annotations

from dataclasses import replace

from sergak.scoring import SERGAK_V2, score_effectiveness

from sergak_active.core_rules import PAGE_CONTROL_IDS, comparable

SCOPE = "page_controls"
LABEL = "T_cov(page)"


def consistency(baseline: dict, variants: list, ids=PAGE_CONTROL_IDS) -> dict:
    """{check_id: {"c", "measured", "consistent"}}. baseline — v0 ning
    {check_id: [status, q]}; variants — o'lchangan variantlarning shunday lug'atlari."""
    out = {}
    for check_id in ids:
        base = baseline[check_id]
        measured = [v[check_id] for v in variants if comparable(v[check_id], base)]
        same = sum(1 for r in measured if r[1] >= base[1])
        out[check_id] = {"c": same / len(measured) if measured else 1.0,
                         "measured": len(measured), "consistent": same}
    return out


def t_cov_page(findings: list, c: dict) -> dict:
    """findings — v0 uchun yadroning passiv Finding'lari; c — consistency() natijasi."""
    e = score_effectiveness(findings, SERGAK_V2).E
    adjusted = [replace(f, quality=f.quality * c[f.check_id]["c"]) if f.check_id in c else f
                for f in findings]
    e_act = score_effectiveness(adjusted, SERGAK_V2).E
    return {"label": LABEL, "scope": SCOPE, "profile": SERGAK_V2.name,
            "E": e, "E_act": e_act,
            "t_cov_page": None if e == 0 else round((e - e_act) / e, 2),
            "c": {k: {**v, "c": round(v["c"], 3)} for k, v in c.items()}}


def for_survey(survey) -> dict:
    """Yig'ilgan survey uchun T_cov(page). v0 sahifa bermasa — hisoblanmaydi
    (t_cov_page = None, sababi bilan); ko'lam belgisi har doim yoziladi."""
    home = survey.home
    if home is None or not home.results:
        why = "bosh sahifa o'lchanmadi" if home is None or not home.measured else home.reason
        return {"label": LABEL, "scope": SCOPE, "profile": SERGAK_V2.name, "E": None,
                "E_act": None, "t_cov_page": None, "c": {}, "variants": 0, "reason": why}
    variants = survey.variants
    doc = t_cov_page(survey.baseline_findings,
                     consistency(home.results, [v.results for v in variants]))
    doc["variants"] = len(variants)
    doc["reason"] = "E = 0: aniqlanmagan" if doc["t_cov_page"] is None else None
    return doc
