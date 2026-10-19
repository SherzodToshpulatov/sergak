"""/stats javobini frontend shartnomasiga (frontend/README.md) keltiruvchi adapter.

sergak.analysis.stats natijasi (nazorat bo'yicha sanoqlar) va bazadagi
hisobotlarning sergak-v2 ballari (medianalar) dan quyidagilar quriladi:

    n_sites, n_valid, n_complete, n_anonymized, n_other_rules,
    summary   {median_P, median_E, median_T, theater_share}
    per_control [{check_id, layer, n, ok, misconfigured, missing,
                  not_applicable, not_measured}]          — sonlar, ulush emas
    layers    [{layer, median_P, median_E, median_T}]
    by_sector [{sector, n, median_P, median_E, median_T, theater_share}]
    sites     [{site, anonymized, sector, complete, P, E, T, is_theater,
                sn_v1, scanned_at}]

Maxfiylik (DECISIONS 44, M1/M2 qarorlari):
  - sites — faqat research hovuzidagi disclosure=open saytlar; public — bo'sh.
    Anonimlashtirilganlar faqat jamlangan raqamlarga kiradi; ularning soni
    n_anonymized da.
  - Guruh (umumiy yoki sektor) yashirilgan bo'lsa (anonim saytlar 1..N-1),
    uning medianalari va sanoqlari qaytarilmaydi: null + suppressed/reason.
Hamma ballar backend hisobidan olinadi; adapter hech narsani qayta baholamaydi.
"""
from __future__ import annotations

from statistics import median

from sergak.analysis import stats
from sergak.scoring import SERGAK_V2

LAYER_OF = {cid: layer for layer, checks in SERGAK_V2.layers.items() for cid in checks}


def _round(x, nd):
    return None if x is None else round(x, nd)


def _med(values, nd):
    vals = [v for v in values if v is not None]
    return _round(median(vals), nd) if vals else None


def _medians(v2_list: list[dict]) -> dict:
    return {"median_P": _med([v["P"] for v in v2_list], 1),
            "median_E": _med([v["E"] for v in v2_list], 1),
            "median_T": _med([v["T"] for v in v2_list], 2)}


def _theater_share(v2_list: list[dict]):
    return round(sum(1 for v in v2_list if v["is_theater"]) / len(v2_list), 2) if v2_list else None


def _per_control(group: dict) -> list[dict]:
    rows = []
    for r in group["checks"]:
        if r["subset"] != stats.ALL or r["check_id"] not in LAYER_OF:
            continue                    # gigiyena/v1 check'lari va meros kesimlari emas
        evaluated = r["n"]
        rows.append({
            "check_id": r["check_id"], "layer": LAYER_OF[r["check_id"]],
            "n": evaluated + r["excluded_not_applicable"] + r["excluded_not_measured"],
            "ok": r["ok"], "misconfigured": r["present"] - r["ok"],
            "missing": evaluated - r["present"],
            "not_applicable": r["excluded_not_applicable"],
            "not_measured": r["excluded_not_measured"]})
    return rows


def _suppressed(group) -> bool:
    return bool(group and group.get("suppressed"))


def build_contract(result: dict, pairs, counts: dict, pool: str) -> dict:
    """result — stats_service.build_stats ichidagi oraliq natija (groups bilan);
    pairs — (sayt, eng oxirgi yaroqli skan); counts — n_sites, n_valid,
    n_other_rules (boshqa qoidalar versiyasidagi saytlar, statistikaga kirmagan)."""
    v2 = {site.id: sc.report["scores"]["sergak-v2"] for site, sc in pairs}
    all_v2 = list(v2.values())
    overall = result["groups"].get(stats.ALL)
    hidden = _suppressed(overall)

    contract = {
        "n_sites": counts["n_sites"],
        "n_valid": counts["n_valid"],
        "n_complete": len(pairs),
        "n_anonymized": sum(1 for site, _ in pairs if site.disclosure != "open"),
        "n_other_rules": counts["n_other_rules"],
        "summary": ({"median_P": None, "median_E": None, "median_T": None,
                     "theater_share": None, "suppressed": True, "reason": overall["reason"]}
                    if hidden else {**_medians(all_v2), "theater_share": _theater_share(all_v2)}),
        "per_control": [] if hidden else _per_control(overall),
        "layers": [] if hidden else [
            {"layer": layer, **_medians([v["layers"][layer] for v in all_v2
                                         if layer in v.get("layers", {})])}
            for layer in SERGAK_V2.layers],
    }

    sectors = []
    for name, group in result["groups"].items():
        if name == stats.ALL:
            continue
        members = [v2[site.id] for site, _ in pairs if (site.sector or stats.NO_SECTOR) == name]
        if _suppressed(group):
            sectors.append({"sector": name, "n": None, "median_P": None, "median_E": None,
                            "median_T": None, "theater_share": None,
                            "suppressed": True, "reason": group["reason"]})
        else:
            sectors.append({"sector": name, "n": len(members), **_medians(members),
                            "theater_share": _theater_share(members)})
    contract["by_sector"] = sectors

    contract["sites"] = [] if pool != "research" else sorted(
        ({"site": site.domain, "anonymized": False, "sector": site.sector,
          "complete": bool(sc.complete), "P": v2[site.id]["P"], "E": v2[site.id]["E"],
          "T": v2[site.id]["T"], "is_theater": v2[site.id]["is_theater"],
          "sn_v1": sc.report["scores"]["sergak-v1"]["sn"], "scanned_at": sc.collected_at}
         for site, sc in pairs if site.disclosure == "open"),
        key=lambda x: x["site"])
    return contract
