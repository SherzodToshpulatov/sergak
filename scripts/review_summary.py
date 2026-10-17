"""review/*.json (sergak passive ... --json natijalari) dan review/summary.md yaratadi.

    python scripts/review_summary.py                 # repo ildizidagi review/
    python scripts/review_summary.py --dir boshqa/   # boshqa papka

Har bir JSON — bitta sayt. Eski formatlar ham o'qiladi (schema_version yo'q,
tls_verified, unmeasured). Sergak kodini o'zgartirmaydi, faqat o'qiydi.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from sergak import __version__  # noqa: E402
from sergak.scoring import SERGAK_V2  # noqa: E402

STATUS_TEXT = {"missing": "yo'q", "not_applicable": "taalluqli emas",
               "not_measured": "o'lchanmadi"}


def fmt_t(t):
    return "—" if t is None else f"{t:.2f}"


def q_cell(f):
    return STATUS_TEXT.get(f["status"]) or f"{f['quality']:.2f}"


def reason(f):
    if f["issues"]:
        return "; ".join(f["issues"])
    if f["status"] == "missing":
        return "header yuborilmagan"
    if f["status"] == "ok":
        return "muammo yo'q" + (f" (`{f['observed'][0]}`)" if f["observed"] else "")
    return "—"


def http_tls_verified(d):
    e = d["evidence"]
    return e.get("http_tls_verified", e.get("tls_verified"))


def complete(d):
    return d.get("complete", not any(x["status"] == "not_measured" for x in d["findings"]))


def not_measured(v2):
    return v2.get("not_measured", v2.get("unmeasured", []))


def req_types(reqs):
    c = Counter((r["method"], r.get("verified", True)) for r in reqs)
    failed = sum(1 for r in reqs if r.get("error"))
    parts = [f"{m}{'' if v else ' (tekshiruvsiz)'}: {n}" for (m, v), n in sorted(c.items())]
    return ", ".join(parts) + (f"; shundan muvaffaqiyatsiz urinish: {failed}" if failed else "")


def load_last_run(review_dir: Path) -> dict:
    """runs.jsonl ning oxirgi qatori (joriy yugurish); bo'lmasa {}."""
    p = review_dir / "runs.jsonl"
    if not p.exists():
        return {}
    lines = [x for x in p.read_text(encoding="utf-8").splitlines() if x.strip()]
    return json.loads(lines[-1]) if lines else {}


def stale_label(run: dict, name: str) -> str:
    info = (run.get("files") or {}).get(f"{name}.json") or {}
    return f"eskirgan (yugurish {info.get('run')})" if info.get("stale") else ""


def site_section(w, s, d, run=None):
    e, v2 = d["evidence"], d["scores"]["sergak-v2"]
    f = {x["check_id"]: x for x in d["findings"]}
    tls = e.get("tls") or {}
    label = stale_label(run or {}, s)
    w(f"## {s}" + (f" — **{label}**" if label else "") + "\n")
    if label:
        w(f"> **{label.capitalize()}**: oxirgi yugurishda bu sayt skan qilinmadi (barcha "
          "urinishlar xato bilan tugadi), quyidagi natija oldingi yugurishdan.\n")
    w(f"- Skan: `{e['url']}` → `{e['final_url']}` (HTTP {e['status_code']}); "
      f"redirect: {' → '.join(e['redirect_chain'])}")
    w(f"- **Issuer:** `{tls.get('issuer', '—')}`")
    w(f"- TLS: {tls.get('protocol', '—')} {tls.get('cipher', '')}; "
      f"handshake tekshiruvi: verified={tls.get('verified')}, kod={tls.get('verify_code')}")
    w(f"- **http_tls_verified:** `{http_tls_verified(d)}`"
      + (f" — {'; '.join(x['url'] + ': ' + x['error'] for x in e.get('tls_errors', []))}"
         if e.get("tls_errors") else ""))
    if tls.get("aia"):
        aia = tls["aia"]
        urls = ", ".join(x["url"] for x in aia["fetched"])
        w(f"- AIA: chain_completed=`{aia['chain_completed']}`; yuklangan: {urls or '—'}"
          + (f"; tekshiruvchi: {aia['verifier_reason']}" if aia.get("verifier_reason") else ""))
    if tls.get("interception_suspected"):
        w("- **TLS oraliq proksi gumoni**")
    dns = e.get("dns") or {}
    dm, ca = dns.get("dmarc") or {}, dns.get("caa") or {}
    w(f"- DMARC xom yozuvi: {', '.join('`' + r + '`' for r in dm.get('records', [])) or '—'}"
      f" (`_dmarc.{dm.get('domain')}`, inherited_from: `{dm.get('inherited_from')}`)")
    w(f"- CAA: {ca.get('status')} (domen: `{ca.get('domain')}`, inherited_from: "
      f"`{ca.get('inherited_from')}`)")
    voids = [k for k, v in (dns.get("spf_void") or {}).items() if v.get("status") == "none"]
    w(f"- SPF / DMARC q: {q_cell(f['spf'])} / {q_cell(f['dmarc'])}"
      + (f" — {'; '.join(f['dmarc']['issues'])}" if f["dmarc"]["issues"] else "")
      + (f"; SPF void: {', '.join(voids)}" if voids else ""))
    nm = [x for x in d["findings"] if x["status"] == "not_measured"]
    w(f"- Report.valid: `{e['status_code'] < 400}`; Report.complete: `{not nm}`"
      + (": o'lchanmadi — " + "; ".join(f"{x['check_id']} ({x['issues'][0]})" for x in nm)
         if nm else ""))
    w("")

    w("| check | holat | q | sabab |")
    w("|---|---|---|---|")
    for cid in ("tls_cert", "hsts"):
        w(f"| {cid} | {f[cid]['status']} | {q_cell(f[cid])} | {reason(f[cid])} |")
    w("")
    reqs = e["requests"]
    w(f"**So'rovlar logi:** {len(reqs)} ta — {req_types(reqs)}\n")
    w("<details><summary>To'liq log</summary>\n")
    w("| # | usul | manzil | status | tekshiruvli | xato |")
    w("|---|---|---|---|---|---|")
    for i, r in enumerate(reqs, 1):
        status = r["status_code"] if r["status_code"] is not None else "—"
        verified = "ha" if r.get("verified", True) else "**yo‘q**"
        w(f"| {i} | {r['method']} | `{r['url']}` | {status} | {verified} | {r.get('error') or ''} |")
    w("\n</details>\n")

    w("| qatlam | P | E | T |")
    w("|---|---|---|---|")
    for name, L in v2["layers"].items():
        w(f"| {name} | {L['P']:.1f} | {L['E']:.1f} | {fmt_t(L['T'])} |")
    w(f"| **umumiy** | **{v2['P']:.1f}** | **{v2['E']:.1f}** | **{fmt_t(v2['T'])}** |")
    w("")
    extras = []
    if v2["is_theater"]:
        extras.append("**soxta xavfsizlik: ha**")
    if v2["breakdown"]:
        extras.append("P−E ga hissa: " + ", ".join(f"{k} {v}" for k, v in v2["breakdown"].items()))
    if v2["not_applicable"]:
        extras.append("taalluqli emas: " + ", ".join(v2["not_applicable"]))
    if not_measured(v2):
        extras.append("o'lchanmadi: " + ", ".join(not_measured(v2)))
    for x in extras:
        w(f"- {x}")
    w("")


def attempts_section(w, path: Path) -> None:
    """review_scan.py yozgan muvaffaqiyatsiz urinishlar (bo'lsa)."""
    if not path.exists():
        return
    rows = [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x.strip()]
    w("## Muvaffaqiyatsiz urinishlar\n")
    if not rows:
        w("Yo'q — barcha saytlar birinchi urinishda to'liq natija berdi "
          "(`review/attempts.jsonl` bo'sh).\n")
        return
    w(f"{len(rows)} ta (`review/attempts.jsonl`, stderr to'liq o'sha faylda). "
      "Keyingi urinish to'liq bo'lsa, saytning JSON fayli o'shaniki.\n")
    w("| sayt | urinish | natija | chiqish kodi | o'lchanmadi | stderr (oxirgi qator) |")
    w("|---|---|---|---|---|---|")
    for a in rows:
        last = next((x for x in reversed(a.get("stderr", "").splitlines()) if x.strip()), "")
        w(f"| {a['url']} | {a['attempt']} | {a['result']} | {a['returncode']} "
          f"| {', '.join(a.get('not_measured', [])) or '—'} | {last[:100]} |")
    w("")


def weights_section(w):
    w("## SERGAK_V2 profili — to'liq og'irliklar\n")
    w(f"Profil: `{SERGAK_V2.name}`. Og'irliklar dastlabki qiymatlar; qatlam ichida "
      "normallashtiriladi. Qiymatlar `sergak/scoring.py` dan shu fayl yaratilgan paytda o'qildi.\n")
    lw_total = sum(SERGAK_V2.layer_weights.values())
    w("| qatlam | qatlam og'irligi | ulushi (hammasi o'lchanganda) |")
    w("|---|---|---|")
    for name, lw in SERGAK_V2.layer_weights.items():
        w(f"| {name} | {lw:g} | {100 * lw / lw_total:.0f}% |")
    w("")
    w("| qatlam | check | og'irlik | qatlam ichidagi ulushi |")
    w("|---|---|---|---|")
    for name, checks in SERGAK_V2.layers.items():
        total = sum(checks.values())
        for cid, cw in checks.items():
            w(f"| {name} | {cid} | {cw:g} | {100 * cw / total:.1f}% |")
    w("")
    w(f"- Gigiyena (P/E ga kirmaydi): {', '.join(SERGAK_V2.hygiene)}")
    w(f"- Soxta xavfsizlik chegaralari: P ≥ {SERGAK_V2.theater_min_p:g} va "
      f"T ≥ {SERGAK_V2.theater_min_t:g}")
    w("- Ulushlar nominal: NOT_APPLICABLE yoki o'lchanmagan check'lar maxrajdan chiqariladi, "
      "shuning uchun konkret saytdagi amaldagi ulush farq qilishi mumkin.")


def build(review_dir: Path) -> str:
    files = sorted(review_dir.glob("*.json"))
    if not files:
        raise SystemExit(f"{review_dir} da JSON fayl yo'q")
    data = {p.stem: json.loads(p.read_text(encoding="utf-8")) for p in files}
    out: list[str] = []
    w = out.append

    run = load_last_run(review_dir)
    first = next(iter(data.values()))
    collected = sorted(d["evidence"]["collected_at"] for d in data.values())
    schemas = sorted({d.get("schema_version", 0) for d in data.values()})
    toolchains = {json.dumps(d["evidence"].get("toolchain"), sort_keys=True) for d in data.values()}
    w("# Sergak — ko'rib chiqish uchun natijalar to'plami\n")
    w(f"- Dvigatel versiyasi: `{first['engine_version']}` (summary: sergak {__version__})")
    w(f"- JSON sxemasi (schema_version): {', '.join(map(str, schemas))}")
    if len(toolchains) == 1:
        tc = dict(first["evidence"].get("toolchain") or {})
        net = tc.pop("network", None)
        w("- Toolchain: " + (", ".join(f"{k} {v}" for k, v in tc.items()) if tc else "yozilmagan"))
        if net:
            w("- Tarmoq sur'ati: " + ", ".join(f"{k}={v}" for k, v in net.items()))
    else:
        w("- Toolchain: **fayllarda turlicha** — har bir JSON'ning evidence.toolchain maydoniga qarang")
    w(f"- Skan vaqti (UTC): {collected[0]} — {collected[-1]}")
    if run:
        stale = [n for n in data if stale_label(run, n)]
        w(f"- Yugurish: `{run.get('run_id')}`"
          + (f"; **eskirgan fayllar: {', '.join(stale)}**" if stale else "; eskirgan fayl yo'q"))
    else:
        w("- Yugurishlar jurnali (runs.jsonl) yo'q: fayllar eskirganligi noma'lum")
    w("- Buyruq: `sergak passive <url> --json`, har bir sayt `review/<host>.json` faylida")
    vantages = sorted({d["evidence"].get("vantage") or "ko'rsatilmagan" for d in data.values()})
    w(f"- Skan joyi (vantage): {', '.join(vantages)}\n")

    w("## Umumiy jadval\n")
    w("| sayt | yakuniy URL | http_tls_verified | complete | tls_cert q | hsts q "
      "| v2 P | v2 E | v2 T | so'rovlar (xato urinish) |")
    w("|---|---|---|---|---|---|---|---|---|---|")
    for s, d in data.items():
        e, v2 = d["evidence"], d["scores"]["sergak-v2"]
        f = {x["check_id"]: x for x in d["findings"]}
        failed = sum(1 for r in e["requests"] if r.get("error"))
        label = stale_label(run, s)
        w(f"| {s}{' — **' + label + '**' if label else ''} | {e['final_url']} "
          f"| {http_tls_verified(d)} | {complete(d)} "
          f"| {q_cell(f['tls_cert'])} | {q_cell(f['hsts'])} | {v2['P']:.1f} | {v2['E']:.1f} "
          f"| {fmt_t(v2['T'])} | {len(e['requests'])} ({failed}) |")
    w("")
    w("`tls_cert` — dvigateldagi `tls_certificate` check'ining identifikatori "
      "(`TLSCertificateCheck.check_id`).\n")

    attempts_section(w, review_dir / "attempts.jsonl")
    for s, d in data.items():
        site_section(w, s, d, run)
    weights_section(w)
    return "\n".join(out) + "\n"


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--dir", type=Path, default=ROOT / "review", help="review papkasi")
    args = p.parse_args(argv)
    text = build(args.dir)
    (args.dir / "summary.md").write_text(text, encoding="utf-8")
    print(f"{args.dir / 'summary.md'}: {text.count(chr(10))} qator")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
