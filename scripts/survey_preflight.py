"""uz100 (d): preflight va tanlov (studies/uz100/sampling.md §7, §8, §13).

    python scripts/survey_preflight.py run research/uz100      # tarmoq so'rovlari bilan
    python scripts/survey_preflight.py report research/uz100   # faqat keshdan (so'rovsiz)

Har sayt: bosh sahifaga bitta GET (`https://` avval, javob bo'lmasa `http://`), 5 tagacha
redirect, timeout 10 s, Sergak passiv UA — Sergak HTTP kollektori (`collect`) bilan, ya'ni
TLS ulanishi Sergak bilan bir xil (rules-v2.4: RFC 5746'siz serverga bitta
OP_LEGACY_SERVER_CONNECT qayta urinishi, `tls_legacy` belgisi; sayt chiqarilmaydi).

Javob berdi: yakuniy status 200–399, yakuniy host `.uz` ostida, challenge sahifasi emas.
Javob bermadi: dns, connect, tls, timeout, http-4xx, http-5xx, challenge, redirect-off-uz,
redirect-loop, opt-out, other.

Tanlov tartib bo'yicha, sektorlar F, E, G, T, M ketma-ketligida; har sektorda 20 ta javob
bergan, takror bo'lmagan sayt (`duplicate-final-host` — barcha sektorlar bo'yicha umumiy).
Almashtirish yo'q: mos kelmagan sayt qayd etiladi va keyingisi olinadi.

E va M — umumiy EM tartibidan coding.csv kodlari bo'yicha (§13, 2026-12-21). F/G/T freymidagi
EM domenlari (kirish host'i yoki yakuniy host) `other-sector-frame` sababi bilan chiqariladi
(coding.csv dagi oldindan "other" belgisiga qo'shimcha himoya). Kodlanmagan qatorga yetilsa,
sektor `needs-coding` holatida to'xtaydi (keyingi partiya kerak).

Preflight natijalari host bo'yicha keshlanadi (`preflight/results.jsonl`, har natija darhol
yoziladi): qayta ishga tushirishda so'ralgan sayt qayta so'ralmaydi va tanlov keshdan protokol
tartibida qayta hosil qilinadi. Preflight'da ishlatilgan E/M kodlari `codes_used.json` ga
yoziladi; keyingi ishga tushirishda ular o'zgargan bo'lsa — xato (kodlar o'zgartirilmaydi).

Panel saytlari (§2) natijadan qat'i nazar preflight qilinadi va qayd etiladi; kvotaga kirmaydi.
Opt-out: `<dir>/optout.txt` (har qatorda domen; ixtiyoriy) — so'rovsiz chiqariladi.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import platform
import socket
import ssl
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import survey_frames as sf  # noqa: E402
import survey_order as so  # noqa: E402

QUOTA = 20
SECTOR_SEQUENCE = ("F", "E", "G", "T", "M")
FAIL_REASONS = ("dns", "connect", "tls", "timeout", "http-4xx", "http-5xx", "challenge",
                "redirect-off-uz", "redirect-loop", "opt-out", "other")
OTHER_SECTOR_FRAME = "other-sector-frame"
DUPLICATE = "duplicate-final-host"
TIMEOUT = 10.0


class PreflightError(RuntimeError):
    pass


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def sha256(path: Path) -> str | None:
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.exists() else None


# ---------- bitta sayt ----------

def classify(exc: BaseException) -> str:
    """Ulanish xatosi -> §7 sababi."""
    import httpx
    from sergak.collectors import netguard, retry

    chain = list(retry._chain(exc))
    if isinstance(exc, RuntimeError) and "redirect" in str(exc):
        return "redirect-loop"
    if any(isinstance(e, socket.gaierror) for e in chain):
        return "dns"
    if any(isinstance(e, netguard.BlockedTarget) for e in chain):
        return "other"                              # ichki tarmoq manzili, port siyosati
    if any(isinstance(e, (TimeoutError, httpx.TimeoutException)) for e in chain):
        return "timeout"
    if any(isinstance(e, ssl.SSLError) for e in chain):
        return "tls"
    if any(isinstance(e, (ConnectionError, httpx.ConnectError, httpx.TransportError, OSError))
           for e in chain):
        return "connect"
    return "other"


def default_fetch(limiter):
    from sergak.collectors import http

    def fetch(url: str):
        return http.collect(url, timeout=TIMEOUT, limiter=limiter)
    return fetch


def probe(host: str, fetch) -> dict:
    """host bosh sahifasining preflight natijasi (diskka yoziladigan, yashirilgan)."""
    from sergak.collectors import retry
    from sergak.collectors.http import redact_url
    from sergak.sitekey import site_key

    attempts, ev = [], None
    for scheme in ("https", "http"):
        url = f"{scheme}://{host}/"
        try:
            ev = fetch(url)
            break
        except Exception as e:  # noqa: BLE001  har xato sababi bilan qayd etiladi
            reason = classify(e)
            attempts.append({"url": url, "reason": reason,
                             "error": redact_url(retry.describe(e))[:300]})
            if reason == "dns":
                break                              # http:// uchun ham o'sha DNS
    out = {"host": host, "checked_at": now(), "attempts": attempts}
    if ev is None:
        out.update(responded=False, reason=attempts[0]["reason"])
        return out
    final_host = site_key(ev.final_url)
    out.update(url=ev.url, final_url=redact_url(ev.final_url), final_host=final_host,
               status=ev.status_code, redirects=max(len(ev.redirect_chain) - 1, 0),
               tls_legacy=any(r.tls_legacy for r in ev.requests),
               http_tls_verified=ev.http_tls_verified,
               challenge=ev.challenge_marker())
    if out["challenge"]:
        reason = "challenge"
    elif ev.status_code >= 500:
        reason = "http-5xx"
    elif ev.status_code >= 400:
        reason = "http-4xx"
    elif not (200 <= ev.status_code < 400):
        reason = "other"
    elif not sf.is_uz(final_host):
        reason = "redirect-off-uz"
    else:
        reason = None
    out.update(responded=reason is None, reason=reason)
    return out


# ---------- kirish ma'lumotlari ----------

def load_cache(path: Path) -> dict[str, dict]:
    cache = {}
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                r = json.loads(line)
                cache[r["host"]] = r
    return cache


def load_optout(base: Path) -> set[str]:
    p = base / "optout.txt"
    if not p.exists():
        return set()
    return {sf.normalize_host(x) for x in p.read_text(encoding="utf-8").splitlines()
            if x.strip() and not x.lstrip().startswith("#")} - {None}


def load_codes(base: Path) -> dict[str, str]:
    """EM domeni -> E / M / other (bo'sh qator kiritilmaydi)."""
    path = base / "coding.csv"
    if not path.exists():
        return {}
    codes = {}
    for r in so.read_coding(path):
        if r["sector"]:
            if r["sector"] not in ("E", "M", "other"):
                raise PreflightError(f"coding.csv {r['order']}-qator: noma'lum sector {r['sector']!r}")
            if not r["criterion"].strip():
                raise PreflightError(f"coding.csv {r['order']}-qator: criterion bo'sh")
            codes[r["domain"]] = r["sector"]
    return codes


# ---------- tanlov ----------

def select(order: dict, codes: dict[str, str], other: dict[str, str], optout: set[str], get,
           sectors=SECTOR_SEQUENCE):
    """Protokol tartibida tanlov. get(host) -> natija yoki None (keshda yo'q, so'rovsiz rejim).
    Qaytaradi: (sektorlar hisoboti, ishlatilgan E/M kodlari)."""
    taken: set[str] = set()
    used_codes: dict[str, str] = {}
    report = {}
    for sec in SECTOR_SEQUENCE:
        src = "EM" if sec in ("E", "M") else sec
        hosts = order["sectors"][src]["order"]
        r = {"frame": src, "frame_size": len(hosts), "considered": 0,
             "mismatched": Counter(), "failed": Counter(), "tls_legacy": 0,
             "selected": [], "status": "complete", "stopped_at": None}
        if sec not in sectors:
            r.update(status="not-run", mismatched={}, failed={}, n_selected=0)
            report[sec] = r
            continue
        for pos, host in enumerate(hosts, 1):
            if len(r["selected"]) == QUOTA:
                break
            if src == "EM":
                if host in other:
                    r["considered"] += 1
                    r["mismatched"][OTHER_SECTOR_FRAME] += 1
                    continue
                code = codes.get(host)
                if code is None:
                    r["status"], r["stopped_at"] = "needs-coding", pos
                    break
                used_codes[host] = code
                if code != sec:
                    r["considered"] += 1
                    r["mismatched"][f"coded-{code}"] += 1
                    continue
            if host in optout:
                r["considered"] += 1
                r["failed"]["opt-out"] += 1
                continue
            res = get(host)
            if res is None:
                r["status"], r["stopped_at"] = "pending-network", pos
                break
            r["considered"] += 1
            if res.get("tls_legacy"):
                r["tls_legacy"] += 1
            if not res["responded"]:
                r["failed"][res["reason"]] += 1
                continue
            final = res["final_host"]
            if final in optout and final != host:
                r["failed"]["opt-out"] += 1
                continue
            if src == "EM" and final in other:
                r["mismatched"][OTHER_SECTOR_FRAME] += 1
                continue
            if final in taken:
                r["failed"][DUPLICATE] += 1
                continue
            taken.add(final)
            r["selected"].append({"position": pos, "host": host, "final_host": final,
                                  "status": res["status"], "tls_legacy": res.get("tls_legacy", False),
                                  "http_tls_verified": res.get("http_tls_verified", True)})
        else:
            if len(r["selected"]) < QUOTA:
                r["status"] = "frame-exhausted"
        r["mismatched"] = dict(r["mismatched"])
        r["failed"] = dict(r["failed"])
        r["n_selected"] = len(r["selected"])
        report[sec] = r
    return report, used_codes, taken


def check_codes_unchanged(path: Path, codes: dict[str, str]) -> None:
    """§13: preflight natijasini ko'rgandan keyin avval ishlatilgan kodlar o'zgarmaydi."""
    if not path.exists():
        return
    old = json.loads(path.read_text(encoding="utf-8"))
    changed = sorted(h for h, c in old.items() if codes.get(h) != c)
    if changed:
        raise PreflightError(f"preflight'da ishlatilgan {len(changed)} ta kod o'zgargan yoki "
                             "o'chirilgan (§13: kodlar o'zgartirilmaydi)")


# ---------- buyruq ----------

def unreachable_domains(base: Path) -> list[str]:
    """coding.csv da "ochilmadi" deb belgilangan domenlar (tartib bo'yicha)."""
    path = base / "coding.csv"
    if not path.exists():
        return []
    return [r["domain"] for r in so.read_coding(path)
            if r["criterion"].strip() == so.UNREACHABLE_CRITERION]


def run(base: Path, panel_path: Path, *, network: bool, fetch=None, pause: float = 1.0,
        sleep=time.sleep, sectors=SECTOR_SEQUENCE, vantage: dict | None = None) -> dict:
    """sectors — faqat shu sektorlar (masalan F, G, T: E/M kodlashni kutmasdan). Tanlov keyingi
    ishga tushirishda keshdan protokol tartibida (F, E, G, T, M) qayta hosil qilinadi. Barcha
    sektorlar berilmasa, panel preflight qilinmaydi."""
    sectors = tuple(x for x in SECTOR_SEQUENCE if x in sectors)
    full = sectors == SECTOR_SEQUENCE
    order_path = base / "order.json"
    if not order_path.exists():
        raise PreflightError("order.json yo'q")
    order = json.loads(order_path.read_text(encoding="utf-8"))
    try:
        other = so.other_frames(base, order)        # freym xeshlari order.json bilan tekshiriladi
    except so.OrderError as e:
        raise PreflightError(str(e)) from e
    codes = load_codes(base)
    out_dir = base / "preflight"
    out_dir.mkdir(parents=True, exist_ok=True)
    codes_path = out_dir / "codes_used.json"
    check_codes_unchanged(codes_path, codes)
    optout = load_optout(base)
    cache_path = out_dir / "results.jsonl"
    cache = load_cache(cache_path)
    started = now()
    if network and fetch is None:
        from sergak.collectors.ratelimit import HostRateLimiter
        fetch = default_fetch(HostRateLimiter())
    requested = []

    def get(host: str):
        if host in cache:
            return cache[host]
        if not network:
            return None
        if requested:
            sleep(pause)
        res = probe(host, fetch)
        cache[host] = res
        requested.append(host)
        with cache_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(res, ensure_ascii=False) + "\n")
        return res

    report, used, taken = select(order, codes, other, optout, get, sectors)

    # Kodlashda ochilmagan domenlar: faqat diagnostika (§7 sabab kodi), tanlovga ta'sir qilmaydi —
    # ular E/M dan chiqarilgan holda qoladi (§13).
    unreach = {"n": 0, "reasons": {}, "pending": 0}
    if full:
        hosts = unreachable_domains(base)
        reasons = Counter()
        for h in hosts:
            res = get(h)
            if res is None:
                unreach["pending"] += 1
            else:
                reasons["responded" if res["responded"] else res["reason"]] += 1
        unreach.update(n=len(hosts), reasons=dict(reasons))

    panel_rows = []
    panel = json.loads(panel_path.read_text(encoding="utf-8")) if panel_path.exists() else {"sites": []}
    from sergak.sitekey import site_key
    for s in (panel["sites"] if full else []):
        unit = s.get("new_unit") or {}
        host = unit.get("host") or site_key(unit.get("start_url") or "")
        res = get(host) if host else None
        row = {"code": s["code"], "sector": s.get("sector"), "unit_rule": unit.get("rule")}
        if res is None:
            row["status"] = "pending-network"
        else:
            row.update(responded=res["responded"], reason=res["reason"],
                       unit_host=res.get("final_host") if unit.get("rule") == "final-host" else host,
                       tls_legacy=res.get("tls_legacy", False))
            row["in_random_sample"] = (row["unit_host"] in taken) if row["unit_host"] else False
        panel_rows.append(row)

    if network:
        merged = dict(json.loads(codes_path.read_text(encoding="utf-8"))) if codes_path.exists() else {}
        merged.update(used)
        codes_path.write_text(json.dumps(merged, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                              encoding="utf-8")

    frames_json = base / "frames" / "frames.json"
    g_info = json.loads(frames_json.read_text(encoding="utf-8"))["info"]["G"] \
        if frames_json.exists() else {}
    from sergak import RULES_VERSION, __version__
    from sergak.collectors.http import USER_AGENT
    summary = {
        "protocol": "studies/uz100/sampling.md §7, §8, §13",
        "mode": "run" if network else "report", "sectors_run": list(sectors),
        "started": started, "finished": now(),
        "sergak": __version__, "rules_version": RULES_VERSION, "user_agent": USER_AGENT,
        "python": platform.python_version(), "timeout_s": TIMEOUT, "pause_s": pause,
        "order_sha256": sha256(order_path), "coding_sha256": sha256(base / "coding.csv"),
        "panel_sha256": sha256(panel_path), "optout_count": len(optout),
        "requested_this_run": len(requested), "cached_results": len(cache),
        "g_portal_merged_organizations": g_info.get("portal_host_merged"),
        "sectors": report,
        "panel": panel_rows,
        "panel_in_random_sample": sum(1 for p in panel_rows if p.get("in_random_sample")),
        "coding_unreachable_diagnostic": unreach,
        "vantage": vantage,
    }
    if network:
        meta_keys = ("protocol", "mode", "sectors_run", "vantage", "started", "finished", "sergak",
                     "rules_version", "user_agent", "python", "timeout_s", "pause_s",
                     "order_sha256", "coding_sha256", "panel_sha256", "optout_count",
                     "requested_this_run", "cached_results")
        meta_path = out_dir / "metadata.json"
        runs = json.loads(meta_path.read_text(encoding="utf-8"))["runs"] if meta_path.exists() else []
        runs.append({k: summary[k] for k in meta_keys})
        meta_path.write_text(json.dumps({"runs": runs}, ensure_ascii=False, indent=2) + "\n",
                             encoding="utf-8")
        (out_dir / "selection.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2)
                                                + "\n", encoding="utf-8")
    return summary


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("command", choices=("run", "report"))
    ap.add_argument("dir", type=Path, help="research/uz100")
    ap.add_argument("--panel", type=Path, default=Path("research/panel-2026-04/panel_units.json"))
    ap.add_argument("--pause", type=float, default=1.0, help="saytlar orasidagi pauza, s")
    ap.add_argument("--city", help="vantage: shahar (run uchun majburiy)")
    ap.add_argument("--provider", help="vantage: provayder (run uchun majburiy)")
    ap.add_argument("--network-type", help="vantage: tarmoq turi (run uchun majburiy)")
    ap.add_argument("--sectors", default=",".join(SECTOR_SEQUENCE),
                    help="masalan F,G,T (standart: hammasi)")
    args = ap.parse_args(argv)
    sectors = tuple(x.strip().upper() for x in args.sectors.split(",") if x.strip())
    if not sectors or set(sectors) - set(SECTOR_SEQUENCE):
        print("XATO: --sectors faqat F,E,G,T,M dan", file=sys.stderr)
        return 2
    vantage = None
    if args.command == "run":
        if not (args.city and args.provider and args.network_type):
            print("XATO: run uchun --city, --provider va --network-type majburiy (§10)",
                  file=sys.stderr)
            return 2
        vantage = {"city": args.city, "provider": args.provider,
                   "network_type": args.network_type}
    try:
        s = run(args.dir, args.panel, network=args.command == "run", pause=args.pause,
                sectors=sectors, vantage=vantage)
    except PreflightError as e:
        print(f"XATO: {e}", file=sys.stderr)
        return 2
    for sec, r in s["sectors"].items():
        print(f"{sec}: freym {r['frame_size']}, ko'rib chiqilgan {r['considered']}, "
              f"tanlangan {r['n_selected']}, holat {r['status']}"
              + (f" (o'rin {r['stopped_at']})" if r["stopped_at"] else ""))
        if r["mismatched"]:
            print("   mos kelmagan:", r["mismatched"])
        if r["failed"]:
            print("   javob bermagan/takror:", r["failed"])
    print("G: portalga birlashtirilgan tashkilotlar:", s["g_portal_merged_organizations"])
    u = s["coding_unreachable_diagnostic"]
    if u["n"]:
        print(f"kodlashda ochilmadi ({u['n']}, faqat diagnostika):", u["reasons"],
              f"so'ralmagan: {u['pending']}" if u["pending"] else "")
    print("panel:", [(p["code"], p.get("reason") or ("ok" if p.get("responded") else p.get("status")))
                     for p in s["panel"]], "| tasodifiy tanlovda:", s["panel_in_random_sample"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
