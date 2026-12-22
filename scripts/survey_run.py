"""uz100 (e): to'lqin skani — Sergak va Observatory (studies/uz100/sampling.md §9, §10).

    python scripts/survey_run.py research/uz100 --wave 1 --city Tashkent \\
        --provider "East telecom" --network-type "uy tarmog'i"

Skan ro'yxati: preflight/selection.json dagi asosiy tanlov (birlik — yakuniy host, §1) va
panel (§2); kesishma bir marta skan qilinadi. Har birlik uchun:

1. Sergak: `sergak passive https://<host>/ --research --vantage <shahar> --sector <kod> --json`
   (pool/attempts — `wave<N>/` ichida). To'liq bo'lmagan yoki xato bilan tugagan natija
   ko'pi bilan 3 marta qayta urinadi; canary muvaffaqiyatsiz (kod 5) — to'lqin to'xtaydi.
2. Observatory 1.7.2 (lokal o'rnatma, tools/observatory, lockfile bilan) `<host>`,
   RETRIEVER_USER_AGENT §9 dagidek. JSON `survey_observatory.sanitize()` dan o'tadi va
   yashirish tekshiriladi (set-cookie qiymatlari, idempotentlik) — faqat shundan keyin
   yoziladi.

Saytlar orasida 10 s + tasodifiy 0–5 s pauza. Opt-out (`optout.txt`) — skan qilinmaydi.
Har birlik natijasi `wave<N>/progress.jsonl` ga darhol yoziladi: to'xtab qolsa, qayta
ishga tushirishda tugagan birliklar o'tkazib yuboriladi. `wave<N>/metadata.json` — §10.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import random
import socket
import subprocess
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import survey_observatory as so_obs  # noqa: E402
import survey_preflight as sp  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
SERGAK = REPO / ".venv" / "bin" / "sergak"
OBSERVATORY = REPO / "tools" / "observatory" / "node_modules" / ".bin" / "mdn-http-observatory-scan"
OBS_VERSION = "1.7.2"
OBS_UA = ("Sergak-research (+https://sergak.dev/scanner; contact@sergak.dev) "
          f"mdn-http-observatory/{OBS_VERSION}")
MAX_RETRIES = 3
PAUSE, JITTER = 10.0, 5.0
SERGAK_TIMEOUT, OBS_TIMEOUT = 600, 180


class RunError(RuntimeError):
    pass


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def sha256(path: Path) -> str | None:
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.exists() else None


# ---------- skan ro'yxati ----------

def build_units(selection: dict) -> list[dict]:
    """Asosiy tanlov (F, E, G, T, M tartibida) + faqat panelda bo'lgan birliklar."""
    units: dict[str, dict] = {}
    for sec in sp.SECTOR_SEQUENCE:
        for x in selection["sectors"][sec]["selected"]:
            host = x["final_host"]
            if host in units:
                raise RunError(f"asosiy tanlovda takror birlik: {host}")
            units[host] = {"host": host, "sector": sec, "main": True, "position": x["position"],
                           "panel": []}
    for p in selection.get("panel", []):
        host = p.get("unit_host")
        if not host:
            raise RunError(f"panel {p['code']}: birlik host'i yo'q (preflight to'liq emas)")
        if host not in units:
            units[host] = {"host": host, "sector": p["sector"], "main": False, "position": None,
                           "panel": []}
        units[host]["panel"].append(p["code"])
    return list(units.values())


# ---------- Sergak ----------

def not_measured_ids(report: dict) -> list[str]:
    return sorted(f["check_id"] for f in report.get("findings", [])
                  if f.get("status") == "not_measured")


def run_sergak(unit: dict, wave_dir: Path, city: str, runner=subprocess.run) -> dict:
    cmd = [str(SERGAK), "passive", f"https://{unit['host']}/", "--research", "--vantage", city,
           "--sector", unit["sector"], "--json",
           "--pool", str(wave_dir / "pool.jsonl"), "--attempts", str(wave_dir / "attempts.jsonl")]
    tries = []
    for i in range(1 + MAX_RETRIES):
        p = runner(cmd, capture_output=True, text=True, timeout=SERGAK_TIMEOUT, cwd=REPO)
        t = {"try": i + 1, "exit": p.returncode, "at": now()}
        try:
            rep = json.loads(p.stdout) if p.stdout.strip() else None
        except json.JSONDecodeError:
            rep = None
        if rep:
            t.update(valid=rep.get("valid"), complete=rep.get("complete"),
                     http_tls_verified=rep.get("http_tls_verified"),
                     not_measured=not_measured_ids(rep))
        if p.returncode not in (0, 4):
            from sergak.collectors.http import redact_url
            t["error"] = redact_url(p.stderr.strip().splitlines()[-1] if p.stderr.strip() else "")[:300]
        tries.append(t)
        if p.returncode == 5:
            raise RunError(f"canary muvaffaqiyatsiz — to'lqin to'xtatildi: {t.get('error')}")
        if p.returncode == 0:
            break
    last = tries[-1]
    status = "complete" if last["exit"] == 0 else ("incomplete" if last["exit"] == 4 else "failed")
    return {"status": status, "retries": len(tries) - 1, "tries": tries,
            "valid": last.get("valid"), "http_tls_verified": last.get("http_tls_verified"),
            "not_measured": last.get("not_measured", [])}


# ---------- Observatory ----------

def check_sanitized(result: dict) -> dict:
    """Saqlashdan oldingi tekshiruv: set-cookie qiymatlari yashirilgan va sanitize idempotent."""
    from sergak.collectors.http import REDACTED
    headers = (result.get("scan") or {}).get("responseHeaders") or {}
    cookies = []
    for k, v in headers.items():
        if k.lower() == "set-cookie":
            cookies += v if isinstance(v, list) else [v]
    leaked = [c for c in cookies if c.split(";", 1)[0].partition("=")[2].strip() != REDACTED]
    stable = so_obs.sanitize(result) == result
    return {"cookies": len(cookies), "leaked": len(leaked), "idempotent": stable,
            "ok": not leaked and stable}


def observatory_once(host: str, runner=subprocess.run) -> tuple[dict, dict | None]:
    env = {**os.environ, "RETRIEVER_USER_AGENT": OBS_UA}
    p = runner([str(OBSERVATORY), host], capture_output=True, text=True, timeout=OBS_TIMEOUT,
               env=env, cwd=REPO)
    info = {"exit": p.returncode, "at": now()}
    try:
        raw = json.loads(p.stdout)
    except (json.JSONDecodeError, TypeError):
        raw = None
    if p.returncode != 0 or not isinstance(raw, dict) or "scan" not in raw:
        from sergak.collectors.http import redact_url
        info.update(ok=False, error=redact_url((p.stderr or p.stdout or "").strip()[-300:]))
        return info, None
    try:
        clean = so_obs.sanitize(raw)
        check = check_sanitized(clean)
    except ValueError as e:
        # Kutilmagan set-cookie turi (satr ham, ro'yxat ham emas): sanitize muvaffaqiyatsiz.
        # Skript to'xtamaydi — urinish jurnalga yoziladi va qayta urinish qoidasi qo'llanadi
        # (§13, 2026-12-21). Natija yozilmaydi.
        info.update(ok=False, error=f"sanitize xatosi — natija yozilmadi: {e}"[:300])
        return info, None
    info.update(ok=check["ok"], sanitize=check, grade=clean["scan"].get("grade"),
                algorithm_version=clean["scan"].get("algorithmVersion"))
    if not check["ok"]:
        info["error"] = "sanitize tekshiruvi o'tmadi — natija yozilmadi"
        return info, None
    return info, clean


OBS_RETRY_PAUSE = 10.0


def run_observatory(host: str, runner=subprocess.run, sleep=time.sleep,
                    previous: list[dict] | None = None) -> tuple[dict, dict | None]:
    """Observatory xato qaytarsa — ko'pi bilan MAX_RETRIES marta qayta urinish (§13,
    2026-12-21); har urinish (vaqt, chiqish kodi, xato matni) `tries` da. previous — shu
    birlikning avvalgi urinishlari (qayta ishga tushirishda limitga kiradi)."""
    tries = list(previous or [])
    clean = None
    while len(tries) < 1 + MAX_RETRIES:
        if tries:
            sleep(OBS_RETRY_PAUSE)
        info, clean = observatory_once(host, runner)
        tries.append({"try": len(tries) + 1, **{k: info[k] for k in ("at", "exit", "ok")},
                      **({"error": info["error"]} if info.get("error") else {})})
        if clean is not None:
            break
    info = {**info, "tries": tries, "retries": len(tries) - 1}
    return info, clean


def retry_observatory(base: Path, wave: int, runner=subprocess.run, sleep=time.sleep) -> list[dict]:
    """To'lqinda Observatory'si muvaffaqiyatsiz birliklar uchun qayta urinish qoidasini
    qo'llaydi (avvalgi urinish limitga kiradi). Yangilangan yozuv progress.jsonl oxiriga
    qo'shiladi (oxirgisi amal qiladi)."""
    wave_dir = base / f"wave{wave}"
    progress = wave_dir / "progress.jsonl"
    out = []
    for host, rec in load_done(progress).items():
        obs = rec.get("observatory")
        if rec.get("status") != "done" or not obs or obs.get("ok"):
            continue
        prev = obs.get("tries") or [{"try": 1, "at": obs.get("at"), "exit": obs.get("exit"),
                                     "ok": False, "error": obs.get("error")}]
        info, clean = run_observatory(host, runner, sleep, previous=prev)
        rec = {**rec, "observatory": info, "observatory_retried_at": now()}
        rec.pop("o5_excluded", None)
        if clean is not None:
            with (wave_dir / "observatory.jsonl").open("a", encoding="utf-8") as fh:
                fh.write(json.dumps({"host": host, "result": clean}, ensure_ascii=False) + "\n")
        else:
            rec["o5_excluded"] = "observatory: barcha urinishlar muvaffaqiyatsiz"
        with progress.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
        out.append({"sector": rec["sector"], "main": rec["main"], "ok": clean is not None,
                    "tries": info["tries"]})
    return out


# ---------- metadata ----------

def ipv6_available() -> bool:
    try:
        s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        s.connect(("2001:4860:4860::8888", 53))         # UDP connect: paket yuborilmaydi
        s.close()
        return True
    except OSError:
        return False


def resolver_info() -> dict:
    p = Path("/etc/resolv.conf")
    servers = [x.split()[1] for x in p.read_text().splitlines()
               if x.startswith("nameserver")] if p.exists() else []
    return {"resolv_conf_nameservers": servers}


def git_state() -> dict:
    def g(*a):
        return subprocess.run(["git", *a], capture_output=True, text=True, cwd=REPO).stdout.strip()
    return {"commit": g("rev-parse", "HEAD"), "dirty_tracked": bool(g("status", "--porcelain",
                                                                      "--untracked-files=no"))}


def tool_versions() -> dict:
    from importlib.metadata import version
    from sergak import RULES_VERSION, __version__
    from sergak.collectors.http import USER_AGENT
    node = subprocess.run(["node", "--version"], capture_output=True, text=True).stdout.strip()
    return {"sergak": __version__, "rules_version": RULES_VERSION, "sergak_user_agent": USER_AGENT,
            "observatory": OBS_VERSION, "observatory_user_agent": OBS_UA,
            "observatory_lock_sha256": sha256(REPO / "tools" / "observatory" / "package-lock.json"),
            "node": node, "python": platform.python_version(),
            "publicsuffixlist": version("publicsuffixlist")}


# ---------- plagin tekshiruvi ----------

# Sergak skanlari SERGAK ning muhitida ishlaydi, shuning uchun tekshiruv o'sha muhitning
# Python'ida bajariladi (shu skriptni boshqa interpreter ishga tushirgan bo'lsa ham).
_PLUGIN_PROBE = """
import json
from importlib.metadata import entry_points
from sergak.checks.base import Phase
from sergak.registry import ENTRY_POINT_GROUP, available_checks
eps = [{"name": e.name, "value": e.value, "dist": e.dist.name if e.dist else None,
        "version": e.dist.version if e.dist else None}
       for e in entry_points(group=ENTRY_POINT_GROUP)]
active = sorted(c.check_id for c in available_checks() if c.phase == Phase.ACTIVE)
print(json.dumps({"entry_points": eps, "active_checks": active}))
"""


def plugin_state(python: Path | None = None, runner=subprocess.run) -> dict:
    """SERGAK muhitidagi `sergak.checks` plaginlari va faol (ACTIVE) check'lar ro'yxati
    (§13, 2026-12-22: o'lchov plaginsiz muhitda). Tekshirib bo'lmasa — RunError."""
    python = python or SERGAK.parent / "python"
    p = runner([str(python), "-I", "-c", _PLUGIN_PROBE], capture_output=True, text=True,
               timeout=60, cwd=REPO)
    try:
        data = json.loads(p.stdout)
    except (json.JSONDecodeError, TypeError):
        data = None
    if p.returncode != 0 or not isinstance(data, dict):
        raise RunError(f"plagin tekshiruvi bajarilmadi ({python}): "
                       f"{(p.stderr or p.stdout or '').strip()[-300:]}")
    return {"python": str(python), "entry_points": data.get("entry_points", []),
            "active_checks": data.get("active_checks", [])}


def require_passive_only(state: dict) -> None:
    """`sergak.checks` da faol check bo'lsa — to'lqin boshlanmaydi."""
    if state["active_checks"]:
        names = ", ".join(f"{e['dist']} {e['version']}" for e in state["entry_points"])
        raise RunError(f"o'lchov muhitida faol check'lar bor ({len(state['active_checks'])} ta; "
                       f"plaginlar: {names or 'nomaʼlum'}): plaginsiz venv'da ishga tushiring")


# ---------- to'lqin ----------

def load_done(path: Path) -> dict[str, dict]:
    done = {}
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                r = json.loads(line)
                done[r["host"]] = r
    return done


def run_wave(base: Path, wave: int, vantage: dict, panel_path: Path, *,
             sergak_runner=subprocess.run, obs_runner=subprocess.run, sleep=time.sleep,
             rng=None, meta_extra=None) -> dict:
    rng = rng or random.Random()
    sel_path = base / "preflight" / "selection.json"
    selection = json.loads(sel_path.read_text(encoding="utf-8"))
    for sec in sp.SECTOR_SEQUENCE:
        st = selection["sectors"][sec]["status"]
        if st not in ("complete", "frame-exhausted"):
            raise RunError(f"preflight {sec}: holat {st} — tanlov tugallanmagan")
    units = build_units(selection)
    wave_dir = base / f"wave{wave}"
    wave_dir.mkdir(parents=True, exist_ok=True)
    units_path = wave_dir / "units.json"
    if units_path.exists():
        if json.loads(units_path.read_text(encoding="utf-8")) != units:
            raise RunError("units.json mavjud va skan ro'yxati farq qiladi")
    else:
        units_path.write_text(json.dumps(units, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    progress = wave_dir / "progress.jsonl"
    done = load_done(progress)
    optout = sp.load_optout(base)
    meta_path = wave_dir / "metadata.json"
    meta = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.exists() else {
        "study": "uz100-2026", "wave": wave, "started": now(), "sessions": []}
    session = {"started": now(), "vantage": vantage, **(meta_extra or {})}
    meta["sessions"].append(session)

    aborted = None
    try:
        first = True
        for u in units:
            if u["host"] in done:
                continue
            rec = {"host": u["host"], "sector": u["sector"], "main": u["main"], "panel": u["panel"]}
            if u["host"] in optout:
                rec.update(status="opt-out", at=now())
            else:
                if not first:
                    pause = PAUSE + rng.uniform(0, JITTER)
                    sleep(pause)
                    rec["pause_s"] = round(pause, 2)
                first = False
                rec["sergak"] = run_sergak(u, wave_dir, vantage["city"], sergak_runner)
                obs_info, clean = run_observatory(u["host"], obs_runner, sleep)
                rec["observatory"] = obs_info
                if clean is None:
                    rec["o5_excluded"] = "observatory: barcha urinishlar muvaffaqiyatsiz"
                if clean is not None:
                    with (wave_dir / "observatory.jsonl").open("a", encoding="utf-8") as fh:
                        fh.write(json.dumps({"host": u["host"], "result": clean}, ensure_ascii=False) + "\n")
                rec["status"] = "done"
            with progress.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
            done[u["host"]] = rec
    except RunError as e:
        aborted = e
        session["aborted"] = str(e)

    session["finished"] = now()
    if len(done) == len(units):
        meta["finished"] = session["finished"]
    meta.update({
        "seed": 20261220, "units": len(units), "main": sum(u["main"] for u in units),
        "panel_only": sum(not u["main"] for u in units),
        "panel_in_main": sum(1 for u in units if u["main"] and u["panel"]),
        "hashes": {"order.json": sha256(base / "order.json"),
                   "selection.json": sha256(sel_path),
                   "sources.json": sha256(base / "sources" / "sources.json"),
                   "panel_units.json": sha256(panel_path),
                   "units.json": sha256(units_path)},
        "algorithm_versions": sorted({r["observatory"]["algorithm_version"] for r in done.values()
                                      if r.get("observatory", {}).get("algorithm_version") is not None}),
        "canaries": canary_summary(wave_dir / "attempts.jsonl"),
    })
    meta_path.write_text(json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if aborted is not None:
        raise aborted                    # metadata yozilgandan keyin (to'xtash ham qayd etiladi)
    return summarize(list(done.values()), len(units))


def canary_summary(path: Path) -> dict:
    ok = failed = 0
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            for c in json.loads(line).get("canaries") or []:
                ok, failed = ok + bool(c.get("ok")), failed + (not c.get("ok"))
    return {"ok": ok, "failed": failed}


def summarize(recs: list[dict], n_units: int) -> dict:
    scanned = [r for r in recs if r["status"] == "done"]
    sg = [r["sergak"] for r in scanned]
    obs = [r["observatory"] for r in scanned]
    return {
        "units": n_units, "processed": len(recs),
        "opt_out": sum(r["status"] == "opt-out" for r in recs),
        "sergak": {"status": dict(Counter(s["status"] for s in sg)),
                   "complete_valid": sum(s["status"] == "complete" and s["valid"] is True for s in sg),
                   "complete_invalid": sum(s["status"] == "complete" and s["valid"] is False for s in sg),
                   "http_tls_unverified": sum(s.get("http_tls_verified") is False for s in sg),
                   "retries_total": sum(s["retries"] for s in sg),
                   "units_with_retries": sum(s["retries"] > 0 for s in sg),
                   "not_measured_final": dict(Counter(c for s in sg if s["status"] != "complete"
                                                      for c in s["not_measured"])),
                   "not_measured_any_try": dict(Counter(c for s in sg for t in s["tries"]
                                                        for c in t.get("not_measured", [])))},
        "observatory": {"ok": sum(o["ok"] for o in obs), "failed": sum(not o["ok"] for o in obs),
                        "retries_total": sum(o.get("retries", 0) for o in obs),
                        "sanitize_checked": sum("sanitize" in o for o in obs),
                        "sanitize_failed": sum(1 for o in obs if "sanitize" in o and not o["sanitize"]["ok"]),
                        "cookies_redacted": sum(o["sanitize"]["cookies"] for o in obs if "sanitize" in o)},
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("dir", type=Path)
    ap.add_argument("--wave", type=int, required=True, choices=(1, 2))
    ap.add_argument("--city", required=True)
    ap.add_argument("--provider", required=True)
    ap.add_argument("--network-type", required=True)
    ap.add_argument("--panel", type=Path, default=Path("research/panel-2026-04/panel_units.json"))
    ap.add_argument("--retry-observatory", action="store_true",
                    help="faqat Observatory'si muvaffaqiyatsiz birliklar uchun qayta urinish")
    args = ap.parse_args(argv)
    if args.retry_observatory:
        res = retry_observatory(args.dir, args.wave)
        meta_path = args.dir / f"wave{args.wave}" / "metadata.json"
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        meta.setdefault("observatory_retries", []).append(
            {"at": now(), "git": git_state(), "units": len(res),
             "results": [{"sector": r["sector"], "main": r["main"], "ok": r["ok"],
                          "tries": len(r["tries"])} for r in res]})
        meta_path.write_text(json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    vantage = {"city": args.city, "provider": args.provider, "network_type": args.network_type}
    try:
        plugins = plugin_state()
        require_passive_only(plugins)        # metadata yoki natija yozilishidan OLDIN
    except RunError as e:
        print(f"XATO: {e}", file=sys.stderr)
        return 2
    extra = {"git": git_state(), "tools": tool_versions(), "plugins": plugins,
             "ipv6": ipv6_available(), "resolver": resolver_info()}
    try:
        s = run_wave(args.dir, args.wave, vantage, args.panel, meta_extra=extra)
    except RunError as e:
        print(f"XATO: {e}", file=sys.stderr)
        return 2
    print(json.dumps(s, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
