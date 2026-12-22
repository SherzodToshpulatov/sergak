"""scripts/survey_run.py: to'lqin skani (sintetik; subprocess almashtiriladi, tarmoqsiz)."""
import json
import random
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import survey_run as sr  # noqa: E402


def selection(panel=()):
    sec = {s: {"status": "complete", "selected": []} for s in "FEGTM"}
    sec["F"]["selected"] = [{"position": 1, "host": "f.example.uz", "final_host": "f.example.uz"}]
    sec["E"]["selected"] = [{"position": 3, "host": "e.example.uz", "final_host": "shop.example.uz"}]
    sec["G"].update(status="frame-exhausted",
                    selected=[{"position": 1, "host": "g.example.uz", "final_host": "g.example.uz"}])
    return {"sectors": sec, "panel": list(panel)}


def make_base(tmp_path, panel=()):
    base = tmp_path / "uz100"
    (base / "preflight").mkdir(parents=True)
    (base / "preflight" / "selection.json").write_text(json.dumps(selection(panel)))
    (base / "order.json").write_text("{}")
    return base


def proc(code, out="", err=""):
    return subprocess.CompletedProcess([], code, out, err)


def report(complete=True, valid=True, nm=()):
    return json.dumps({"valid": valid, "complete": complete, "http_tls_verified": True,
                       "findings": [{"check_id": c, "status": "not_measured"} for c in nm]})


def obs_json(cookie="sid=<yashirildi>; Path=/"):
    return json.dumps({"scan": {"grade": "B", "algorithmVersion": 4,
                                "responseHeaders": {"set-cookie": [cookie], "location": "/"}},
                       "tests": {"redirection": {"route": ["https://x.example.uz/;jsessionid=AB"]}}})


class Runner:
    def __init__(self, plan):
        self.plan, self.calls = plan, []

    def __call__(self, cmd, **kw):
        self.calls.append((cmd, kw))
        host = next(a for a in cmd if "example" in a).replace("https://", "").strip("/")
        seq = self.plan.get(host, [proc(0, report())])
        return seq.pop(0) if len(seq) > 1 else seq[0]


def test_build_units_main_then_panel_once():
    units = sr.build_units(selection(panel=[
        {"code": "P1", "sector": "E", "unit_host": "shop.example.uz"},
        {"code": "P2", "sector": "other", "unit_host": "p.example.uz"}]))
    assert [(u["host"], u["sector"], u["main"], u["panel"]) for u in units] == [
        ("f.example.uz", "F", True, []), ("shop.example.uz", "E", True, ["P1"]),
        ("g.example.uz", "G", True, []), ("p.example.uz", "other", False, ["P2"])]


def test_sergak_retries_incomplete_at_most_three_times():
    r = Runner({"f.example.uz": [proc(4, report(False, nm=["caa"]))]})
    out = sr.run_sergak({"host": "f.example.uz", "sector": "F"}, Path("/w"), "Tashkent", r)
    assert out["status"] == "incomplete" and out["retries"] == 3 and len(r.calls) == 4
    cmd = r.calls[0][0]
    assert cmd[1:4] == ["passive", "https://f.example.uz/", "--research"]
    assert cmd[cmd.index("--vantage") + 1] == "Tashkent" and cmd[cmd.index("--sector") + 1] == "F"
    assert "--json" in cmd and out["not_measured"] == ["caa"]

    r = Runner({"f.example.uz": [proc(4, report(False, nm=["hsts"])), proc(0, report())]})
    out = sr.run_sergak({"host": "f.example.uz", "sector": "F"}, Path("/w"), "T", r)
    assert (out["status"], out["retries"]) == ("complete", 1)


def test_canary_failure_stops_wave():
    r = Runner({"f.example.uz": [proc(5, "", "canary yiqildi")]})
    with pytest.raises(sr.RunError):
        sr.run_sergak({"host": "f.example.uz", "sector": "F"}, Path("/w"), "T", r)


def test_observatory_sanitized_and_checked():
    r = Runner({"x.example.uz": [proc(0, obs_json("sid=SECRETVALUE; Path=/"))]})
    info, clean = sr.run_observatory("x.example.uz", r, sleep=lambda x: None)
    assert info["ok"] and info["retries"] == 0 and info["sanitize"]["cookies"] == 1 and info["sanitize"]["leaked"] == 0
    assert "SECRETVALUE" not in json.dumps(clean) and ";jsessionid=AB" not in json.dumps(clean)
    assert r.calls[0][1]["env"]["RETRIEVER_USER_AGENT"] == sr.OBS_UA

    waits = []
    info, clean = sr.run_observatory("x.example.uz", Runner({"x.example.uz": [proc(1, "", "boom")]}),
                                     sleep=waits.append)
    assert not info["ok"] and clean is None
    assert [t["try"] for t in info["tries"]] == [1, 2, 3, 4] and info["retries"] == 3
    assert all(t["error"] == "boom" and t["at"] for t in info["tries"]) and waits == [10.0] * 3


def test_check_sanitized_detects_leak():
    bad = {"scan": {"responseHeaders": {"set-cookie": ["sid=LEAK; Path=/"]}}}
    assert sr.check_sanitized(bad)["leaked"] == 1 and not sr.check_sanitized(bad)["ok"]


def test_run_wave_resume_optout_pause_and_metadata(tmp_path, monkeypatch):
    base = make_base(tmp_path, panel=[{"code": "P1", "sector": "M", "unit_host": "p.example.uz"}])
    (base / "optout.txt").write_text("g.example.uz\n")
    sg = Runner({"shop.example.uz": [proc(4, report(False, nm=["tls_cert"])), proc(0, report())]})
    obs = Runner({})
    obs.plan = {h: [proc(0, obs_json())] for h in ("f.example.uz", "shop.example.uz", "p.example.uz")}
    pauses = []
    s = sr.run_wave(base, 1, {"city": "C", "provider": "P", "network_type": "N"},
                    tmp_path / "panel.json", sergak_runner=sg, obs_runner=obs,
                    sleep=pauses.append, rng=random.Random(1))
    assert s["units"] == 4 and s["opt_out"] == 1
    assert s["sergak"]["status"] == {"complete": 3} and s["sergak"]["retries_total"] == 1
    assert s["sergak"]["not_measured_any_try"] == {"tls_cert": 1}
    assert s["observatory"] == {"ok": 3, "failed": 0, "retries_total": 0, "sanitize_checked": 3,
                                "sanitize_failed": 0, "cookies_redacted": 3}
    assert len(pauses) == 2 and all(10 <= p <= 15 for p in pauses)
    w = base / "wave1"
    assert len((w / "observatory.jsonl").read_text().splitlines()) == 3
    meta = json.loads((w / "metadata.json").read_text())
    assert meta["sessions"][0]["vantage"]["city"] == "C" and meta["panel_only"] == 1
    assert meta["algorithm_versions"] == [4] and meta["finished"]

    sg2 = Runner({})
    s2 = sr.run_wave(base, 1, {"city": "C", "provider": "P", "network_type": "N"},
                     tmp_path / "panel.json", sergak_runner=sg2, obs_runner=obs,
                     sleep=pauses.append)
    assert sg2.calls == [] and s2["processed"] == 4                   # davom: hammasi tugagan


def test_run_wave_refuses_incomplete_preflight(tmp_path):
    base = make_base(tmp_path)
    sel = json.loads((base / "preflight" / "selection.json").read_text())
    sel["sectors"]["E"]["status"] = "needs-coding"
    (base / "preflight" / "selection.json").write_text(json.dumps(sel))
    with pytest.raises(sr.RunError):
        sr.run_wave(base, 1, {"city": "C"}, tmp_path / "p.json", sergak_runner=Runner({}),
                    obs_runner=Runner({}), sleep=lambda x: None)


def test_canary_abort_still_writes_metadata_and_resumes(tmp_path):
    base = make_base(tmp_path)
    sg = Runner({"shop.example.uz": [proc(5, "", "canary yiqildi")]})
    obs = Runner({h: [proc(0, obs_json())] for h in ("f.example.uz", "shop.example.uz", "g.example.uz")})
    with pytest.raises(sr.RunError):
        sr.run_wave(base, 1, {"city": "C"}, tmp_path / "p.json", sergak_runner=sg,
                    obs_runner=obs, sleep=lambda x: None)
    meta = json.loads((base / "wave1" / "metadata.json").read_text())
    assert "aborted" in meta["sessions"][0] and "finished" not in meta
    assert len((base / "wave1" / "progress.jsonl").read_text().splitlines()) == 1
    s = sr.run_wave(base, 1, {"city": "C"}, tmp_path / "p.json", sergak_runner=Runner({}),
                    obs_runner=obs, sleep=lambda x: None)
    assert s["processed"] == 3
    meta = json.loads((base / "wave1" / "metadata.json").read_text())
    assert len(meta["sessions"]) == 2 and meta["finished"]


def test_unexpected_set_cookie_type_is_a_logged_failure_and_retried():
    """sanitize() ValueError (set-cookie satr ham, ro'yxat ham emas): skript to'xtamaydi,
    urinish muvaffaqiyatsiz deb (vaqt, chiqish kodi, xato) yoziladi va qayta uriniladi."""
    odd = json.dumps({"scan": {"grade": "B", "algorithmVersion": 4,
                               "responseHeaders": {"set-cookie": 12345}}})
    waits = []
    r = Runner({"x.example.uz": [proc(0, odd), proc(0, obs_json())]})
    info, clean = sr.run_observatory("x.example.uz", r, sleep=waits.append)
    assert info["ok"] and clean is not None and info["retries"] == 1 and waits == [10.0]
    first = info["tries"][0]
    assert first["ok"] is False and first["exit"] == 0 and first["at"]
    assert first["error"].startswith("sanitize xatosi") and "set-cookie" in first["error"]

    # hamma urinishda shunday bo'lsa — 4 urinish, natija yo'q, istisno chiqmaydi
    info, clean = sr.run_observatory("x.example.uz", Runner({"x.example.uz": [proc(0, odd)]}),
                                     sleep=lambda x: None)
    assert clean is None and not info["ok"] and info["retries"] == 3
    assert all(t["error"].startswith("sanitize xatosi") for t in info["tries"])


def test_observatory_succeeds_on_retry():
    r = Runner({"x.example.uz": [proc(1, "", "The site seems to be down."), proc(0, obs_json())]})
    info, clean = sr.run_observatory("x.example.uz", r, sleep=lambda x: None)
    assert info["ok"] and clean is not None and info["retries"] == 1
    assert [t["ok"] for t in info["tries"]] == [False, True]


def test_retry_observatory_for_failed_units_counts_previous_attempt(tmp_path):
    base = make_base(tmp_path)
    obs = Runner({"f.example.uz": [proc(1, "", "down")], "shop.example.uz": [proc(0, obs_json())],
                  "g.example.uz": [proc(0, obs_json())]})
    import survey_run
    orig = survey_run.MAX_RETRIES
    survey_run.MAX_RETRIES = 0                    # 1-to'lqindagidek: qayta urinishsiz
    try:
        sr.run_wave(base, 1, {"city": "C"}, tmp_path / "p.json", sergak_runner=Runner({}),
                    obs_runner=obs, sleep=lambda x: None)
    finally:
        survey_run.MAX_RETRIES = orig
    obs2 = Runner({"f.example.uz": [proc(1, "", "down"), proc(0, obs_json())]})
    res = sr.retry_observatory(base, 1, obs2, sleep=lambda x: None)
    assert len(res) == 1 and res[0]["ok"] and len(res[0]["tries"]) == 3   # 1 avvalgi + 2 yangi
    assert len(obs2.calls) == 2
    done = sr.load_done(base / "wave1" / "progress.jsonl")
    assert done["f.example.uz"]["observatory"]["ok"] and "o5_excluded" not in done["f.example.uz"]
    assert sr.retry_observatory(base, 1, obs2, sleep=lambda x: None) == []    # endi hammasi ok

    obs3 = Runner({"g.example.uz": [proc(1, "", "down")]})
    rec = done["g.example.uz"]
    rec["observatory"] = {"ok": False, "exit": 1, "at": "t", "error": "down"}
    with (base / "wave1" / "progress.jsonl").open("a") as fh:
        fh.write(json.dumps(rec) + "\n")
    res = sr.retry_observatory(base, 1, obs3, sleep=lambda x: None)
    assert not res[0]["ok"] and len(res[0]["tries"]) == 4 and len(obs3.calls) == 3
    assert sr.load_done(base / "wave1" / "progress.jsonl")["g.example.uz"]["o5_excluded"]


def _probe_runner(payload, code=0):
    calls = []
    def run(cmd, **kw):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, code, json.dumps(payload) if payload else "", "boom")
    run.calls = calls
    return run


def test_plugin_state_records_entry_points_and_passive_env_passes():
    r = _probe_runner({"entry_points": [], "active_checks": []})
    st = sr.plugin_state(Path("/venv/bin/python"), runner=r)
    assert st == {"python": "/venv/bin/python", "entry_points": [], "active_checks": []}
    assert r.calls[0][:2] == ["/venv/bin/python", "-I"]
    sr.require_passive_only(st)                      # xato ko'tarmaydi


def test_active_checks_in_environment_are_refused():
    ep = {"name": "active", "value": "plugin.checks", "dist": "plugin-x", "version": "1.0"}
    st = sr.plugin_state(Path("/venv/bin/python"),
                         runner=_probe_runner({"entry_points": [ep], "active_checks": ["a0_1"]}))
    assert st["entry_points"] == [ep]
    with pytest.raises(sr.RunError, match="faol check"):
        sr.require_passive_only(st)


def test_plugin_probe_failure_is_an_error():
    with pytest.raises(sr.RunError, match="plagin tekshiruvi"):
        sr.plugin_state(Path("/venv/bin/python"), runner=_probe_runner(None, code=1))


def test_main_refuses_before_writing_anything(tmp_path, monkeypatch):
    base = make_base(tmp_path)
    monkeypatch.setattr(sr, "plugin_state", lambda: {"python": "p", "entry_points": [],
                                                     "active_checks": ["a1_1"]})
    rc = sr.main([str(base), "--wave", "1", "--city", "C", "--provider", "P",
                  "--network-type", "N", "--panel", str(tmp_path / "p.json")])
    assert rc == 2 and not (base / "wave1").exists()


def test_plugin_probe_runs_in_a_real_interpreter():
    """Haqiqiy probe: shu interpreter muhitida (yadro bor) JSON qaytaradi."""
    st = sr.plugin_state(Path(sys.executable))
    assert isinstance(st["active_checks"], list) and isinstance(st["entry_points"], list)
