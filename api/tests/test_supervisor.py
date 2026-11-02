"""`sergak-api serve-all` supervisor: haqiqiy OS jarayonlari bilan (tarmoqsiz).

Bola jarayonlar — kichik Python skriptlari: tayyor bo'lganda fayl yozadi, SIGTERM
olganda belgi qoldiradi."""
import os
import signal
import subprocess
import sys
import textwrap
import time
import types

import pytest

from sergak_api import cli, supervisor
from sergak_api.config import Settings

CHILD = textwrap.dedent("""
    import pathlib, signal, sys, time
    d, name, mode = pathlib.Path(sys.argv[1]), sys.argv[2], sys.argv[3]
    def term(*_):
        (d / f"{name}.term").write_text("1")
        if mode != "stubborn":
            sys.exit(0)
    signal.signal(signal.SIGTERM, term)
    (d / f"{name}.ready").write_text("1")
    if mode.startswith("exit"):
        # ikkinchi jarayon SIGTERM ishlovchisini o'rnatguncha kutish (poyga bo'lmasin)
        while not (d / "worker.ready").exists():
            time.sleep(0.02)
        sys.exit(int(mode[4:]))
    while True:
        time.sleep(0.05)
""")


@pytest.fixture
def child(tmp_path):
    script = tmp_path / "child.py"
    script.write_text(CHILD)

    def cmd(name, mode="run"):
        return [sys.executable, str(script), str(tmp_path), name, mode]
    return cmd


def wait_for(path, timeout=10.0):
    end = time.monotonic() + timeout
    while not path.exists():
        assert time.monotonic() < end, f"{path.name} kutildi"
        time.sleep(0.02)


def test_sigterm_reaches_both_and_exits_zero(tmp_path, child):
    """Supervisor alohida jarayonda; unga SIGTERM — ikkala bola ham SIGTERM oladi."""
    code = (f"import sys; from sergak_api.supervisor import supervise; "
            f"sys.exit(supervise({{'web': {child('web')!r}, 'worker': {child('worker')!r}}}, "
            f"grace=5, poll=0.05))")
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)}
    sup = subprocess.Popen([sys.executable, "-c", code], env=env, stderr=subprocess.PIPE, text=True)
    wait_for(tmp_path / "web.ready")
    wait_for(tmp_path / "worker.ready")
    sup.send_signal(signal.SIGTERM)
    _, err = sup.communicate(timeout=15)
    assert sup.returncode == 0, err
    assert (tmp_path / "web.term").exists() and (tmp_path / "worker.term").exists()
    assert "SIGTERM" in err


@pytest.mark.parametrize("mode,expected", [("exit3", 3), ("exit0", 1)])
def test_one_crashes_other_is_stopped(tmp_path, child, mode, expected):
    code = supervisor.supervise({"web": child("web", mode), "worker": child("worker")},
                                grace=5, poll=0.05)
    assert code == expected                      # 0 bilan to'xtash ham kutilmagan — xato
    wait_for(tmp_path / "worker.ready")
    assert (tmp_path / "worker.term").exists()   # ikkinchisi SIGTERM bilan to'xtatildi
    assert not (tmp_path / "web.term").exists()


def test_killed_child_is_failure(tmp_path, child):
    procs = []

    def popen(cmd):
        p = subprocess.Popen(cmd)
        procs.append(p)
        return p
    import threading

    def kill_worker():                                   # worker SIGKILL bilan o'ladi
        wait_for(tmp_path / "web.ready")
        wait_for(tmp_path / "worker.ready")
        procs[1].kill()
    t = threading.Thread(target=kill_worker)
    t.start()
    code = supervisor.supervise({"web": child("web"), "worker": child("worker")},
                                grace=5, poll=0.05, popen=popen)
    t.join()
    assert code == 1
    assert (tmp_path / "web.term").exists()


def test_stubborn_child_gets_sigkill_after_grace(tmp_path, child):
    start = time.monotonic()
    code = supervisor.supervise({"web": child("web", "exit2"), "worker": child("worker", "stubborn")},
                                grace=0.5, poll=0.05)
    assert code == 2
    assert (tmp_path / "worker.term").exists()           # SIGTERM oldi, e'tiborsiz qoldirdi
    assert time.monotonic() - start < 10


def test_signal_handlers_restored(child, tmp_path):
    before = signal.getsignal(signal.SIGTERM)
    (tmp_path / "worker.ready").write_text("1")
    supervisor.supervise({"a": child("a", "exit1")}, grace=1, poll=0.05)
    assert signal.getsignal(signal.SIGTERM) is before


# --- serve_all: tekshiruvlar va buyruqlar ---------------------------------------

def test_preflight_blocks_start(monkeypatch):
    started = []
    monkeypatch.setattr(supervisor, "supervise", lambda cmds: started.append(cmds) or 0)
    fail = lambda cmd: types.SimpleNamespace(returncode=1)          # noqa: E731
    assert supervisor.serve_all(run=fail) == 1
    assert started == []
    problems = supervisor.preflight(Settings(ip_hash_key="", vantage=" "))
    assert any("IP_HASH_KEY" in p for p in problems) and any("VANTAGE" in p for p in problems)


def test_preflight_detects_active_component(monkeypatch):
    from sergak_api import passive

    def boom():
        raise RuntimeError("aktiv check yuklangan")
    monkeypatch.setattr(passive, "assert_passive", boom)
    problems = supervisor.preflight(Settings(ip_hash_key="k", vantage="Heroku EU"))
    assert problems == ["passivlik tekshiruvi: aktiv check yuklangan"]


def _preflight(env_over, tmp_path):
    env = {k: v for k, v in os.environ.items() if not k.startswith("SERGAK_API_")}
    env.update(PYTHONPATH=os.pathsep.join(sys.path), **env_over)
    return subprocess.run([sys.executable, "-m", "sergak_api.supervisor", "preflight"],
                          env=env, cwd=tmp_path, capture_output=True, text=True, timeout=60)


def test_preflight_subprocess(tmp_path):
    ok = _preflight({"SERGAK_API_IP_HASH_KEY": "k", "SERGAK_API_VANTAGE": "Heroku EU",
                     "SERGAK_API_WORKER_MAX_JOBS": "2"}, tmp_path)
    assert ok.returncode == 0, ok.stderr
    assert "worker_max_jobs 2" in ok.stderr
    bad = _preflight({"SERGAK_API_IP_HASH_KEY": "k"}, tmp_path)
    assert bad.returncode == 1 and "VANTAGE" in bad.stderr
    cors = _preflight({"SERGAK_API_IP_HASH_KEY": "k", "SERGAK_API_VANTAGE": "v",
                       "SERGAK_API_CORS_ORIGINS": "*"}, tmp_path)
    assert cors.returncode == 1 and "sozlamalar" in cors.stderr


def test_supervisor_process_stays_light():
    """serve-all supervisor'i yadro, pydantic va SQLAlchemy'ni import qilmaydi."""
    code = ("import sys; import sergak_api.cli, sergak_api.supervisor; "
            "heavy = [m for m in ('sergak', 'sergak.engine', 'pydantic', 'sqlalchemy', "
            "'fastapi', 'arq') if m in sys.modules]; print(heavy)")
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                         env={**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)})
    assert out.stdout.strip() == "[]", out.stderr


def test_serve_all_commands(monkeypatch):
    seen, ran = {}, []
    monkeypatch.setenv("PORT", "5123")
    monkeypatch.setattr(supervisor, "supervise", lambda cmds: seen.update(cmds) or 0)
    ok = lambda cmd: ran.append(cmd) or types.SimpleNamespace(returncode=0)   # noqa: E731
    assert supervisor.serve_all(run=ok) == 0
    assert ran == [[sys.executable, "-m", "sergak_api.supervisor", "preflight"]]
    web, worker = seen["web"], seen["worker"]
    assert web[1:3] == ["-m", "uvicorn"] and "sergak_api.app:create_app" in web
    assert web[web.index("--port") + 1] == "5123"
    assert {"--factory", "--no-proxy-headers", "--no-server-header"} <= set(web)
    assert worker[1:] == ["-m", "arq", "sergak_api.worker.WorkerSettings"]


def test_cli_serve_all(monkeypatch):
    called = []
    monkeypatch.setattr(supervisor, "serve_all", lambda: called.append(1) or 7)
    assert cli.main(["serve-all"]) == 7
    assert called == [1]
