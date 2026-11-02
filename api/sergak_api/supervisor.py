"""`sergak-api serve-all`: API (uvicorn) va arq worker — bitta dyno'da ikki alohida OS
jarayoni (Heroku Eco: ikkinchi dyno soatlarini tejash).

Bitta event loop'da emas: yadro sinxron (skan worker'da thread'da ketadi), API esa
so'rovlarga javob berishda davom etishi kerak — jarayonlar ajratilgan.

Supervisor:
- ishga tushishdan oldin tekshiruvlar (sozlamalar, assert_passive_only, IP_HASH_KEY,
  VANTAGE) — qisqa muddatli alohida jarayonda (`python -m sergak_api.supervisor
  preflight`), shunda supervisor'ning o'zi yadro, pydantic va SQLAlchemy'ni yuklamaydi;
  o'tmasa jarayonlar umuman ishga tushirilmaydi; har bir jarayon o'z tekshiruvlarini
  ham bajaradi (API lifespan, worker startup);
- SIGTERM/SIGINT ikkala jarayonga yetkaziladi, ular to'xtashini `grace` soniya kutadi
  (Heroku SIGTERM'dan keyin 30 s beradi), keyin SIGKILL; chiqish kodi 0;
- biri kutilmaganda to'xtasa (istalgan kod bilan) — ikkinchisi ham to'xtatiladi va
  buyruq xato kodi bilan chiqadi (o'sha jarayonning kodi, 0 yoki signal bo'lsa — 1):
  Heroku dyno'ni qayta ishga tushiradi.
"""
from __future__ import annotations

import os
import signal
import subprocess
import sys
import time

GRACE_SECONDS = 25.0


def log(msg: str) -> None:
    print(f"serve-all: {msg}", file=sys.stderr, flush=True)


def default_commands(port: int) -> dict[str, list[str]]:
    py = sys.executable
    return {
        "web": [py, "-m", "uvicorn", "--factory", "sergak_api.app:create_app",
                "--host", "0.0.0.0", "--port", str(port),
                "--no-proxy-headers", "--no-server-header"],
        "worker": [py, "-m", "arq", "sergak_api.worker.WorkerSettings"],
    }


def preflight(settings) -> list[str]:
    """Ikkala jarayon talab qiladigan sozlamalar va passivlik; muammolar ro'yxati."""
    from sergak_api.passive import assert_passive
    problems = []
    try:
        assert_passive()
    except Exception as e:  # noqa: BLE001
        problems.append(f"passivlik tekshiruvi: {e}")
    if not settings.ip_hash_key:
        problems.append("SERGAK_API_IP_HASH_KEY berilmagan")
    if not settings.vantage.strip():
        problems.append("SERGAK_API_VANTAGE berilmagan")
    return problems


def _stop(procs: dict, grace: float) -> None:
    for name, p in procs.items():
        if p.poll() is None:
            log(f"{name} (pid {p.pid}) ga SIGTERM")
            p.send_signal(signal.SIGTERM)
    deadline = time.monotonic() + grace
    for name, p in procs.items():
        try:
            p.wait(timeout=max(0.0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            log(f"{name} {grace:.0f} s ichida to'xtamadi — SIGKILL")
            p.kill()
            p.wait()


def supervise(commands: dict[str, list[str]], *, grace: float = GRACE_SECONDS,
              poll: float = 0.2, popen=subprocess.Popen) -> int:
    """Jarayonlarni ishga tushiradi va kuzatadi; chiqish kodini qaytaradi."""
    stopping = {"signal": None}

    def on_signal(signum, _frame):
        stopping["signal"] = signum

    old = {s: signal.signal(s, on_signal) for s in (signal.SIGTERM, signal.SIGINT)}
    procs: dict = {}
    try:
        for name, cmd in commands.items():
            procs[name] = popen(cmd)
            log(f"{name} ishga tushdi (pid {procs[name].pid})")
        while True:
            if stopping["signal"] is not None:
                log(f"signal {signal.Signals(stopping['signal']).name}: to'xtatilmoqda")
                _stop(procs, grace)
                return 0
            for name, p in procs.items():
                code = p.poll()
                if code is not None:
                    log(f"{name} kutilmaganda to'xtadi (kod {code}) — qolganlari to'xtatiladi")
                    _stop(procs, grace)
                    return code if code > 0 else 1
            time.sleep(poll)
    finally:
        for p in procs.values():          # istisno bo'lsa ham yetim jarayon qolmasin
            if p.poll() is None:
                p.kill()
                p.wait()
        for s, h in old.items():
            signal.signal(s, h)


def preflight_main() -> int:
    """`python -m sergak_api.supervisor preflight`: sozlamalarni o'qiydi va tekshiradi."""
    try:
        from sergak_api.config import get_settings
        settings = get_settings()
    except Exception as e:  # noqa: BLE001  noto'g'ri sozlama (masalan, CORS_ORIGINS='*')
        log(f"XATO: sozlamalar: {e}")
        return 1
    problems = preflight(settings)
    for p in problems:
        log(f"XATO: {p}")
    if not problems:
        log(f"tekshiruvlar o'tdi (worker_max_jobs {settings.worker_max_jobs})")
    return 1 if problems else 0


def serve_all(run=subprocess.run) -> int:
    if run([sys.executable, "-m", "sergak_api.supervisor", "preflight"]).returncode != 0:
        log("ishga tushishdan oldingi tekshiruvlar o'tmadi — jarayonlar ishga tushirilmaydi")
        return 1
    port = int(os.environ.get("PORT", "8000"))
    log(f"port {port}")
    return supervise(default_commands(port))


if __name__ == "__main__":
    if sys.argv[1:] != ["preflight"]:
        sys.exit("foydalanish: python -m sergak_api.supervisor preflight")
    sys.exit(preflight_main())
