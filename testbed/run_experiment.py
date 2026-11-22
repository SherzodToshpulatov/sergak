#!/usr/bin/env python3
"""Runs the live testbed scans on the Docker PC and records everything needed to
reproduce and evaluate them. Standard library only.

    python testbed/run_experiment.py --dry-run                 # print the plan only
    python testbed/run_experiment.py                           # all groups, both modes
    python testbed/run_experiment.py --groups dvwa-noauth --modes seeded
    python testbed/run_experiment.py --evaluate                # evaluate afterwards

The script only calls the existing `sergak active` CLI with its documented options
(--scope, --allow-private, --i-understand, --budget, --rate, --timeout, --json and,
where the ground truth asks for it, --active-vuln). It never changes scanner
behaviour, never logs in, and refuses any target whose host does not resolve to a
loopback or private address. Running it is the operator's consent for the local
laboratory targets defined in testbed/ground_truth.json and nothing else.

A new directory testbed/results/<experiment-id>/ is created per run; an existing
directory is never overwritten.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import ipaddress
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from evaluate import (MANIFEST_SCHEMA, InputError, load_ground_truth,  # noqa: E402
                      scan_origin)

RECOMMENDED_BUDGET = 500
CONFIG_FILES = ("docker-compose.yml", "ground_truth.json", "nginx/nginx.conf",
                "nginx/synthetic.conf", "nginx/snippets/security-headers-always.conf",
                "nginx/snippets/security-headers-success-only.conf",
                "nginx/generated/seed-juice-shop.conf",
                "nginx/generated/seed-dvwa-noauth.conf",
                "nginx/generated/seed-dvwa-auth.conf", "seeds/seeds.json")


def utc_now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")


def new_experiment_id() -> str:
    stamp = _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"exp-{stamp}-{secrets.token_hex(3)}"


def plan_scans(gt, groups, modes) -> list:
    """Deterministic scan plan: (scan_id, target_id, seed_id, url, scope, active_vuln)."""
    out = []
    for tid in sorted(gt["targets"]):
        t = gt["targets"][tid]
        if t["group"] not in groups or t["mode"] not in modes:
            continue
        if t["mode"] == "direct":
            out.append({"scan_id": tid, "target": tid, "seed": None,
                        "url": scan_origin(gt, tid), "scope": t["scope"],
                        "active_vuln": t["active_vuln"]})
        else:
            for sid in sorted(s for s, v in gt["seeds"].items() if v["target"] == tid):
                out.append({"scan_id": f"{tid}--{sid}", "target": tid, "seed": sid,
                            "url": scan_origin(gt, tid, sid), "scope": t["scope"],
                            "active_vuln": t["active_vuln"]})
    return out


def command_for(scan, sergak, budget, rate, timeout) -> list:
    cmd = [sergak, "active", scan["url"], "--scope", scan["scope"], "--allow-private",
           "--i-understand", "--json", "--budget", str(budget), "--rate", str(rate),
           "--timeout", str(timeout)]
    if scan["active_vuln"]:
        cmd.append("--active-vuln")
    return cmd


def is_lab_address(host) -> tuple[bool, str]:
    """True only if every address of `host` is loopback or private (RFC 1918/4193)."""
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as e:
        return False, f"{host} does not resolve ({e}); see README 'Hosts configuration'"
    addrs = sorted({i[4][0] for i in infos})
    for a in addrs:
        ip = ipaddress.ip_address(a.split("%")[0])
        if not (ip.is_loopback or ip.is_private):
            return False, f"{host} resolves to non-private address {a}: refusing"
    return True, ", ".join(addrs)


def file_hashes() -> dict:
    out = {}
    for rel in CONFIG_FILES:
        p = HERE / rel
        out[rel] = hashlib.sha256(p.read_bytes()).hexdigest() if p.exists() else None
    return out


def docker_images() -> dict:
    """Image IDs and repo digests of the running services, if docker is available."""
    if shutil.which("docker") is None:
        return {"available": False, "reason": "docker not found"}
    try:
        res = subprocess.run(["docker", "compose", "-f", str(HERE / "docker-compose.yml"),
                              "--profile", "all", "ps", "--format", "json"],
                             capture_output=True, text=True, timeout=60, check=False)
    except (OSError, subprocess.SubprocessError) as e:
        return {"available": False, "reason": str(e)}
    services = []
    for line in res.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        for entry in item if isinstance(item, list) else [item]:
            services.append({k: entry.get(k) for k in ("Service", "Image", "State", "Health")})
    return {"available": True, "exit_code": res.returncode,
            "services": sorted(services, key=lambda s: str(s.get("Service")))}


def write_json(path: Path, doc) -> None:
    path.write_text(json.dumps(doc, indent=2, ensure_ascii=False, sort_keys=True) + "\n",
                    encoding="utf-8")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Run the Sergak testbed scans (Docker PC).")
    ap.add_argument("--groups", default="juice-shop,dvwa-noauth,dvwa-auth,synthetic",
                    help="comma-separated target groups (compose profiles)")
    ap.add_argument("--modes", default="direct,seeded", help="direct, seeded or both")
    ap.add_argument("--budget", type=int, default=RECOMMENDED_BUDGET,
                    help=f"request budget per scan (recommended {RECOMMENDED_BUDGET}; "
                         f"the scanner maximum is 500)")
    ap.add_argument("--rate", type=float, default=2.0, help="requests/s (scanner max 5)")
    ap.add_argument("--timeout", type=float, default=10.0, help="per-request timeout, s")
    ap.add_argument("--sergak", default="sergak", help="path to the sergak executable")
    ap.add_argument("--results-dir", type=Path, default=HERE / "results")
    ap.add_argument("--experiment-id", default=None)
    ap.add_argument("--dry-run", action="store_true", help="print the plan, write nothing")
    ap.add_argument("--evaluate", action="store_true", help="run evaluate.py afterwards")
    args = ap.parse_args(argv)

    try:
        gt = load_ground_truth(HERE / "ground_truth.json")
    except InputError as e:
        print(f"run_experiment.py: {e}", file=sys.stderr)
        return 2
    groups = {g.strip() for g in args.groups.split(",") if g.strip()}
    modes = {m.strip() for m in args.modes.split(",") if m.strip()}
    known_groups = {t["group"] for t in gt["targets"].values()}
    if not groups <= known_groups or not modes <= {"direct", "seeded"}:
        print(f"run_experiment.py: groups must be from {sorted(known_groups)}, modes from "
              f"['direct', 'seeded']", file=sys.stderr)
        return 2
    plan = plan_scans(gt, groups, modes)
    commands = {s["scan_id"]: command_for(s, args.sergak, args.budget, args.rate,
                                          args.timeout) for s in plan}
    if args.dry_run:
        for s in plan:
            print(" ".join(commands[s["scan_id"]]))
        print(f"# {len(plan)} scans; nothing was sent or written (dry run)", file=sys.stderr)
        return 0

    if shutil.which(args.sergak) is None and not Path(args.sergak).exists():
        print(f"run_experiment.py: sergak executable {args.sergak!r} not found",
              file=sys.stderr)
        return 2
    for host in sorted({urlsplit(s["url"]).hostname for s in plan}):
        ok, info = is_lab_address(host)
        if not ok:
            print(f"run_experiment.py: {info}", file=sys.stderr)
            return 2

    exp_id = args.experiment_id or new_experiment_id()
    exp_dir = args.results_dir / exp_id
    try:
        args.results_dir.mkdir(parents=True, exist_ok=True)
        exp_dir.mkdir(exist_ok=False)               # an existing experiment is never reused
        (exp_dir / "scans").mkdir()
    except FileExistsError:
        print(f"run_experiment.py: {exp_dir} already exists; refusing to overwrite",
              file=sys.stderr)
        return 2
    shutil.copyfile(HERE / "ground_truth.json", exp_dir / "ground_truth.json")
    shutil.copyfile(HERE / "seeds" / "seeds.json", exp_dir / "seeds.json")
    metadata = {
        "experiment_id": exp_id,
        "created_at": utc_now(),
        "testbed_version": gt["testbed_version"],
        "ground_truth_sha256": gt["_sha256"],
        "config_sha256": file_hashes(),
        "images_declared": {a["id"]: a["image"] for a in gt["applications"].values()},
        "images_running": docker_images(),
        "scan_configuration": {"budget": args.budget, "rate": args.rate,
                               "timeout": args.timeout, "groups": sorted(groups),
                               "modes": sorted(modes)},
        "dvwa_modes": sorted({"auth-disabled" if g == "dvwa-noauth" else "auth-required"
                              for g in groups if g.startswith("dvwa-")}),
        "host": {"python": sys.version.split()[0], "platform": sys.platform},
        "scanner": None,
        "finished_at": None,
        "warnings": [],
    }
    write_json(exp_dir / "metadata.json", metadata)
    manifest = {"schema": MANIFEST_SCHEMA, "experiment_id": exp_id,
                "created_at": metadata["created_at"],
                "testbed_version": gt["testbed_version"], "scans": []}

    for s in plan:
        out_rel = f"scans/{s['scan_id']}.json"
        err_rel = f"scans/{s['scan_id']}.stderr.txt"
        started = utc_now()
        print(f"[{started}] {s['scan_id']}: {' '.join(commands[s['scan_id']])}",
              file=sys.stderr)
        try:
            with open(exp_dir / out_rel, "wb") as out, open(exp_dir / err_rel, "wb") as err:
                res = subprocess.run(commands[s["scan_id"]], stdout=out, stderr=err,
                                     stdin=subprocess.DEVNULL, check=False,
                                     env={**os.environ, "PYTHONIOENCODING": "utf-8"})
            code = res.returncode
        except OSError as e:
            code = None
            metadata["warnings"].append(f"{s['scan_id']}: could not start sergak: {e}")
        record = {"scan_id": s["scan_id"], "target": s["target"], "seed": s["seed"],
                  "url": s["url"], "scope": s["scope"], "command": commands[s["scan_id"]],
                  "output": out_rel, "stderr": err_rel, "exit_code": code,
                  "started_at": started, "finished_at": utc_now()}
        manifest["scans"].append(record)
        write_json(exp_dir / "manifest.json", manifest)
        if metadata["scanner"] is None:
            try:
                doc = json.loads((exp_dir / out_rel).read_text(encoding="utf-8"))
                metadata["scanner"] = {k: doc.get(k) for k in (
                    "plugin_version", "rules_version", "active_rules_version")}
            except (OSError, json.JSONDecodeError):
                pass
    metadata["finished_at"] = utc_now()
    write_json(exp_dir / "metadata.json", metadata)
    print(f"experiment written to {exp_dir}", file=sys.stderr)
    if args.evaluate:
        from evaluate import main as evaluate_main
        return evaluate_main([str(exp_dir)])
    return 0


if __name__ == "__main__":
    sys.exit(main())
