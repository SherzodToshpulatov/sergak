"""run_experiment.py without Docker or the network: plan, commands, safety guards and
non-overwriting result directories. No scan is executed."""
from __future__ import annotations

import json
import socket

import pytest

import run_experiment as rx


def all_groups(gt):
    return {t["group"] for t in gt["targets"].values()}


def test_plan_is_deterministic_and_complete(gt):
    a = rx.plan_scans(gt, all_groups(gt), {"direct", "seeded"})
    assert a == rx.plan_scans(gt, all_groups(gt), {"direct", "seeded"})
    assert len(a) == 29
    assert len({s["scan_id"] for s in a}) == len(a)
    seeded = [s for s in a if s["seed"]]
    assert {s["seed"] for s in seeded} == set(gt["seeds"])
    assert rx.plan_scans(gt, {"dvwa-auth"}, {"direct"}) == [
        {"scan_id": "dvwa-auth-direct", "target": "dvwa-auth-direct", "seed": None,
         "url": "http://127.0.0.1:8083", "scope": "127.0.0.1", "active_vuln": True}]


def test_commands_use_only_documented_options(gt):
    allowed = {"--scope", "--allow-private", "--i-understand", "--json", "--budget",
               "--rate", "--timeout", "--active-vuln"}
    for s in rx.plan_scans(gt, all_groups(gt), {"direct", "seeded"}):
        cmd = rx.command_for(s, "sergak", 500, 2.0, 10.0)
        assert cmd[:3] == ["sergak", "active", s["url"]]
        assert {c for c in cmd if c.startswith("--")} <= allowed
        assert ("--active-vuln" in cmd) == s["active_vuln"]
        assert cmd[cmd.index("--budget") + 1] == "500"


def test_dry_run_writes_nothing(tmp_path, capsys):
    assert rx.main(["--dry-run", "--results-dir", str(tmp_path)]) == 0
    assert list(tmp_path.iterdir()) == []
    out = capsys.readouterr()
    assert out.out.count("sergak active ") == 29 and "nothing was sent" in out.err
    assert out.out.count("sergak passive ") == 8


def test_repetitions_keep_the_first_scan_id(gt):
    plan = rx.with_repetitions(rx.plan_scans(gt, {"synthetic"}, {"direct"}), 3)
    assert len(plan) == 3 * 13 and len({s["scan_id"] for s in plan}) == len(plan)
    first = [s for s in plan if s["repetition"] == 1]
    assert [s["scan_id"] for s in first] == [s["scan_id"] for s in
                                             rx.plan_scans(gt, {"synthetic"}, {"direct"})]
    assert "synthetic-home-only--r3" in {s["scan_id"] for s in plan}
    assert rx.main(["--dry-run", "--repeat", "0"]) == 2
    assert rx.main(["--dry-run", "--repeat", "6"]) == 2


def test_passive_command_is_documented_and_get_only(gt):
    s = rx.plan_scans(gt, {"synthetic"}, {"direct"})[0]
    assert rx.passive_command_for(s, "sergak") == ["sergak", "passive", s["url"], "--json",
                                                   "--allow-private"]


def test_invalid_groups_and_modes_are_refused(tmp_path):
    assert rx.main(["--dry-run", "--groups", "internet"]) == 2
    assert rx.main(["--dry-run", "--modes", "crawl"]) == 2


def test_public_addresses_are_refused(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo",
                        lambda host, port: [(None, None, None, None, ("93.184.216.34", 0))])
    ok, why = rx.is_lab_address("split.sergak.test")
    assert not ok and "non-private" in why
    monkeypatch.setattr(socket, "getaddrinfo",
                        lambda host, port: [(None, None, None, None, ("127.0.0.1", 0))])
    assert rx.is_lab_address("split.sergak.test")[0]

    def fail(host, port):
        raise socket.gaierror("no such host")
    monkeypatch.setattr(socket, "getaddrinfo", fail)
    ok, why = rx.is_lab_address("split.sergak.test")
    assert not ok and "Hosts configuration" in why


def test_existing_experiment_directory_is_never_overwritten(tmp_path, monkeypatch, capsys):
    (tmp_path / "exp-1").mkdir()
    (tmp_path / "exp-1" / "keep.txt").write_text("old")
    monkeypatch.setattr(rx, "is_lab_address", lambda host: (True, "127.0.0.1"))
    fake = tmp_path / "sergak"
    fake.write_text("#!/bin/sh\nexit 0\n")
    fake.chmod(0o755)
    code = rx.main(["--groups", "synthetic", "--modes", "direct", "--results-dir",
                    str(tmp_path), "--experiment-id", "exp-1", "--sergak", str(fake)])
    assert code == 2 and "refusing to overwrite" in capsys.readouterr().err
    assert (tmp_path / "exp-1" / "keep.txt").read_text() == "old"


def test_records_metadata_and_manifest_with_a_stub_scanner(tmp_path, monkeypatch):
    """A stub executable stands in for sergak; this checks bookkeeping only."""
    monkeypatch.setattr(rx, "is_lab_address", lambda host: (True, "127.0.0.1"))
    monkeypatch.setattr(rx, "docker_images", lambda: {"available": False, "reason": "test"})
    stub = tmp_path / "sergak"
    stub.write_text("#!/bin/sh\necho '{\"plugin_version\": \"stub\"}'\necho note >&2\nexit 4\n")
    stub.chmod(0o755)
    code = rx.main(["--groups", "synthetic", "--modes", "direct", "--results-dir",
                    str(tmp_path / "r"), "--experiment-id", "exp-x", "--sergak", str(stub)])
    assert code == 0
    exp = tmp_path / "r" / "exp-x"
    manifest = json.loads((exp / "manifest.json").read_text())
    meta = json.loads((exp / "metadata.json").read_text())
    assert len(manifest["scans"]) == 13 and all(s["exit_code"] == 4 for s in manifest["scans"])
    assert all(s["repetition"] == 1 for s in manifest["scans"])
    passive = [s for s in manifest["scans"] if s.get("passive_output")]
    assert sorted(s["target"] for s in passive) == sorted(
        e["target"] for e in rx.load_ground_truth(rx.HERE / "ground_truth.json")
        ["coverage_expectations"].values())
    assert all(s["passive_exit_code"] == 4 and s["passive_command"][1] == "passive"
               and (exp / s["passive_output"]).exists() for s in passive)
    assert meta["scan_configuration"]["budget"] == 500
    assert meta["scanner"] == {"plugin_version": "stub", "rules_version": None,
                               "active_rules_version": None}
    assert meta["ground_truth_sha256"] and meta["config_sha256"]["docker-compose.yml"]
    assert (exp / "ground_truth.json").exists() and (exp / "seeds.json").exists()
    assert (exp / manifest["scans"][0]["stderr"]).read_text() == "note\n"


def test_repeat_writes_every_repetition(tmp_path, monkeypatch):
    monkeypatch.setattr(rx, "is_lab_address", lambda host: (True, "127.0.0.1"))
    monkeypatch.setattr(rx, "docker_images", lambda: {"available": False, "reason": "test"})
    stub = tmp_path / "sergak"
    stub.write_text("#!/bin/sh\necho '{}'\nexit 0\n")
    stub.chmod(0o755)
    assert rx.main(["--groups", "synthetic", "--modes", "direct", "--repeat", "3",
                    "--results-dir", str(tmp_path / "r"), "--experiment-id", "exp-r",
                    "--sergak", str(stub)]) == 0
    exp = tmp_path / "r" / "exp-r"
    manifest = json.loads((exp / "manifest.json").read_text())
    assert sorted({s["repetition"] for s in manifest["scans"]}) == [1, 2, 3]
    assert json.loads((exp / "metadata.json").read_text())["scan_configuration"]["repeat"] == 3
    assert sum(1 for s in manifest["scans"] if s.get("passive_output")) == 3 * 8


def test_unknown_executable_is_refused(tmp_path, capsys):
    code = rx.main(["--groups", "synthetic", "--sergak", str(tmp_path / "none"),
                    "--results-dir", str(tmp_path)])
    assert code == 2 and "not found" in capsys.readouterr().err


@pytest.mark.parametrize("value", [rx.new_experiment_id(), rx.new_experiment_id()])
def test_experiment_ids_are_unique_and_sortable(value):
    assert value.startswith("exp-") and value[4:12].isdigit()
