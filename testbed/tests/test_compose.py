"""Structural validation of testbed/docker-compose.yml without Docker.

This does NOT start containers and does not replace `docker compose config` (run in
CI) or a live run on the Docker PC. Needs PyYAML; skipped without it unless
TESTBED_REQUIRE_YAML is set."""
from __future__ import annotations

import re

import pytest

from conftest import TESTBED, require_or_skip

yaml = require_or_skip("yaml", "TESTBED_REQUIRE_YAML")

BIND = "${TESTBED_BIND:-127.0.0.1}"


@pytest.fixture(scope="module")
def compose():
    return yaml.safe_load((TESTBED / "docker-compose.yml").read_text(encoding="utf-8"))


def services(compose):
    return compose["services"]


def published(svc) -> dict:
    """host port -> container port for 'BIND:host:container' entries."""
    out = {}
    for p in svc.get("ports", []):
        assert isinstance(p, str) and p.startswith(BIND + ":"), p
        host, container = p[len(BIND) + 1:].split(":")
        out[int(host)] = int(container)
    return out


def test_expected_services_and_profiles(compose):
    expected = {"juice-shop": "juice-shop", "seed-juice-shop": "juice-shop",
                "dvwa-db": "dvwa-noauth", "dvwa-noauth": "dvwa-noauth",
                "seed-dvwa-noauth": "dvwa-noauth", "dvwa-auth": "dvwa-auth",
                "seed-dvwa-auth": "dvwa-auth", "synthetic": "synthetic"}
    assert set(services(compose)) == set(expected)
    for name, profile in expected.items():
        assert set(services(compose)[name]["profiles"]) == {profile, "all"}, name


def test_every_image_is_pinned_by_digest(compose):
    for name, svc in services(compose).items():
        image = svc["image"]
        assert re.fullmatch(r"[\w./-]+:[\w.-]+@sha256:[0-9a-f]{64}", image), (name, image)


def test_images_match_the_ground_truth(compose, gt):
    declared = {a["image"] for a in gt["applications"].values()}
    for name in ("juice-shop", "dvwa-noauth", "dvwa-auth"):
        assert services(compose)[name]["image"] in declared


def test_ports_bind_to_loopback_by_default(compose):
    text = (TESTBED / "docker-compose.yml").read_text(encoding="utf-8")
    for line in re.findall(r'^\s*- "([^"]*:\d+:\d+)"', text, re.M):
        assert line.startswith(BIND + ":"), line
    for svc in services(compose).values():
        published(svc)
    assert "ports" not in services(compose)["dvwa-db"]
    assert compose["networks"]["dvwa-backend"]["internal"] is True


def test_ground_truth_origins_and_seeds_are_published(compose, gt):
    by_service = {n: published(s) for n, s in services(compose).items()}
    for t in gt["targets"].values():
        svc = t["compose_service"]
        if t["mode"] == "direct":
            port = int(t["origin"].rsplit(":", 1)[1])
            assert port in by_service[svc], (t["id"], svc)
        else:
            for s in gt["seeds"].values():
                if s["target"] == t["id"]:
                    assert by_service[svc].get(s["port"]) == s["port"], s["id"]
    all_ports = [p for m in by_service.values() for p in m]
    assert len(all_ports) == len(set(all_ports))


def test_no_privileged_settings(compose):
    for name, svc in services(compose).items():
        assert not svc.get("privileged"), name
        assert svc.get("network_mode") != "host", name
        assert "no-new-privileges:true" in svc.get("security_opt", []), name
        for v in svc.get("volumes", []):
            assert "docker.sock" not in str(v), name


def test_nginx_services_are_read_only_and_unprivileged(compose):
    for name in ("seed-juice-shop", "seed-dvwa-noauth", "seed-dvwa-auth", "synthetic"):
        svc = services(compose)[name]
        assert svc["read_only"] is True and svc["cap_drop"] == ["ALL"]
        assert svc["user"] == "101:101" and "/tmp" in svc["tmpfs"]
        for v in svc["volumes"]:
            assert v.endswith(":ro"), (name, v)


def test_mounted_files_exist(compose):
    for name, svc in services(compose).items():
        for v in svc.get("volumes", []):
            src = v.split(":", 1)[0]
            if src.startswith("./"):
                assert (TESTBED / src[2:]).exists(), (name, src)


def test_seed_services_use_their_generated_configuration(compose, gt):
    for t in gt["targets"].values():
        if t["mode"] != "seeded":
            continue
        vols = services(compose)[t["compose_service"]]["volumes"]
        assert f"./nginx/generated/{t['compose_service']}.conf:/etc/nginx/sites/seed.conf:ro" \
            in vols
        upstream = t["seed_upstream"].split("//")[1].split(":")[0]
        assert upstream in services(compose), upstream


def test_dvwa_configuration_uses_verified_variables_only(compose):
    env = services(compose)["dvwa-noauth"]["environment"]
    # Variables read by config/config.inc.php.dist at DVWA 502ac15.
    assert set(env) <= {"DISABLE_AUTHENTICATION", "DEFAULT_SECURITY_LEVEL", "DB_SERVER",
                        "DB_DATABASE", "DB_USER", "DB_PASSWORD", "DB_PORT", "DBMS"}
    assert env["DISABLE_AUTHENTICATION"] == "true" and env["DEFAULT_SECURITY_LEVEL"] == "low"
    assert "environment" not in services(compose)["dvwa-auth"]


def test_credentials_come_from_the_environment_file(compose):
    text = (TESTBED / "docker-compose.yml").read_text(encoding="utf-8")
    required = set(re.findall(r"\$\{(\w+):\?", text))
    assert required == {"DVWA_DB_PASSWORD", "DVWA_DB_ROOT_PASSWORD"}
    example = (TESTBED / ".env.example").read_text(encoding="utf-8")
    for var in required:
        assert re.search(rf"^{var}=", example, re.M)
    assert ".env" in (TESTBED / ".gitignore").read_text(encoding="utf-8").splitlines()
