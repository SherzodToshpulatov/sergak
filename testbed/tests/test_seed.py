"""Seed generator: committed files are current, deterministic, one seed per port, and
the seed page is parsed by the plugin's own link extractor exactly as intended."""
from __future__ import annotations

import json
import re

import pytest

import seed as seedgen
from conftest import TESTBED, require_or_skip


def test_committed_generated_files_are_current():
    assert seedgen.main(["--check"]) == 0


def test_generation_is_deterministic(gt):
    assert seedgen.generate(gt) == seedgen.generate(gt)


def test_one_server_block_per_seed_and_no_detection_logic(gt):
    files = seedgen.generate(gt)
    for target_id, t in gt["targets"].items():
        if t["mode"] != "seeded":
            continue
        conf = files[f"nginx/generated/{t['compose_service']}.conf"]
        seeds = [s for s in gt["seeds"].values() if s["target"] == target_id]
        assert conf.count("server {") == len(seeds)
        assert sorted(int(p) for p in re.findall(r"listen (\d+);", conf)) == \
            sorted(s["port"] for s in seeds)
        assert conf.count(f"proxy_pass {t['seed_upstream']};") == len(seeds)
        # The proxy must not rewrite requests or redirects, nor add response headers.
        for forbidden in ("rewrite ", "sub_filter", "add_header", "proxy_set_body",
                          "proxy_hide_header", "error_page"):
            assert forbidden not in conf
        assert "proxy_redirect off;" in conf


def test_seed_manifest_lists_exactly_the_supplied_seeds(gt):
    manifest = json.loads((TESTBED / "seeds" / "seeds.json").read_text(encoding="utf-8"))
    assert manifest["schema"] == seedgen.SEEDS_SCHEMA
    ports = [s["port"] for s in manifest["seeds"]]
    assert ports == sorted(ports) and len(set(ports)) == len(ports)
    assert {s["id"] for s in manifest["seeds"]} == set(gt["seeds"])
    for s in manifest["seeds"]:
        assert s["scan_url"] == f"http://127.0.0.1:{s['port']}"


def test_seed_page_contains_exactly_one_link(gt):
    for s in gt["seeds"].values():
        page = seedgen.seed_page(s)
        assert page.count("<a ") == 1
        for c in seedgen.FORBIDDEN_IN_NGINX_STRING:
            assert c not in page


def test_unsafe_seed_url_is_rejected(gt):
    bad = dict(gt)
    bad["seeds"] = {**gt["seeds"]}
    key = "seed-dvwa-noauth-sqli"
    bad["seeds"][key] = {**gt["seeds"][key], "url": "/vulnerabilities/sqli/?id=$x"}
    with pytest.raises(seedgen.InputError, match="cannot be embedded"):
        seedgen.render_nginx(bad, "dvwa-noauth-seeded")


def test_plugin_link_extractor_reads_the_seed_unchanged(gt):
    require_or_skip("sergak_active", "TESTBED_REQUIRE_PLUGIN")
    from sergak_active.links import extract_parametrized
    for s in gt["seeds"].values():
        home = s["origin"] + "/"
        urls = extract_parametrized(seedgen.seed_page(s).encode(), home, lambda h: True)
        assert urls == [s["origin"] + s["url"]], s["id"]
