#!/usr/bin/env python3
"""Independent evaluator for the Sergak active-scanner testbed.

The evaluator compares saved `sergak active --json` documents with the testbed
ground truth (testbed/ground_truth.json). It never runs or modifies the scanner
(decision AD-19: the scanner does not evaluate itself) and never contacts the
network. Given the same inputs it produces byte-identical output.

Usage:
    python testbed/evaluate.py testbed/results/<experiment-id>
    python testbed/evaluate.py <experiment-dir> --ground-truth path --force

Inputs:
    <experiment-dir>/manifest.json   written by testbed/run_experiment.py
    <experiment-dir>/<scan output>   one `sergak active --json` document per scan

Outputs (refuses to overwrite unless --force):
    <experiment-dir>/evaluation.json  machine-readable result
    <experiment-dir>/summary.md       readable summary for research notes

Scanner output contract. The field names used here were taken from
sergak-active 0.11.0 (active-rules-v5): sergak_active/cli.py::render_json,
::a2_findings_json, sergak_active/survey.py (ParamProbe, SqliProbe, RedirectProbe,
TraversalProbe, CmdInjProbe, Page) and sergak_active/transport.py (journal entries,
outcome values). testbed/tests/test_scanner_contract.py checks these constants
against the installed plugin.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import posixpath
import re
import sys
import unicodedata
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

EVALUATOR_VERSION = "1.1.0"
GROUND_TRUTH_SCHEMA = "sergak-testbed-ground-truth/1"
MANIFEST_SCHEMA = "sergak-testbed-experiment/1"
EVALUATION_SCHEMA = "sergak-testbed-evaluation/2"

# --- outcome vocabulary -------------------------------------------------------------
DISCOVERED_AND_DETECTED = "DISCOVERED_AND_DETECTED"
DISCOVERED_BUT_NOT_DETECTED = "DISCOVERED_BUT_NOT_DETECTED"
NOT_DISCOVERED = "NOT_DISCOVERED"
NOT_ACCESSIBLE = "NOT_ACCESSIBLE"
NOT_TESTED = "NOT_TESTED"
INCONCLUSIVE = "INCONCLUSIVE"
ERROR = "ERROR"
POSITIVE_OUTCOMES = (DISCOVERED_AND_DETECTED, DISCOVERED_BUT_NOT_DETECTED, NOT_DISCOVERED,
                     NOT_ACCESSIBLE, NOT_TESTED, INCONCLUSIVE, ERROR)
# Outcomes of explicitly declared negative units.
TRUE_NEGATIVE = "TRUE_NEGATIVE"
FALSE_POSITIVE = "FALSE_POSITIVE"
NEGATIVE_OUTCOMES = (TRUE_NEGATIVE, FALSE_POSITIVE, NOT_TESTED, INCONCLUSIVE, ERROR)
# Findings that match no ground-truth unit.
UNLISTED_FINDING = "UNLISTED_FINDING"
KNOWN_EXCLUDED_FINDING = "KNOWN_EXCLUDED_FINDING"
# Evaluation-incomplete outcomes: never counted as clean, never in a recall denominator.
INCOMPLETE_OUTCOMES = (NOT_TESTED, INCONCLUSIVE, ERROR)

# --- scanner output contract (sergak-active 0.11.0) --------------------------------
A2_CHECKS = ("a2_1_reflected_xss", "a2_2_sql_injection", "a2_3_open_redirect",
             "a2_4_path_traversal", "a2_5_command_injection")
STAGE_BY_CHECK = {"a2_1_reflected_xss": "params", "a2_2_sql_injection": "sqli",
                  "a2_3_open_redirect": "redirects", "a2_4_path_traversal": "traversal",
                  "a2_5_command_injection": "cmdinj"}
CWE_BY_CHECK = {"a2_1_reflected_xss": "CWE-79", "a2_2_sql_injection": "CWE-89",
                "a2_3_open_redirect": "CWE-601", "a2_4_path_traversal": "CWE-22",
                "a2_5_command_injection": "CWE-78"}
HIT_LIST_BY_CHECK = {"a2_1_reflected_xss": "reflections", "a2_2_sql_injection": "injections",
                     "a2_3_open_redirect": "redirects", "a2_4_path_traversal": "traversals",
                     "a2_5_command_injection": "commands"}
# survey.py::MAX_PARAM_PROBES and MAX_*_PARAMS: probes per stage.
STAGE_CAPS = {"params": 30, "sqli": 5, "redirects": 5, "traversal": 5, "cmdinj": 5}
DISCOVERY_STAGE = "params"        # A2.1 probes every parameter of every extracted URL
# links.py::MAX_PARAM_URLS: extract_parametrized returns at most this many URLs. The scan
# output does not say whether more existed, so reaching it means "possibly truncated".
MAX_PARAM_URLS = 10
A0_A1_CHECKS = ("a0_1_header_consistency", "a0_2_inner_page_headers",
                "a0_3_error_page_headers", "a0_4_deep_https_redirect",
                "a0_5_cookie_consistency", "a1_1_http_methods", "a1_2_cors",
                "a1_3_exposed_files", "a1_4_directory_listing", "a1_5_verbose_errors")
DEFECT_STATUSES = ("misconfigured", "missing")
CLEAN_STATUSES = ("ok", "not_applicable")
UNMEASURED_STATUS = "not_measured"
# transport.py outcome values.
SUCCESS_OUTCOME = "response"
RETRY_OUTCOME = "throttled"       # also logged for a 429/503 that was retried successfully
BUDGET_OUTCOMES = frozenset({"budget_exhausted"})
HALT_OUTCOMES = frozenset({"stopped", "interrupted", "throttled", "blocked"})
NETWORK_ERROR_OUTCOMES = frozenset({"timeout", "error", "tls_error"})
REQUIRED_SCAN_KEYS = ("plugin_version", "rules_version", "active_rules_version", "target",
                      "complete", "stop_reason", "survey", "findings", "a1_findings",
                      "a2_findings", "active")
EXIT_REFUSED, EXIT_NO_RESULT = 2, 3

CONFIDENCE_RANK = {"low": 1, "medium": 2, "high": 3}
THRESHOLDS = (("high", 3), ("high+medium", 2), ("any", 1))
MODES = ("direct", "seeded")
UNRESERVED = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
CWE_RE = re.compile(r"^CWE-[1-9][0-9]*$")
INACCESSIBLE_STATUSES = frozenset({401, 403})


class InputError(ValueError):
    """Malformed ground truth, manifest or command-line input."""


# --- normalisation -----------------------------------------------------------------

def normalize_method(method) -> str:
    if not isinstance(method, str) or not method.strip():
        raise InputError(f"HTTP method must be a non-empty string: {method!r}")
    return method.strip().upper()


def normalize_parameter(name) -> str:
    """Parameter names stay case-sensitive (PHP and Express treat them so); only the
    Unicode form is normalised."""
    if not isinstance(name, str) or not name:
        raise InputError(f"parameter must be a non-empty string: {name!r}")
    return unicodedata.normalize("NFC", name)


def normalize_cwe(cwe) -> str:
    if isinstance(cwe, int) and not isinstance(cwe, bool):
        cwe = f"CWE-{cwe}"
    if not isinstance(cwe, str):
        raise InputError(f"CWE must be 'CWE-<n>': {cwe!r}")
    value = cwe.strip().upper()
    if value.isdigit():
        value = f"CWE-{int(value)}"
    if not CWE_RE.match(value):
        raise InputError(f"CWE must be 'CWE-<n>': {cwe!r}")
    return value


def _decode_unreserved(match) -> str:
    char = chr(int(match.group(1), 16))
    return char if char in UNRESERVED else "%" + match.group(1).upper()


def normalize_path(path) -> str:
    """URL path identity: empty -> '/', percent-encoded unreserved characters decoded,
    other escapes upper-cased, repeated slashes collapsed, dot segments removed. A
    trailing slash is significant and preserved. Case is preserved."""
    if not isinstance(path, str):
        raise InputError(f"endpoint must be a string: {path!r}")
    p = path or "/"
    if not p.startswith("/"):
        p = "/" + p
    p = re.sub(r"%([0-9A-Fa-f]{2})", _decode_unreserved, p)
    p = re.sub(r"/{2,}", "/", p)
    trailing = p.endswith("/") or p.endswith("/.") or p.endswith("/..")
    p = posixpath.normpath(p)
    if p.startswith("//"):
        p = "/" + p.lstrip("/")
    if trailing and p != "/":
        p += "/"
    return p


def endpoint_of(url: str) -> str:
    return normalize_path(urlsplit(url).path)


def origin_of(url: str) -> str:
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    default = {"http": 80, "https": 443}.get(parts.scheme.lower())
    port = parts.port
    netloc = host if port in (None, default) else f"{host}:{port}"
    return f"{parts.scheme.lower()}://{netloc}"


def confidence_rank(value) -> int:
    return CONFIDENCE_RANK.get(value, 0) if isinstance(value, str) else 0


# --- ground truth ------------------------------------------------------------------

def _require(obj, key, kind, where):
    if not isinstance(obj, dict) or key not in obj:
        raise InputError(f"{where}: missing field {key!r}")
    value = obj[key]
    if kind is not None and not isinstance(value, kind):
        raise InputError(f"{where}.{key}: expected {getattr(kind, '__name__', kind)}, "
                         f"got {type(value).__name__}")
    return value


def _unique(items, where):
    ids = [i["id"] for i in items]
    dup = sorted({x for x in ids if ids.count(x) > 1})
    if dup:
        raise InputError(f"{where}: duplicate ids {dup}")


def load_ground_truth(path) -> dict:
    try:
        raw = Path(path).read_text(encoding="utf-8")
    except OSError as e:
        raise InputError(f"cannot read ground truth {path}: {e}") from e
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as e:
        raise InputError(f"ground truth is not valid JSON: {e}") from e
    gt = parse_ground_truth(doc)
    gt["_sha256"] = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    return gt


def parse_ground_truth(doc) -> dict:
    """Validates the ground-truth document and returns a normalised copy."""
    if not isinstance(doc, dict):
        raise InputError("ground truth must be a JSON object")
    if doc.get("schema") != GROUND_TRUTH_SCHEMA:
        raise InputError(f"ground truth schema must be {GROUND_TRUTH_SCHEMA!r}, "
                         f"got {doc.get('schema')!r}")
    _require(doc, "testbed_version", str, "ground_truth")
    gt = {"schema": doc["schema"], "testbed_version": doc["testbed_version"]}

    apps = _require(doc, "applications", list, "ground_truth")
    for i, a in enumerate(apps):
        _require(a, "id", str, f"applications[{i}]")
        _require(a, "image", str, f"applications[{i}]")
        if a.get("login_path") is not None and not isinstance(a["login_path"], str):
            raise InputError(f"applications[{i}].login_path must be a string or null")
    _unique(apps, "applications")
    gt["applications"] = {a["id"]: dict(a) for a in apps}

    targets = _require(doc, "targets", list, "ground_truth")
    for i, t in enumerate(targets):
        where = f"targets[{i}]"
        for key in ("id", "application", "mode", "scope", "group"):
            _require(t, key, str, where)
        _require(t, "active_vuln", bool, where)
        if t["mode"] not in MODES:
            raise InputError(f"{where}.mode must be one of {MODES}: {t['mode']!r}")
        if t["application"] not in gt["applications"]:
            raise InputError(f"{where}.application {t['application']!r} is not defined")
        if t["mode"] == "direct":
            origin = _require(t, "origin", str, where)
            if origin_of(origin) != origin:
                raise InputError(f"{where}.origin must be a bare origin: {origin!r}")
    _unique(targets, "targets")
    gt["targets"] = {t["id"]: dict(t) for t in targets}

    cases = _require(doc, "cases", list, "ground_truth")
    norm_cases = {}
    for i, c in enumerate(cases):
        where = f"cases[{i}]"
        for key in ("id", "application", "method", "endpoint", "parameter", "category",
                    "cwe", "check", "accessibility"):
            _require(c, key, str, where)
        _require(c, "expected_discovery", dict, where)
        _require(c, "expected_detection", dict, where)
        if c["application"] not in gt["applications"]:
            raise InputError(f"{where}.application {c['application']!r} is not defined")
        if c["check"] not in A2_CHECKS:
            raise InputError(f"{where}.check must be one of {A2_CHECKS}: {c['check']!r}")
        if c["accessibility"] not in ("public", "authentication_required"):
            raise InputError(f"{where}.accessibility must be 'public' or "
                             f"'authentication_required': {c['accessibility']!r}")
        n = dict(c)
        n["method"] = normalize_method(c["method"])
        n["endpoint"] = normalize_path(c["endpoint"])
        n["parameter"] = normalize_parameter(c["parameter"])
        n["cwe"] = normalize_cwe(c["cwe"])
        norm_cases[c["id"]] = n
    _unique(cases, "cases")
    gt["cases"] = norm_cases

    equivalences = doc.get("cwe_equivalences", [])
    if not isinstance(equivalences, list):
        raise InputError("cwe_equivalences must be a list")
    gt["cwe_equivalences"] = []
    for i, e in enumerate(equivalences):
        where = f"cwe_equivalences[{i}]"
        _require(e, "id", str, where)
        _require(e, "rationale", str, where)
        scoped = _require(e, "cases", list, where)
        frm, to = normalize_cwe(_require(e, "from", str, where)), normalize_cwe(
            _require(e, "to", str, where))
        for cid in scoped:
            if cid not in norm_cases:
                raise InputError(f"{where}: unknown case {cid!r}")
            if norm_cases[cid]["cwe"] != frm:
                raise InputError(f"{where}: case {cid!r} has {norm_cases[cid]['cwe']}, "
                                 f"not {frm}")
        gt["cwe_equivalences"].append({"id": e["id"], "from": frm, "to": to,
                                       "cases": sorted(scoped), "rationale": e["rationale"]})
    for c in norm_cases.values():
        expected_cwe = CWE_BY_CHECK[c["check"]]
        if comparison_cwes(gt, c) and expected_cwe not in comparison_cwes(gt, c):
            raise InputError(f"case {c['id']!r}: {c['cwe']} can never match {c['check']} "
                             f"({expected_cwe}) without a documented equivalence")

    seeds = doc.get("seeds", [])
    if not isinstance(seeds, list):
        raise InputError("seeds must be a list")
    gt["seeds"] = {}
    ports = {}
    for i, s in enumerate(seeds):
        where = f"seeds[{i}]"
        _require(s, "id", str, where)
        target = _require(s, "target", str, where)
        port = _require(s, "port", int, where)
        url = _require(s, "url", str, where)
        seeded_cases = _require(s, "cases", list, where)
        if target not in gt["targets"] or gt["targets"][target]["mode"] != "seeded":
            raise InputError(f"{where}.target {target!r} is not a seeded target")
        if not 1024 <= port <= 65535:
            raise InputError(f"{where}.port must be 1024..65535: {port}")
        if port in ports:
            raise InputError(f"{where}.port {port} already used by {ports[port]!r}")
        ports[port] = s["id"]
        parts = urlsplit(url)
        if parts.scheme or parts.netloc or not url.startswith("/") or not parts.query:
            raise InputError(f"{where}.url must be an absolute path with a query: {url!r}")
        app = gt["targets"][target]["application"]
        params = [normalize_parameter(k) for k, _ in parse_qsl(parts.query,
                                                               keep_blank_values=True)]
        for cid in seeded_cases:
            c = norm_cases.get(cid)
            if c is None:
                raise InputError(f"{where}: unknown case {cid!r}")
            if c["application"] != app:
                raise InputError(f"{where}: case {cid!r} belongs to {c['application']!r}")
            if c["endpoint"] != normalize_path(parts.path) or c["parameter"] not in params:
                raise InputError(f"{where}: url {url!r} does not carry case {cid!r}")
        gt["seeds"][s["id"]] = {"id": s["id"], "target": target, "port": port, "url": url,
                                "endpoint": normalize_path(parts.path), "parameters": params,
                                "cases": list(seeded_cases),
                                "origin": f"http://127.0.0.1:{port}"}
    _unique(seeds, "seeds")

    negatives = doc.get("negatives", [])
    if not isinstance(negatives, list):
        raise InputError("negatives must be a list")
    gt["negatives"] = {}
    for i, n in enumerate(negatives):
        where = f"negatives[{i}]"
        for key in ("id", "application", "method", "endpoint", "parameter", "rationale"):
            _require(n, key, str, where)
        checks = _require(n, "checks", list, where)
        if not checks or any(ch not in A2_CHECKS for ch in checks):
            raise InputError(f"{where}.checks must be a non-empty subset of {A2_CHECKS}")
        if n["application"] not in gt["applications"]:
            raise InputError(f"{where}.application {n['application']!r} is not defined")
        gt["negatives"][n["id"]] = {**n, "method": normalize_method(n["method"]),
                                    "endpoint": normalize_path(n["endpoint"]),
                                    "parameter": normalize_parameter(n["parameter"]),
                                    "checks": sorted(set(checks))}
    _unique(negatives, "negatives")
    for n in gt["negatives"].values():
        for c in norm_cases.values():
            if (c["application"], c["endpoint"], c["parameter"]) == (
                    n["application"], n["endpoint"], n["parameter"]) and c["check"] in n["checks"]:
                raise InputError(f"negative {n['id']!r} contradicts case {c['id']!r}")

    expectations = doc.get("configuration_expectations", [])
    if not isinstance(expectations, list):
        raise InputError("configuration_expectations must be a list")
    for i, e in enumerate(expectations):
        where = f"configuration_expectations[{i}]"
        for key in ("id", "target", "check", "expected", "rationale"):
            _require(e, key, str, where)
        if e["target"] not in gt["targets"]:
            raise InputError(f"{where}.target {e['target']!r} is not defined")
        if e["check"] not in A0_A1_CHECKS:
            raise InputError(f"{where}.check must be an A0/A1 check id: {e['check']!r}")
        if e["expected"] not in ("defect", "clean"):
            raise InputError(f"{where}.expected must be 'defect' or 'clean'")
    _unique(expectations, "configuration_expectations")
    pairs = [(e["target"], e["check"]) for e in expectations]
    if len(pairs) != len(set(pairs)):
        raise InputError("configuration_expectations: duplicate (target, check)")
    gt["configuration_expectations"] = {e["id"]: dict(e) for e in expectations}

    scan_expectations = doc.get("scan_expectations", [])
    if not isinstance(scan_expectations, list):
        raise InputError("scan_expectations must be a list")
    for i, e in enumerate(scan_expectations):
        where = f"scan_expectations[{i}]"
        _require(e, "id", str, where)
        _require(e, "target", str, where)
        _require(e, "complete", bool, where)
        if e["target"] not in gt["targets"]:
            raise InputError(f"{where}.target {e['target']!r} is not defined")
    _unique(scan_expectations, "scan_expectations")
    gt["scan_expectations"] = {e["id"]: dict(e) for e in scan_expectations}

    exclusions = doc.get("exclusions", [])
    if not isinstance(exclusions, list):
        raise InputError("exclusions must be a list")
    gt["exclusions"] = []
    for i, x in enumerate(exclusions):
        where = f"exclusions[{i}]"
        for key in ("application", "method", "endpoint", "reason"):
            _require(x, key, str, where)
        gt["exclusions"].append({**x, "method": normalize_method(x["method"]),
                                 "cwe": normalize_cwe(_require(x, "cwe", str, where))})
    return gt


def comparison_cwes(gt, case) -> set:
    """The ground-truth CWE plus the documented, case-scoped equivalences."""
    out = {case["cwe"]}
    for e in gt["cwe_equivalences"]:
        if case["id"] in e["cases"] and e["from"] == case["cwe"]:
            out.add(e["to"])
    return out


def scan_origin(gt, target_id, seed_id=None) -> str:
    target = gt["targets"][target_id]
    if target["mode"] == "seeded":
        return gt["seeds"][seed_id]["origin"]
    return target["origin"]


# --- manifest and scan output ------------------------------------------------------

def load_manifest(experiment_dir: Path, gt) -> dict:
    path = Path(experiment_dir) / "manifest.json"
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except OSError as e:
        raise InputError(f"cannot read manifest {path}: {e}") from e
    except json.JSONDecodeError as e:
        raise InputError(f"manifest is not valid JSON: {e}") from e
    return parse_manifest(doc, gt)


def parse_manifest(doc, gt) -> dict:
    if not isinstance(doc, dict) or doc.get("schema") != MANIFEST_SCHEMA:
        raise InputError(f"manifest schema must be {MANIFEST_SCHEMA!r}")
    _require(doc, "experiment_id", str, "manifest")
    scans = _require(doc, "scans", list, "manifest")
    seen, out = set(), []
    for i, s in enumerate(scans):
        where = f"manifest.scans[{i}]"
        _require(s, "scan_id", str, where)
        target = _require(s, "target", str, where)
        if target not in gt["targets"]:
            raise InputError(f"{where}.target {target!r} is not in the ground truth")
        seed = s.get("seed")
        if gt["targets"][target]["mode"] == "seeded":
            if seed not in gt["seeds"] or gt["seeds"][seed]["target"] != target:
                raise InputError(f"{where}: seeded target {target!r} needs a seed of that "
                                 f"target, got {seed!r}")
        elif seed is not None:
            raise InputError(f"{where}: direct target {target!r} takes no seed")
        key = (target, seed)
        if key in seen:
            raise InputError(f"{where}: duplicate scan for {key}")
        seen.add(key)
        if not isinstance(s.get("output"), str):
            raise InputError(f"{where}.output must be a relative file path")
        out.append(dict(s))
    return {**doc, "scans": out}


def read_scan(experiment_dir: Path, record) -> tuple[dict | None, str | None]:
    """(document, None) or (None, error message). Never raises for bad scan files."""
    code = record.get("exit_code")
    path = Path(experiment_dir) / record["output"]
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as e:
        return None, f"scan output unreadable: {e.strerror or e}"
    if not raw.strip():
        return None, f"scan output empty (exit code {code})"
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as e:
        return None, f"scan output is not JSON (exit code {code}): {e.msg}"
    if not isinstance(doc, dict):
        return None, "scan output is not a JSON object"
    missing = [k for k in REQUIRED_SCAN_KEYS if k not in doc]
    if missing:
        return None, f"scan output lacks fields {missing}"
    if code in (EXIT_REFUSED, EXIT_NO_RESULT):
        return None, f"scanner exit code {code} (refused or no result)"
    return doc, None


class ScanView:
    """Read-only accessors over one `sergak active --json` document."""

    def __init__(self, doc: dict):
        self.doc = doc
        self.survey = doc.get("survey") or {}
        active = doc.get("active") or {}
        self.journal = {p.get("id"): p for p in active.get("probes") or [] if isinstance(p, dict)}

    @property
    def home(self):
        return self.survey.get("home")

    def home_measured(self) -> bool:
        home = self.home
        return isinstance(home, dict) and bool(home.get("measured"))

    def home_path(self):
        home = self.home
        return endpoint_of(home["url"]) if isinstance(home, dict) and home.get("url") else None

    def stage(self, name):
        value = self.survey.get(name)
        return value if isinstance(value, list) else None

    def a2_enabled(self) -> bool:
        return any(self.survey.get(STAGE_BY_CHECK[c]) is not None for c in A2_CHECKS)

    def probes_for(self, stage_name, endpoint, parameter) -> list:
        return [p for p in self.stage(stage_name) or []
                if isinstance(p, dict) and isinstance(p.get("url"), str)
                and endpoint_of(p["url"]) == endpoint
                and normalize_parameter(p.get("parameter") or "?") == parameter]

    def candidate_urls(self) -> set:
        """Distinct parameterised URLs (as extracted, before mutation) in any A2 stage."""
        return {p["url"] for check in A2_CHECKS for p in self.stage(STAGE_BY_CHECK[check]) or []
                if isinstance(p, dict) and isinstance(p.get("url"), str)}

    def observed_pairs(self) -> set:
        """(endpoint, parameter) pairs the scanner tested in any A2 stage."""
        out = set()
        for check in A2_CHECKS:
            for p in self.stage(STAGE_BY_CHECK[check]) or []:
                if isinstance(p, dict) and p.get("url") and p.get("parameter"):
                    out.add((endpoint_of(p["url"]), normalize_parameter(p["parameter"])))
        return out

    def hits(self) -> list:
        """Every A2 signal as {check, endpoint, parameter, cwe, confidence, url}."""
        out = []
        for f in self.doc.get("a2_findings") or []:
            if not isinstance(f, dict) or f.get("check_id") not in HIT_LIST_BY_CHECK:
                continue
            check = f["check_id"]
            for h in f.get(HIT_LIST_BY_CHECK[check]) or []:
                if not isinstance(h, dict) or not h.get("url") or not h.get("parameter"):
                    continue
                out.append({"check": check, "endpoint": endpoint_of(h["url"]),
                            "parameter": normalize_parameter(h["parameter"]),
                            "cwe": normalize_cwe(h.get("cwe") or f.get("cwe")
                                                 or CWE_BY_CHECK[check]),
                            "confidence": h.get("confidence"), "url": h["url"]})
        return out

    def measurement(self, probe) -> tuple[str, str | None]:
        """'full' | 'partial' | 'unreached' | 'error', with a reason.

        A probe is fully measured only if the scanner marked it as measured, recorded
        no reason, and every journal entry attributed to it is a response (a throttled
        entry that was retried is tolerated). Budget exhaustion or a halted scan never
        yields 'full'."""
        entries = [self.journal.get(i) for i in probe.get("probe_ids") or []]
        known = [e for e in entries if isinstance(e, dict)]
        outcomes = [e.get("outcome") for e in known]
        ok = [o for o in outcomes if o == SUCCESS_OUTCOME]
        failed = sorted({o for o in outcomes if o not in (SUCCESS_OUTCOME, RETRY_OUTCOME)})
        reason = probe.get("reason")
        if len(known) != len(entries):
            return "error", "probe references journal entries that are missing"
        if not ok:
            if not known or set(outcomes) <= (BUDGET_OUTCOMES | HALT_OUTCOMES):
                why = ", ".join(sorted(set(outcomes))) or "no request attributed"
                return "unreached", f"never measured ({why}); scanner reason: {reason}"
            return "error", f"no response ({', '.join(sorted(set(outcomes)))})"
        if failed or reason or probe.get("state") != SUCCESS_OUTCOME:
            why = ", ".join(failed) or "scanner marked the probe incomplete"
            return "partial", f"partially measured ({why}); scanner reason: {reason}"
        return "full", None

    def response_statuses(self, probe) -> list:
        return [e.get("status") for i in probe.get("probe_ids") or []
                for e in [self.journal.get(i)]
                if isinstance(e, dict) and e.get("outcome") == SUCCESS_OUTCOME]

    def check_status(self, check_id):
        for f in list(self.doc.get("findings") or []) + list(self.doc.get("a1_findings") or []):
            if isinstance(f, dict) and f.get("check_id") == check_id:
                return f.get("status")
        return None


# --- classification ----------------------------------------------------------------

def _result(outcome, reason, observed, tested=None, measurement=None, **extra):
    """observed: the parameter was extracted from a home-page link and queued by at
    least one A2 check (None = unknown). tested: at least one response was received
    for the case's own check. measurement: full | partial | unreached | error | None."""
    return {"outcome": outcome, "reason": reason, "observed": observed, "tested": tested,
            "measurement": measurement, **extra}


def classify_unit(gt, app, view: ScanView, check, endpoint, parameter, cwes, accessibility,
                  threshold, mode):
    """Classifies one (endpoint, parameter, check) unit against one scan.

    Returns a dict with 'outcome' (one of POSITIVE_OUTCOMES; the caller maps it for
    negatives), 'reason', 'observed', 'tested', 'measurement' and 'signal'."""
    if not view.home_measured():
        return _result(ERROR, f"home page not measured (stop_reason: "
                              f"{view.doc.get('stop_reason')})", None)
    best = None
    for h in view.hits():
        if (h["check"] == check and h["endpoint"] == endpoint
                and h["parameter"] == parameter and h["cwe"] in cwes):
            if best is None or confidence_rank(h["confidence"]) > confidence_rank(
                    best["confidence"]):
                best = h
    stage_name = STAGE_BY_CHECK[check]
    stage = view.stage(stage_name)
    probes = view.probes_for(stage_name, endpoint, parameter) if stage is not None else []
    probe = probes[0] if probes else None
    state, why = view.measurement(probe) if probe is not None else (None, None)
    statuses = [s for s in view.response_statuses(probe) if isinstance(s, int)] \
        if probe is not None else []
    tested = bool(statuses) if probe is not None else None
    if best is not None and confidence_rank(best["confidence"]) >= threshold:
        return _result(DISCOVERED_AND_DETECTED, f"signal, confidence {best['confidence']}",
                       True, True, state, signal=best["confidence"])
    signal = best["confidence"] if best else None
    if stage is None:
        if not view.a2_enabled():
            return _result(NOT_TESTED, "A2 checks were not enabled in this scan", None)
        return _result(NOT_TESTED, f"stage {stage_name} was not reached (stop_reason: "
                                   f"{view.doc.get('stop_reason')})", None)
    if probe is not None:
        found = dict(signal=signal)
        if statuses and all(s == 404 for s in statuses):
            # A ground-truth endpoint that does not exist is a testbed fault, not a
            # scanner miss and not a clean result.
            return _result(ERROR, "endpoint missing in deployment (every response was 404)",
                           True, tested, state, **found)
        if statuses and accessibility == "authentication_required" and all(
                300 <= s < 400 or s in INACCESSIBLE_STATUSES or s == 404 for s in statuses):
            return _result(NOT_ACCESSIBLE, f"tested, but every response was a redirect, 401/403 "
                                           f"or 404 ({sorted(set(statuses))}): login required",
                           True, tested, state, **found)
        if state == "unreached":
            return _result(NOT_TESTED, why, True, tested, state, **found)
        if state == "error":
            return _result(ERROR, why, True, tested, state, **found)
        if state == "partial":
            return _result(INCONCLUSIVE, why, True, tested, state, **found)
        if signal is not None:
            return _result(DISCOVERED_BUT_NOT_DETECTED,
                           f"fully tested; signal confidence {signal} is below the threshold",
                           True, tested, state, **found)
        return _result(DISCOVERED_BUT_NOT_DETECTED, "fully tested; no signal", True, tested,
                       state)
    if (endpoint, parameter) in view.observed_pairs():
        cap = STAGE_CAPS[stage_name]
        if len(stage) >= cap:
            why = f"observed, but {check} reached its cap of {cap} parameters"
        else:
            why = f"observed, but not selected by {check} (candidate predicate)"
        return _result(NOT_TESTED, why, True, False)
    discovery = view.stage(DISCOVERY_STAGE)
    if discovery is None:
        return _result(INCONCLUSIVE, "discovery evidence unavailable (A2.1 stage missing)",
                       None)
    login = gt["applications"][app].get("login_path")
    if accessibility == "authentication_required" and login and view.home_path() == \
            normalize_path(login):
        return _result(NOT_ACCESSIBLE, f"home page redirected to the login page {login}",
                       False)
    if len(discovery) >= STAGE_CAPS[DISCOVERY_STAGE]:
        return _result(INCONCLUSIVE, f"discovery evidence truncated: A2.1 reached its cap of "
                                     f"{STAGE_CAPS[DISCOVERY_STAGE]} parameters", None)
    if len(view.candidate_urls()) >= MAX_PARAM_URLS:
        return _result(INCONCLUSIVE, f"discovery evidence possibly truncated: "
                                     f"{MAX_PARAM_URLS}-URL cap", None)
    if mode == "seeded":
        return _result(NOT_DISCOVERED, "seed was supplied but the scanner did not observe "
                                       "the parameter (seed ingestion failure?)", False)
    return _result(NOT_DISCOVERED, "parameter not observed in any A2 stage (candidate list "
                                   "complete: below the 10-URL and 30-parameter caps)", False)


_PRIORITY = {DISCOVERED_AND_DETECTED: 0, DISCOVERED_BUT_NOT_DETECTED: 1, NOT_ACCESSIBLE: 2,
             NOT_DISCOVERED: 3, INCONCLUSIVE: 4, NOT_TESTED: 5, ERROR: 6}


def _scan_records_for(gt, manifest, target_id, case_id=None):
    out = []
    for s in manifest["scans"]:
        if s["target"] != target_id:
            continue
        if s.get("seed") is not None and case_id is not None and \
                case_id not in gt["seeds"][s["seed"]]["cases"]:
            continue
        out.append(s)
    return sorted(out, key=lambda s: s["scan_id"])


def evaluate(gt, manifest, scans) -> dict:
    """Pure function. `scans` maps scan_id -> (document | None, error | None)."""
    views = {sid: (ScanView(doc) if doc is not None else None, err)
             for sid, (doc, err) in scans.items()}
    in_experiment = sorted({s["target"] for s in manifest["scans"]})
    warnings = []

    for s in manifest["scans"]:
        view, err = views[s["scan_id"]]
        if view is None:
            continue
        expected = scan_origin(gt, s["target"], s.get("seed"))
        requested = view.doc.get("target", {}).get("requested")
        if not isinstance(requested, str) or origin_of(requested) != expected:
            warnings.append(f"{s['scan_id']}: scanned {requested!r}, expected origin "
                            f"{expected}")

    units = []
    for threshold_name, threshold in THRESHOLDS:
        for target_id in in_experiment:
            target = gt["targets"][target_id]
            app = target["application"]
            for case in sorted((c for c in gt["cases"].values() if c["application"] == app),
                               key=lambda c: c["id"]):
                units.append(_positive_unit(gt, manifest, views, target, case,
                                            threshold_name, threshold))
            for neg in sorted((n for n in gt["negatives"].values() if n["application"] == app),
                              key=lambda n: n["id"]):
                for check in neg["checks"]:
                    units.append(_negative_unit(gt, manifest, views, target, neg, check,
                                                threshold_name, threshold))
    findings = _unmatched_findings(gt, manifest, views)
    config = _configuration_units(gt, manifest, views)
    behaviour = _scan_expectation_units(gt, manifest, views)
    seeds = _seed_accounting(gt, manifest, views)
    metrics = _metrics(units, findings, seeds, gt)
    not_in_experiment = sorted(t for t in gt["targets"] if t not in in_experiment)
    return {
        "schema": EVALUATION_SCHEMA,
        "evaluator_version": EVALUATOR_VERSION,
        "ground_truth": {"schema": gt["schema"], "testbed_version": gt["testbed_version"],
                         "sha256": gt.get("_sha256")},
        "experiment": {k: manifest.get(k) for k in ("experiment_id", "created_at",
                                                    "testbed_version")},
        "cwe_equivalences": gt["cwe_equivalences"],
        "scans": [_scan_summary(s, views[s["scan_id"]]) for s in
                  sorted(manifest["scans"], key=lambda s: s["scan_id"])],
        "targets_not_in_experiment": not_in_experiment,
        "units": units,
        "unmatched_findings": findings,
        "configuration": config,
        "scan_expectations": behaviour,
        "seed_accounting": seeds,
        "metrics": metrics,
        "warnings": sorted(warnings),
    }


def _scan_summary(record, pair):
    view, err = pair
    out = {"scan_id": record["scan_id"], "target": record["target"],
           "seed": record.get("seed"), "exit_code": record.get("exit_code"), "error": err,
           "timeout_s": None}
    if view is not None:
        budget = (view.doc.get("active") or {}).get("budget") or {}
        timeout = budget.get("timeout") if isinstance(budget, dict) else None
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout <= 0:
            timeout = None                        # unavailable; never assumed to be 10 s
        out.update(complete=view.doc.get("complete"), stop_reason=view.doc.get("stop_reason"),
                   timeout_s=timeout,
                   budget_limit=budget.get("limit"), budget_used=budget.get("used"),
                   plugin_version=view.doc.get("plugin_version"),
                   active_rules_version=view.doc.get("active_rules_version"),
                   rules_version=view.doc.get("rules_version"))
    return out


def _positive_unit(gt, manifest, views, target, case, threshold_name, threshold):
    base = {"kind": "positive", "id": case["id"], "target": target["id"],
            "mode": target["mode"], "application": case["application"],
            "check": case["check"], "cwe": case["cwe"], "endpoint": case["endpoint"],
            "parameter": case["parameter"], "method": case["method"],
            "threshold": threshold_name}
    if case["method"] != "GET":
        return {**base, **_result(NOT_TESTED, "Sergak tests GET parameters only", None),
                "scans": []}
    records = _scan_records_for(gt, manifest, target["id"], case["id"])
    if target["mode"] == "seeded" and not records:
        seeded = any(case["id"] in s["cases"] for s in gt["seeds"].values()
                     if s["target"] == target["id"])
        why = "seed scan was not executed" if seeded else "no seed defined for this case"
        return {**base, **_result(NOT_TESTED, why, None), "scans": []}
    if not records:
        return {**base, **_result(NOT_TESTED, "no scan of this target", None), "scans": []}
    results = []
    for r in records:
        view, err = views[r["scan_id"]]
        if view is None:
            res = _result(ERROR, err, None)
        else:
            res = classify_unit(gt, case["application"], view, case["check"],
                                case["endpoint"], case["parameter"], comparison_cwes(gt, case),
                                case["accessibility"], threshold, target["mode"])
        results.append((r["scan_id"], res))
    scan_id, best = min(results, key=lambda x: (_PRIORITY[x[1]["outcome"]], x[0]))
    return {**base, **best, "scans": [sid for sid, _ in results], "decisive_scan": scan_id}


def _negative_unit(gt, manifest, views, target, neg, check, threshold_name, threshold):
    base = {"kind": "negative", "id": neg["id"], "target": target["id"],
            "mode": target["mode"], "application": neg["application"], "check": check,
            "cwe": CWE_BY_CHECK[check], "endpoint": neg["endpoint"],
            "parameter": neg["parameter"], "method": neg["method"],
            "threshold": threshold_name}
    records = _scan_records_for(gt, manifest, target["id"])
    if target["mode"] == "seeded":
        records = [r for r in records
                   if neg["endpoint"] == gt["seeds"][r["seed"]]["endpoint"]
                   and neg["parameter"] in gt["seeds"][r["seed"]]["parameters"]]
    if not records:
        return {**base, **_result(NOT_TESTED, "no scan covers this negative unit", None),
                "scans": []}
    results = []
    for r in records:
        view, err = views[r["scan_id"]]
        if view is None:
            res = _result(ERROR, err, None)
        else:
            res = classify_unit(gt, neg["application"], view, check, neg["endpoint"],
                                neg["parameter"], {CWE_BY_CHECK[check]}, "public", threshold,
                                target["mode"])
        mapped = {DISCOVERED_AND_DETECTED: FALSE_POSITIVE,
                  DISCOVERED_BUT_NOT_DETECTED: TRUE_NEGATIVE}.get(res["outcome"])
        if mapped is None:
            # Not tested, not discovered or inaccessible: no negative evidence.
            mapped = res["outcome"] if res["outcome"] in (INCONCLUSIVE, ERROR) else NOT_TESTED
        results.append((r["scan_id"], {**res, "outcome": mapped}))
    order = {FALSE_POSITIVE: 0, TRUE_NEGATIVE: 1, INCONCLUSIVE: 2, NOT_TESTED: 3, ERROR: 4}
    scan_id, best = min(results, key=lambda x: (order[x[1]["outcome"]], x[0]))
    return {**base, **best, "scans": [sid for sid, _ in results], "decisive_scan": scan_id}


def _matches_exclusion(gt, app, hit) -> bool:
    for x in gt["exclusions"]:
        if x["application"] != app or x["cwe"] != hit["cwe"]:
            continue
        if x.get("parameter") not in (None, hit["parameter"]):
            continue
        try:
            if normalize_path(x["endpoint"]) == hit["endpoint"]:
                return True
        except InputError:
            continue
    return False


def _unmatched_findings(gt, manifest, views) -> list:
    """Signals that match no positive case and no declared negative of the target's
    application: KNOWN_EXCLUDED_FINDING (matches a documented exclusion) or
    UNLISTED_FINDING (needs manual triage). Deduplicated per target."""
    seen = {}
    for s in sorted(manifest["scans"], key=lambda s: s["scan_id"]):
        view, _ = views[s["scan_id"]]
        if view is None:
            continue
        target = gt["targets"][s["target"]]
        app = target["application"]
        for h in view.hits():
            matched = any(c["application"] == app and c["check"] == h["check"]
                          and c["endpoint"] == h["endpoint"]
                          and c["parameter"] == h["parameter"]
                          and h["cwe"] in comparison_cwes(gt, c)
                          for c in gt["cases"].values())
            matched = matched or any(n["application"] == app and h["check"] in n["checks"]
                                     and n["endpoint"] == h["endpoint"]
                                     and n["parameter"] == h["parameter"]
                                     for n in gt["negatives"].values())
            if matched:
                continue
            key = (target["id"], h["check"], h["endpoint"], h["parameter"], h["cwe"])
            prev = seen.get(key)
            if prev is None or confidence_rank(h["confidence"]) > confidence_rank(
                    prev["confidence"]):
                seen[key] = {"target": target["id"], "mode": target["mode"],
                             "application": app, "check": h["check"],
                             "endpoint": h["endpoint"], "parameter": h["parameter"],
                             "cwe": h["cwe"], "confidence": h["confidence"],
                             "scan_id": s["scan_id"],
                             "classification": KNOWN_EXCLUDED_FINDING
                             if _matches_exclusion(gt, app, h) else UNLISTED_FINDING}
    return [seen[k] for k in sorted(seen)]


def _configuration_units(gt, manifest, views) -> list:
    out = []
    records = {s["target"]: s for s in manifest["scans"]}
    for e in sorted(gt["configuration_expectations"].values(), key=lambda e: e["id"]):
        base = {"id": e["id"], "target": e["target"], "check": e["check"],
                "expected": e["expected"]}
        record = records.get(e["target"])
        if record is None:
            continue                              # target not part of this experiment
        view, err = views[record["scan_id"]]
        if view is None:
            out.append({**base, "status": None, "outcome": ERROR, "reason": err})
            continue
        status = view.check_status(e["check"])
        if status is None:
            outcome, why = NOT_TESTED, "check missing from the scan output"
        elif status == UNMEASURED_STATUS:
            outcome, why = INCONCLUSIVE, f"status not_measured (stop_reason: " \
                                         f"{view.doc.get('stop_reason')})"
        elif status in DEFECT_STATUSES:
            outcome = DISCOVERED_AND_DETECTED if e["expected"] == "defect" else FALSE_POSITIVE
            why = f"status {status}"
        elif status in CLEAN_STATUSES:
            outcome = DISCOVERED_BUT_NOT_DETECTED if e["expected"] == "defect" else TRUE_NEGATIVE
            why = f"status {status}"
        else:
            outcome, why = ERROR, f"unknown status {status!r}"
        out.append({**base, "status": status, "outcome": outcome, "reason": why})
    return out


def _scan_expectation_units(gt, manifest, views) -> list:
    out = []
    records = {s["target"]: s for s in manifest["scans"]}
    for e in sorted(gt["scan_expectations"].values(), key=lambda e: e["id"]):
        record = records.get(e["target"])
        if record is None:
            continue
        view, err = views[record["scan_id"]]
        base = {"id": e["id"], "target": e["target"], "expected_complete": e["complete"],
                "expected_stop_reason": e.get("stop_reason")}
        if view is None:
            out.append({**base, "outcome": ERROR, "reason": err})
            continue
        ok = view.doc.get("complete") == e["complete"] and (
            "stop_reason" not in e or view.doc.get("stop_reason") == e["stop_reason"])
        out.append({**base, "observed_complete": view.doc.get("complete"),
                    "observed_stop_reason": view.doc.get("stop_reason"),
                    "outcome": "PASS" if ok else "FAIL", "reason": None})
    return out


def _seed_accounting(gt, manifest, views) -> list:
    """Supplied seeds versus what the scanner observed and tested, per check."""
    out = []
    for s in sorted(manifest["scans"], key=lambda s: s["scan_id"]):
        if s.get("seed") is None:
            continue
        seed = gt["seeds"][s["seed"]]
        view, err = views[s["scan_id"]]
        row = {"seed": seed["id"], "target": seed["target"], "url": seed["url"],
               "supplied_parameters": seed["parameters"], "error": err,
               "observed_parameters": [], "tested_by_check": {}, "ingested": None}
        if view is not None:
            observed = view.observed_pairs()
            row["observed_parameters"] = [p for p in seed["parameters"]
                                          if (seed["endpoint"], p) in observed]
            for check in A2_CHECKS:
                tested = []
                for p in seed["parameters"]:
                    for probe in view.probes_for(STAGE_BY_CHECK[check], seed["endpoint"], p):
                        state, _ = view.measurement(probe)
                        tested.append({"parameter": p, "measurement": state})
                row["tested_by_check"][check] = tested
            # Ingestion can be judged only if the seed page itself was fetched; a scan
            # whose home page was not measured is neither a success nor a failure.
            if view.home_measured():
                row["ingested"] = row["observed_parameters"] == seed["parameters"]
            else:
                row["ingestion_note"] = "home page not measured: ingestion not evaluable"
        out.append(row)
    return out


# --- metrics -----------------------------------------------------------------------

def _ratio(num, den):
    return None if den == 0 else round(num / den, 4)


def _f1(p, r):
    if p is None or r is None or p + r == 0:
        return None
    return round(2 * p * r / (p + r), 4)


def compute_metrics(positive, negative, unlisted, mode, seeds=None) -> dict:
    """positive/negative: unit lists for one mode and threshold; unlisted: count of
    UNLISTED_FINDING signals at that threshold; seeds: seed-accounting rows (seeded
    mode). Denominators are documented in docs/methodology.md §5."""
    count = {o: sum(1 for u in positive if u["outcome"] == o) for o in POSITIVE_OUTCOMES}
    tp = count[DISCOVERED_AND_DETECTED]
    fn_detection = count[DISCOVERED_BUT_NOT_DETECTED]
    fn_discovery = count[NOT_DISCOVERED]
    inaccessible = count[NOT_ACCESSIBLE]
    fp = sum(1 for u in negative if u["outcome"] == FALSE_POSITIVE)
    tn = sum(1 for u in negative if u["outcome"] == TRUE_NEGATIVE)
    neg_incomplete = sum(1 for u in negative if u["outcome"] in INCOMPLETE_OUTCOMES)
    observed_known = [u for u in positive if u["observed"] is not None]
    seeds_known = [r for r in seeds or [] if r["ingested"] is not None]
    precision = _ratio(tp, tp + fp)
    precision_strict = _ratio(tp, tp + fp + unlisted)
    end_to_end = _ratio(tp, tp + fn_detection + fn_discovery + inaccessible)
    detection = _ratio(tp, tp + fn_detection)
    primary = end_to_end if mode == "direct" else detection
    return {
        "positives_total": len(positive),
        "TP": tp,
        "FN": fn_detection + fn_discovery + inaccessible,
        "FN_detection": fn_detection,
        "FN_discovery": fn_discovery,
        "not_accessible": inaccessible,
        "not_tested": count[NOT_TESTED],
        "inconclusive": count[INCONCLUSIVE],
        "errors": count[ERROR],
        "FP": fp,
        "TN": tn,
        "negatives_total": len(negative),
        "negatives_incomplete": neg_incomplete,
        "unlisted_findings": unlisted,
        "precision": precision,
        "precision_strict": precision_strict,
        "recall_end_to_end": end_to_end,
        "recall_detection_on_tested": detection,
        "recall_lower_bound": _ratio(tp, len(positive)),
        # Not a detection measure: a parameter is "observed" once it is extracted from a
        # home-page link and queued by an A2 check, whether or not a request was sent.
        "candidate_observation_rate": _ratio(sum(1 for u in observed_known if u["observed"]),
                                             len(observed_known)) if mode == "direct" else None,
        # Seeded mode: share of supplied seeds whose parameters all reached an A2 stage.
        "seed_ingestion_rate": _ratio(sum(1 for r in seeds_known if r["ingested"]),
                                      len(seeds_known)) if mode == "seeded" else None,
        "specificity": _ratio(tn, tn + fp),
        "primary_recall": primary,
        "primary_recall_name": "recall_end_to_end" if mode == "direct"
        else "recall_detection_on_tested",
        "f1": _f1(precision, primary),
        "f1_strict": _f1(precision_strict, primary),
    }


def _metrics(units, findings, seeds=(), gt=None) -> dict:
    out = {}
    seed_app = {r['seed']: gt['targets'][r['target']]['application'] for r in seeds} if gt else {}
    for mode in MODES:
        out[mode] = {}
        for threshold_name, threshold in THRESHOLDS:
            pos = [u for u in units if u["mode"] == mode and u["threshold"] == threshold_name
                   and u["kind"] == "positive"]
            neg = [u for u in units if u["mode"] == mode and u["threshold"] == threshold_name
                   and u["kind"] == "negative"]
            unlisted = sum(1 for f in findings if f["mode"] == mode
                           and f["classification"] == UNLISTED_FINDING
                           and confidence_rank(f["confidence"]) >= threshold)
            overall = compute_metrics(pos, neg, unlisted, mode, seeds)
            by_check = {}
            for check in A2_CHECKS:
                p = [u for u in pos if u["check"] == check]
                n = [u for u in neg if u["check"] == check]
                u_count = sum(1 for f in findings if f["mode"] == mode and f["check"] == check
                              and f["classification"] == UNLISTED_FINDING
                              and confidence_rank(f["confidence"]) >= threshold)
                if p or n or u_count:
                    by_check[check] = compute_metrics(p, n, u_count, mode)
            by_app = {}
            for app in sorted({u["application"] for u in pos + neg}):
                p = [u for u in pos if u["application"] == app]
                n = [u for u in neg if u["application"] == app]
                u_count = sum(1 for f in findings if f["mode"] == mode and f["application"] == app
                              and f["classification"] == UNLISTED_FINDING
                              and confidence_rank(f["confidence"]) >= threshold)
                by_app[app] = compute_metrics(p, n, u_count, mode,
                                              [r for r in seeds if seed_app.get(r['seed']) == app])
            out[mode][threshold_name] = {"overall": overall, "by_check": by_check,
                                         "by_application": by_app}
    return out


def configuration_metrics(config_units) -> dict:
    out = {}
    for check in sorted({u["check"] for u in config_units}) + [None]:
        units = [u for u in config_units if check is None or u["check"] == check]
        tp = sum(1 for u in units if u["outcome"] == DISCOVERED_AND_DETECTED)
        fn = sum(1 for u in units if u["outcome"] == DISCOVERED_BUT_NOT_DETECTED)
        fp = sum(1 for u in units if u["outcome"] == FALSE_POSITIVE)
        tn = sum(1 for u in units if u["outcome"] == TRUE_NEGATIVE)
        inc = sum(1 for u in units if u["outcome"] in INCOMPLETE_OUTCOMES)
        p, r = _ratio(tp, tp + fp), _ratio(tp, tp + fn)
        out[check or "all"] = {"TP": tp, "FN": fn, "FP": fp, "TN": tn, "incomplete": inc,
                               "precision": p, "recall": r, "f1": _f1(p, r)}
    return out


# --- rendering ---------------------------------------------------------------------

def _fmt(v):
    if v is None:
        return "—"
    if isinstance(v, float):
        return f"{v:.2f}"
    return str(v)


def _fmt_seconds(v):
    return "—" if v is None else f"{v:g}"


def render_summary(result) -> str:
    lines = [f"# Sergak testbed evaluation — {result['experiment'].get('experiment_id')}", "",
             f"Evaluator {result['evaluator_version']}; ground truth "
             f"{result['ground_truth']['testbed_version']} "
             f"(sha256 {str(result['ground_truth']['sha256'])[:12]}…).", "",
             "All numbers below are computed from saved scan output. A '—' means the "
             "denominator is zero. Definitions: testbed/docs/methodology.md.", ""]
    lines += ["## Scans", "", "Timeout is read from each scan's `active.budget.timeout`; "
              "'—' means the field was absent or invalid.", "",
              "| scan | exit | complete | stop reason | budget used/limit | timeout (s) | "
              "error |", "|---|---|---|---|---|---|---|"]
    for s in result["scans"]:
        lines.append(f"| {s['scan_id']} | {_fmt(s.get('exit_code'))} | "
                     f"{_fmt(s.get('complete'))} | {_fmt(s.get('stop_reason'))} | "
                     f"{_fmt(s.get('budget_used'))}/{_fmt(s.get('budget_limit'))} | "
                     f"{_fmt_seconds(s.get('timeout_s'))} | {_fmt(s.get('error'))} |")
    for mode in MODES:
        lines += ["", f"## A2 metrics — {mode} mode", "",
                  "| threshold | positives | TP | FN det. | FN disc. | not access. | "
                  "not tested | inconcl. | errors | FP | TN | unlisted | precision | "
                  "precision (strict) | primary recall | observation / ingestion rate | "
                  "lower-bound recall | F1 |",
                  "|---|" + "---|" * 17]
        for threshold_name, _ in THRESHOLDS:
            m = result["metrics"][mode][threshold_name]["overall"]
            lines.append(
                f"| {threshold_name} | {m['positives_total']} | {m['TP']} | "
                f"{m['FN_detection']} | {m['FN_discovery']} | {m['not_accessible']} | "
                f"{m['not_tested']} | {m['inconclusive']} | {m['errors']} | {m['FP']} | "
                f"{m['TN']} | {m['unlisted_findings']} | {_fmt(m['precision'])} | "
                f"{_fmt(m['precision_strict'])} | {_fmt(m['primary_recall'])} | "
                f"{_fmt(m['candidate_observation_rate'] if mode == 'direct' else m['seed_ingestion_rate'])} | "
                f"{_fmt(m['recall_lower_bound'])} | "
                f"{_fmt(m['f1'])} |")
        lines.append("")
        lines.append(f"Primary recall in {mode} mode is "
                     f"`{'recall_end_to_end' if mode == 'direct' else 'recall_detection_on_tested'}`. "
                     + ("The rate column is the candidate-observation rate: a parameter "
                        "counts as observed once it is extracted from a home-page link and "
                        "queued by an A2 check, which does not prove that a request was sent."
                        if mode == "direct" else
                        "The rate column is the seed ingestion rate: the share of supplied "
                        "seeds whose parameters all reached an A2 stage. Neither rate is a "
                        "detection measure."))
    lines += ["", "## Positive cases (threshold: any)", "",
              "Observed = extracted from a home-page link and queued by an A2 check; "
              "tested = at least one response for the case's check; measurement = "
              "full / partial / unreached / error.", "",
              "| case | target | check | observed | tested | measurement | outcome | reason |",
              "|---|---|---|---|---|---|---|---|"]
    for u in result["units"]:
        if u["kind"] == "positive" and u["threshold"] == "any":
            lines.append(f"| {u['id']} | {u['target']} | {u['check']} | "
                         f"{_fmt(u.get('observed'))} | {_fmt(u.get('tested'))} | "
                         f"{_fmt(u.get('measurement'))} | {u['outcome']} | "
                         f"{_fmt(u['reason'])} |")
    neg = [u for u in result["units"] if u["kind"] == "negative" and u["threshold"] == "any"]
    if neg:
        lines += ["", "## Declared negatives (threshold: any)", "",
                  "| unit | target | check | outcome | reason |", "|---|---|---|---|---|"]
        for u in neg:
            lines.append(f"| {u['id']} | {u['target']} | {u['check']} | {u['outcome']} | "
                         f"{_fmt(u['reason'])} |")
    if result["unmatched_findings"]:
        lines += ["", "## Signals outside the ground truth (manual triage required)", "",
                  "| target | check | endpoint | parameter | confidence | classification |",
                  "|---|---|---|---|---|---|"]
        for f in result["unmatched_findings"]:
            lines.append(f"| {f['target']} | {f['check']} | {f['endpoint']} | "
                         f"{f['parameter']} | {_fmt(f['confidence'])} | "
                         f"{f['classification']} |")
    if result["configuration"]:
        lines += ["", "## A0/A1 configuration expectations (synthetic targets)", "",
                  "| expectation | check | expected | status | outcome |",
                  "|---|---|---|---|---|"]
        for u in result["configuration"]:
            lines.append(f"| {u['id']} | {u['check']} | {u['expected']} | "
                         f"{_fmt(u['status'])} | {u['outcome']} |")
        m = configuration_metrics(result["configuration"])["all"]
        lines += ["", f"A0/A1 overall: TP {m['TP']}, FN {m['FN']}, FP {m['FP']}, TN {m['TN']}, "
                      f"incomplete {m['incomplete']}, precision {_fmt(m['precision'])}, "
                      f"recall {_fmt(m['recall'])}."]
    if result["scan_expectations"]:
        lines += ["", "## Scanner behaviour expectations", "",
                  "| expectation | expected | observed | outcome |", "|---|---|---|---|"]
        for u in result["scan_expectations"]:
            lines.append(f"| {u['id']} | complete={u['expected_complete']}, "
                         f"stop_reason={_fmt(u['expected_stop_reason'])} | "
                         f"complete={_fmt(u.get('observed_complete'))}, "
                         f"stop_reason={_fmt(u.get('observed_stop_reason'))} | {u['outcome']} |")
    if result["seed_accounting"]:
        lines += ["", "## Seed accounting (supplied vs. observed vs. tested)", "",
                  "| seed | supplied | observed | ingested | fully tested by |",
                  "|---|---|---|---|---|"]
        for s in result["seed_accounting"]:
            full = sorted({f"{c.split('_')[0]}:{t['parameter']}"
                           for c, ts in s["tested_by_check"].items() for t in ts
                           if t["measurement"] == "full"})
            lines.append(f"| {s['seed']} | {', '.join(s['supplied_parameters'])} | "
                         f"{', '.join(s['observed_parameters']) or '—'} | "
                         f"{_fmt(s['ingested'])} | {', '.join(full) or '—'} |")
    if result["targets_not_in_experiment"]:
        lines += ["", "Targets not scanned in this experiment (excluded from every metric): "
                      + ", ".join(result["targets_not_in_experiment"]) + "."]
    if result["warnings"]:
        lines += ["", "## Warnings", ""] + [f"- {w}" for w in result["warnings"]]
    return "\n".join(lines) + "\n"


def run(experiment_dir, ground_truth_path) -> dict:
    gt = load_ground_truth(ground_truth_path)
    manifest = load_manifest(Path(experiment_dir), gt)
    scans = {s["scan_id"]: read_scan(Path(experiment_dir), s) for s in manifest["scans"]}
    result = evaluate(gt, manifest, scans)
    result["configuration_metrics"] = configuration_metrics(result["configuration"])
    return result


def dumps(result) -> str:
    return json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def main(argv=None) -> int:
    here = Path(__file__).resolve().parent
    ap = argparse.ArgumentParser(description="Evaluate saved Sergak scans against the "
                                             "testbed ground truth (no network access).")
    ap.add_argument("experiment_dir", type=Path)
    ap.add_argument("--ground-truth", type=Path, default=here / "ground_truth.json")
    ap.add_argument("--force", action="store_true",
                    help="overwrite an existing evaluation.json / summary.md")
    ap.add_argument("--stdout", action="store_true",
                    help="print the summary instead of writing files")
    args = ap.parse_args(argv)
    try:
        result = run(args.experiment_dir, args.ground_truth)
    except InputError as e:
        print(f"evaluate.py: {e}", file=sys.stderr)
        return 2
    summary = render_summary(result)
    if args.stdout:
        sys.stdout.write(summary)
        return 0
    out_json = args.experiment_dir / "evaluation.json"
    out_md = args.experiment_dir / "summary.md"
    if not args.force and (out_json.exists() or out_md.exists()):
        print(f"evaluate.py: {out_json} or {out_md} exists; use --force to overwrite",
              file=sys.stderr)
        return 2
    out_json.write_text(dumps(result), encoding="utf-8")
    out_md.write_text(summary, encoding="utf-8")
    print(f"wrote {out_json} and {out_md}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
