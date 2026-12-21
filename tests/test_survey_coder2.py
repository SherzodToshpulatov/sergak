"""scripts/survey_coder2.py: ikkinchi kodlovchi tanlovi va Cohen κ (sintetik)."""
import csv
import json
import math
import random
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import survey_coder2 as c2  # noqa: E402
import survey_order as so  # noqa: E402
from test_survey_order import make_frames  # noqa: E402


@pytest.fixture(autouse=True)
def small_batches(monkeypatch):
    monkeypatch.setattr(so, "FIRST_BATCH", 32)      # sinov: 1-partiya 32, keyingilari 10
    monkeypatch.setattr(so, "NEXT_BATCH", 10)


def setup(tmp_path, n_em=30, upto=32):
    make_frames(tmp_path, n_em=n_em)                # + 2 ta F/T freymidagi domen
    so.write_order(tmp_path)
    so.write_coding(tmp_path, upto)
    return tmp_path


def test_sample_excludes_prefilled_and_hides_codes(tmp_path):
    base = setup(tmp_path)
    rows = so.read_coding(base / "coding.csv")
    so.set_code(base / "coding.csv", next(r["order"] for r in rows if so.is_blank(r)), "E", "savat")
    [meta] = c2.sample(base)
    assert meta["batch"] == 1 and meta["seed"] == "20261220:coder2"
    assert meta["pool_size"] == 30 and meta["n"] == math.ceil(0.2 * 30) == 6
    pool = [{"order": r["order"], "domain": r["domain"]} for r in rows
            if r["criterion"] != so.OTHER_FRAME_CRITERION]
    expected = sorted(random.Random("20261220:coder2").sample(pool, 6), key=lambda r: int(r["order"]))
    assert meta["rows"] == [[int(r["order"]), r["domain"]] for r in expected]
    out = list(csv.DictReader((base / "coding_coder2.csv").open()))
    assert all(r["sector"] == r["criterion"] == r["note"] == "" for r in out)
    assert meta["rows_sha256"] == c2.list_sha256(out)
    assert c2.sample(base) == []                    # yangi partiya yo'q: o'zgarmaydi


def test_sample_independent_of_primary_codes(tmp_path):
    a = setup(tmp_path / "a")
    b = setup(tmp_path / "b")
    rows = so.read_coding(b / "coding.csv")
    for r in rows:
        if so.is_blank(r):
            so.set_code(b / "coding.csv", r["order"], "M", "nashr")
    assert c2.sample(a)[0]["rows"] == c2.sample(b)[0]["rows"]


@pytest.mark.parametrize("a,b,k", [
    (["E", "M", "other", "E"], ["E", "M", "other", "E"], 1.0),
    (["E", "E", "M", "M"], ["E", "M", "E", "M"], 0.0),
    # klassik misol: po=0.7, pe=0.5 -> 0.4
    (["E"] * 5 + ["M"] * 5, ["E"] * 3 + ["M"] * 2 + ["E"] * 1 + ["M"] * 4, 0.4),
])
def test_cohen_kappa(a, b, k):
    assert c2.cohen_kappa(a, b) == pytest.approx(k)


def test_kappa_end_to_end(tmp_path):
    base = setup(tmp_path)
    [meta] = c2.sample(base)
    rows = so.read_coding(base / "coding.csv")
    for r in rows:
        if so.is_blank(r):
            so.set_code(base / "coding.csv", r["order"], "E", "savat")
    with pytest.raises(c2.Coder2Error):             # ikkinchi kodlovchi hali to'ldirmagan
        c2.kappa(base)
    second = list(csv.DictReader((base / "coding_coder2.csv").open()))
    for i, r in enumerate(second):
        r.update(sector="E" if i else "M", criterion="x")
    with (base / "coding_coder2.csv").open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=so.CODING_COLUMNS)
        w.writeheader()
        w.writerows(second)
    r = c2.kappa(base)
    assert r["n"] == meta["n"] == 6
    assert r["agreement"] == pytest.approx(5 / 6, abs=1e-4)
    assert r["confusion_primary|second"] == {"E|E": 5, "E|M": 1}
    assert json.dumps(r)


def test_next_batches_appended_with_own_seed(tmp_path):
    base = setup(tmp_path, n_em=60, upto=32)
    [b1] = c2.sample(base)
    first_csv = (base / "coding_coder2.csv").read_text()
    so.write_coding(base, 47)                       # 2-partiya (33–42) to'liq, 3-si emas
    [b2] = c2.sample(base)
    assert (b2["batch"], b2["range"], b2["seed"]) == (2, [33, 42], "20261220:coder2:2")
    pool = c2.eligible_rows(base, 33, 42)
    exp = sorted(random.Random("20261220:coder2:2").sample(pool, math.ceil(0.2 * len(pool))),
                 key=lambda r: int(r["order"]))
    assert b2["rows"] == [[int(r["order"]), r["domain"]] for r in exp]
    text = (base / "coding_coder2.csv").read_text()
    assert text.startswith(first_csv)               # oldingi tanlov o'zgarmaydi
    meta = c2.load_meta(base / "coder2_sample.json")
    assert [x["batch"] for x in meta["batches"]] == [1, 2] and meta["batches"][0] == b1
    assert c2.sample(base) == []
    so.write_coding(base, 62)                       # 3 (43–52) va 4 (53–62) birdaniga
    assert [x["batch"] for x in c2.sample(base)] == [3, 4]


def test_old_single_batch_meta_format_is_read(tmp_path):
    base = setup(tmp_path)
    [b1] = c2.sample(base)
    old = {k: v for k, v in b1.items() if k not in ("batch", "range")}
    p = base / "coder2_sample.json"
    p.chmod(0o644)
    p.write_text(json.dumps(old))
    meta = c2.load_meta(p)
    assert meta["batches"][0]["batch"] == 1 and meta["batches"][0]["rows"] == b1["rows"]


def test_coding_command_samples_coder2_automatically(tmp_path):
    base = setup(tmp_path, n_em=60, upto=10)
    assert so.main(["coding", str(base), "--upto", "32"]) == 0
    assert len(c2.load_meta(base / "coder2_sample.json")["batches"]) == 1
    assert so.main(["coding", str(base), "--upto", "42"]) == 0
    assert len(c2.load_meta(base / "coder2_sample.json")["batches"]) == 2


def test_kappa_excludes_unreachable_rows(tmp_path):
    base = setup(tmp_path)
    [meta] = c2.sample(base)
    sampled = {str(o) for o, _ in meta["rows"]}
    rows = so.read_coding(base / "coding.csv")
    first_unreach = None
    for r in rows:
        if so.is_blank(r):
            if r["order"] in sampled and first_unreach is None:
                first_unreach = r["order"]
                so.set_code(base / "coding.csv", r["order"], "other", so.UNREACHABLE_CRITERION)
            else:
                so.set_code(base / "coding.csv", r["order"], "E", "savat")
    second = list(csv.DictReader((base / "coding_coder2.csv").open()))
    for i, r in enumerate(second):
        if i == len(second) - 1 and r["order"] != first_unreach:
            r.update(sector="other", criterion=so.UNREACHABLE_CRITERION)   # ikkinchi kodlovchi
        else:
            r.update(sector="other" if r["order"] == first_unreach else "E", criterion="x")
    with (base / "coding_coder2.csv").open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=so.CODING_COLUMNS)
        w.writeheader()
        w.writerows(second)
    r = c2.kappa(base)
    assert (r["sampled"], r["excluded_unreachable"], r["n"]) == (6, 2, 4)
    assert r["agreement"] == 1.0
