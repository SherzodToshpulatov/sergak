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


def setup(tmp_path):
    make_frames(tmp_path, n_em=30)                  # + 2 ta F/T freymidagi domen
    so.write_order(tmp_path)
    so.write_coding(tmp_path, 32)
    return tmp_path


def test_sample_excludes_prefilled_and_hides_codes(tmp_path):
    base = setup(tmp_path)
    rows = so.read_coding(base / "coding.csv")
    so.set_code(base / "coding.csv", next(r["order"] for r in rows if so.is_blank(r)), "E", "savat")
    meta = c2.sample(base)
    assert meta["pool_size"] == 30 and meta["n"] == math.ceil(0.2 * 30) == 6
    pool = [{"order": r["order"], "domain": r["domain"]} for r in rows
            if r["criterion"] != so.OTHER_FRAME_CRITERION]
    expected = sorted(random.Random("20261220:coder2").sample(pool, 6), key=lambda r: int(r["order"]))
    assert meta["rows"] == [[int(r["order"]), r["domain"]] for r in expected]
    out = list(csv.DictReader((base / "coding_coder2.csv").open()))
    assert all(r["sector"] == r["criterion"] == r["note"] == "" for r in out)
    assert meta["rows_sha256"] == c2.list_sha256(out)
    with pytest.raises(c2.Coder2Error):
        c2.sample(base)                             # qayta yozilmaydi


def test_sample_independent_of_primary_codes(tmp_path):
    a = setup(tmp_path / "a")
    b = setup(tmp_path / "b")
    rows = so.read_coding(b / "coding.csv")
    for r in rows:
        if so.is_blank(r):
            so.set_code(b / "coding.csv", r["order"], "M", "nashr")
    assert c2.sample(a)["rows"] == c2.sample(b)["rows"]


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
    meta = c2.sample(base)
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
