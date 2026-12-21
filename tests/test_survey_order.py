"""scripts/survey_order.py: tasodifiy tartib va kodlash jadvali (sintetik freymlar)."""
import csv
import json
import random
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import survey_order as so  # noqa: E402


def make_frames(base: Path, n_em: int = 12):
    d = base / "frames"
    d.mkdir(parents=True)
    for sec, n in (("F", 5), ("G", 2), ("T", 7)):
        with (d / f"{sec}.csv").open("w", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["host", "rule", "orgs", "subtypes"])
            for i in range(n):
                w.writerow([f"{sec.lower()}{i}.example.uz", "website", "X", "bank"])
    with (d / "EM.csv").open("w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["host", "rank", "other_sector_frame"])
        for i in range(n_em):                       # Tranco o'rni teskari: tartibga ta'sir qilmasin
            w.writerow([f"em{i:02d}.example.uz", str(1000 - i), "False"])
        w.writerow(["f1.example.uz", "5", "True"])     # bank domeni Tranco'da ham
        w.writerow(["t2.example.uz", "6", "True"])
    (d / "frames.json").write_text("{}")


def test_shuffle_is_protocol_rule():
    hosts = ["c.example.uz", "a.example.uz", "b.example.uz", "d.example.uz"]
    expected = sorted(hosts)
    random.Random("20261220:EM").shuffle(expected)
    assert so.shuffled(hosts, "EM") == expected
    assert so.shuffled(list(reversed(hosts)), "EM") == expected      # kirish tartibidan mustaqil
    assert so.shuffled(hosts, "F") != expected or so.shuffled(hosts, "T") != expected


def test_order_written_once_and_reproducible(tmp_path):
    make_frames(tmp_path)
    path, digest = so.write_order(tmp_path)
    o = json.loads(path.read_text())
    assert {s: v["size"] for s, v in o["sectors"].items()} == {"F": 5, "G": 2, "T": 7, "EM": 14}
    assert o["sectors"]["EM"]["seed"] == "20261220:EM"
    assert sorted(o["sectors"]["EM"]["order"]) == sorted(
        [f"em{i:02d}.example.uz" for i in range(12)] + ["f1.example.uz", "t2.example.uz"])
    assert "rank" not in json.dumps(o["sectors"]["EM"])
    assert so.write_order(tmp_path) == (path, digest)                 # qayta: o'zgarmaydi

    with (tmp_path / "frames" / "T.csv").open("a", newline="") as fh:
        csv.writer(fh).writerow(["new.example.uz", "website", "X", "y"])
    with pytest.raises(so.OrderError):                                 # freym o'zgarsa — yozmaydi
        so.write_order(tmp_path)
    assert so.sha256(path) == digest


def test_duplicate_host_in_frame_rejected(tmp_path):
    make_frames(tmp_path)
    with (tmp_path / "frames" / "F.csv").open("a", newline="") as fh:
        csv.writer(fh).writerow(["f0.example.uz", "website", "X", "bank"])
    with pytest.raises(so.OrderError):
        so.build_order(tmp_path)


def test_coding_batches_keep_existing_codes(tmp_path):
    make_frames(tmp_path)
    so.write_order(tmp_path)
    em = json.loads((tmp_path / "order.json").read_text())["sectors"]["EM"]["order"]

    path, before, after = so.write_coding(tmp_path, 5)
    rows = list(csv.DictReader(path.open()))
    assert (before, after) == (0, 5)
    assert tuple(rows[0]) == so.CODING_COLUMNS
    assert [r["domain"] for r in rows] == em[:5]
    assert all(r["sector"] == r["criterion"] == r["note"] == ""
               for r in rows if not r["domain"].startswith(("f1.", "t2.")))

    rows[0].update(sector="E", criterion="savat", note="")             # kodlovchi to'ldirdi
    with path.open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=so.CODING_COLUMNS)
        w.writeheader()
        w.writerows(rows)

    _, before, after = so.write_coding(tmp_path, 8)                    # keyingi partiya
    rows = list(csv.DictReader(path.open()))
    assert (before, after) == (5, 8)
    assert rows[0]["sector"] == "E" and rows[0]["criterion"] == "savat"
    assert [r["order"] for r in rows] == [str(i) for i in range(1, 9)]
    assert [r["domain"] for r in rows] == em[:8]

    with pytest.raises(so.OrderError):                                 # qisqartirilmaydi
        so.write_coding(tmp_path, 3)
    assert so.write_coding(tmp_path, 99)[2] == 14                      # freym oxirigacha


def test_coding_rejects_tampered_rows(tmp_path):
    make_frames(tmp_path)
    so.write_order(tmp_path)
    path, _, _ = so.write_coding(tmp_path, 3)
    text = path.read_text().splitlines()
    text[1], text[2] = text[2], text[1]
    path.write_text("\n".join(text) + "\n")
    with pytest.raises(so.OrderError):
        so.write_coding(tmp_path, 4)


def test_coding_requires_order(tmp_path):
    make_frames(tmp_path)
    with pytest.raises(so.OrderError):
        so.write_coding(tmp_path, 5)


def test_other_sector_frame_prefilled_in_every_batch(tmp_path):
    make_frames(tmp_path)
    so.write_order(tmp_path)
    em = json.loads((tmp_path / "order.json").read_text())["sectors"]["EM"]["order"]
    path, _, _ = so.write_coding(tmp_path, 1)
    path, _, _ = so.write_coding(tmp_path, 14)          # keyingi partiyada ham
    rows = {r["domain"]: r for r in csv.DictReader(path.open())}
    assert (rows["f1.example.uz"]["sector"], rows["f1.example.uz"]["criterion"],
            rows["f1.example.uz"]["note"]) == ("other", so.OTHER_FRAME_CRITERION, "F")
    assert rows["t2.example.uz"]["note"] == "T"
    assert sum(r["sector"] == "other" for r in rows.values()) == 2
    assert list(rows) == em


def test_prefill_does_not_override_given_code_and_checks_frames(tmp_path):
    make_frames(tmp_path)
    so.write_order(tmp_path)
    em = json.loads((tmp_path / "order.json").read_text())["sectors"]["EM"]["order"]
    path, _, _ = so.write_coding(tmp_path, 14)
    rows = list(csv.DictReader(path.open()))
    i = em.index("f1.example.uz")
    rows[i].update(sector="E", criterion="qo'lda", note="")
    with path.open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=so.CODING_COLUMNS)
        w.writeheader()
        w.writerows(rows)
    so.write_coding(tmp_path, 14)
    assert list(csv.DictReader(path.open()))[i]["sector"] == "E"
    with (tmp_path / "frames" / "G.csv").open("a", newline="") as fh:
        csv.writer(fh).writerow(["new.example.uz", "portal", "X", "y"])
    with pytest.raises(so.OrderError):                 # freym order.json dagidan farq qilsa
        so.write_coding(tmp_path, 14)


# ---------- interaktiv kodlash ----------

def coded_setup(tmp_path, upto=14):
    make_frames(tmp_path)
    so.write_order(tmp_path)
    path, _, _ = so.write_coding(tmp_path, upto)
    return path, so.read_coding(path)


def scripted(answers):
    it = iter(answers)
    return lambda prompt="": next(it)


def test_code_session_writes_each_answer_and_skips_filled(tmp_path):
    path, rows = coded_setup(tmp_path)
    blank = [r for r in rows if so.is_blank(r)]
    assert len(blank) == 12                             # 2 tasi oldindan "other"
    opened = []
    answers = ["z", "e", "", "savat bor", "", "m", "yangiliklar", "izoh", "q"]
    r = so.code_session(tmp_path, ask=scripted(answers), say=lambda *a: None,
                        opener=opened.append)
    assert r == {"coded": 2, "skipped": 10, "quit": True}
    assert opened == [blank[0]["domain"], blank[1]["domain"], blank[2]["domain"]]
    got = {x["order"]: x for x in so.read_coding(path)}
    assert (got[blank[0]["order"]]["sector"], got[blank[0]["order"]]["criterion"]) == ("E", "savat bor")
    assert (got[blank[1]["order"]]["sector"], got[blank[1]["order"]]["note"]) == ("M", "izoh")
    prefilled = [x for x in got.values() if x["criterion"] == so.OTHER_FRAME_CRITERION]
    assert len(prefilled) == 2 and all(x["domain"] not in opened for x in prefilled)

    # davom ettirish: faqat bo'sh qatorlardan boshlanadi
    opened.clear()
    so.code_session(tmp_path, ask=scripted(["q"]), say=lambda *a: None, opener=opened.append)
    assert opened == [blank[2]["domain"]]


def test_code_session_skip_and_return(tmp_path):
    path, rows = coded_setup(tmp_path, upto=3)
    blank = [r for r in rows if so.is_blank(r)]
    n = len(blank)
    answers = ["s"] + ["o", "ma'lumot sayti", ""] * (n - 1) + ["y", "e", "do'kon", ""]
    r = so.code_session(tmp_path, ask=scripted(answers), say=lambda *a: None, opener=lambda d: None)
    assert r["coded"] == n and r["skipped"] == 0
    got = {x["order"]: x for x in so.read_coding(path)}
    assert got[blank[0]["order"]]["sector"] == "E"
    assert all(not so.is_blank(x) for x in got.values())


def test_code_session_skip_left_blank_if_not_returning(tmp_path):
    path, rows = coded_setup(tmp_path, upto=3)
    n = sum(so.is_blank(r) for r in rows)
    answers = ["s"] + ["m", "nashr", ""] * (n - 1) + ["n"]
    r = so.code_session(tmp_path, ask=scripted(answers), say=lambda *a: None, opener=lambda d: None)
    assert r["skipped"] == 1
    assert sum(so.is_blank(x) for x in so.read_coding(path)) == 1


def test_set_code_never_overwrites(tmp_path):
    path, rows = coded_setup(tmp_path)
    o = rows[0]["order"]
    if not so.is_blank(rows[0]):
        o = next(r["order"] for r in rows if so.is_blank(r))
    so.set_code(path, o, "E", "savat")
    with pytest.raises(so.OrderError):
        so.set_code(path, o, "M", "boshqa")
    with pytest.raises(so.OrderError):
        so.set_code(path, o, "X", "y")
    pre = next(r["order"] for r in rows if r["criterion"] == so.OTHER_FRAME_CRITERION)
    with pytest.raises(so.OrderError):
        so.set_code(path, pre, "E", "savat")


def test_code_session_unreachable_key(tmp_path):
    path, rows = coded_setup(tmp_path, upto=3)
    blank = [r for r in rows if so.is_blank(r)]
    answers = ["x", "ERR_CONNECTION_REFUSED"] + ["q"]
    so.code_session(tmp_path, ask=scripted(answers), say=lambda *a: None, opener=lambda d: None)
    got = {x["order"]: x for x in so.read_coding(path)}[blank[0]["order"]]
    assert (got["sector"], got["criterion"], got["note"]) == \
        ("other", so.UNREACHABLE_CRITERION, "ERR_CONNECTION_REFUSED")
