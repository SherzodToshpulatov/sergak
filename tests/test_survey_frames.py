"""scripts/survey_frames.py: freym tuzish (sintetik manbalar; faqat example domenlar)."""
import csv
import hashlib
import json
import sys
import zipfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import survey_frames as sf  # noqa: E402

PORTAL = "portal.example.uz"


# ---------- normallashtirish ----------

@pytest.mark.parametrize("raw,host", [
    ("www.Bank.example.uz", "bank.example.uz"),
    ("https://www.bank.example.uz/uz/", "bank.example.uz"),
    ("bank.example.uz:8443/path?x=1", "bank.example.uz"),
    ("  http://BANK.example.UZ.  ", "bank.example.uz"),
    ("www.example", "www.example"),               # qolgan qism public suffix: `www.` qoladi
    ("www.co.example.uz", "co.example.uz"),
    ("www.example.uz", "example.uz"),
    ("пример.example.uz", "xn--e1afmkfd.example.uz"),
    ("", None), (None, None), ("-", None), ("localhost", None),
])
def test_normalize_host(raw, host):
    assert sf.normalize_host(raw) == host


@pytest.mark.parametrize("host,ok", [
    ("example.uz", True), ("a.example.uz", True), ("x.co.uz", True),
    ("co.uz", False), ("uz", False), ("example.com", False), ("example.university", False),
])
def test_is_uz(host, ok):
    assert sf.is_uz(host) is ok


@pytest.mark.parametrize("link,res", [
    ("https://portal.example.uz/aa/", (PORTAL, "aa")),
    ("portal.example.uz/bbb", (PORTAL, "bbb")),                # sxemasiz
    ("https://portal.example.uz/oz/ccc", (PORTAL, "ccc")),   # til bo'lagi
    ("https://portal.example.uz/dd", (PORTAL, "dd")),          # ikki harfli tashkilot yo'li
    ("sub.portal.example.uz", ("sub.portal.example.uz", None)),
])
def test_gov_link(link, res):
    assert sf.gov_link(link) == res


# ---------- parserlar ----------

def rsc_page(payload: str) -> str:
    chunk = json.dumps(payload)[1:-1]
    return f'<html><script>self.__next_f.push([1,"{chunk}"])</script></html>'


def test_parse_gov_category_and_contacts():
    cat = rsc_page('{"ministry":{"data":[{"id":1,"link":"https://portal.example.uz/a/","title":"A vazirligi"},'
                   '{"id":2,"link":"sub.example.uz","title":"B agentligi"}]}}')
    assert sf.parse_gov_category(cat) == [
        {"id": 1, "link": "https://portal.example.uz/a/", "title": "A vazirligi"},
        {"id": 2, "link": "sub.example.uz", "title": "B agentligi"}]
    page = rsc_page('{"website":{"label":"Veb-sayt","code_name":"website","value":"https://portal.example.uz/a"}}')
    assert sf.parse_gov_contacts(page) == "https://portal.example.uz/a"
    assert sf.parse_gov_contacts(rsc_page('{"phone":"1"}')) is None


def test_parse_cbu_banks():
    card = ('<div class="col-md-6 col-lg-4 mb_30 sel1"><a class="structure" href="/b/">'
            '<div class="structure__title">&quot;{n}&quot; bank</div><ul class="structure__contact">'
            '<li><strong>Vebsite:</strong> <span class="structure__link">{w}</span></li></ul></a></div>')
    page = card.format(n="A", w="www.a.example.uz") + card.format(n="B", w="")
    assert sf.parse_cbu_banks(page) == [
        {"name": '"A" bank', "website": "www.a.example.uz", "subtype": "bank"},
        {"name": '"B" bank', "website": "", "subtype": "bank"}]
    with pytest.raises(sf.FrameError):
        sf.parse_cbu_banks("<html></html>")


def make_xlsx(path: Path, rows: list[list[str]]):
    strings, sheet_rows = [], []
    for ri, row in enumerate(rows, 1):
        cells = []
        for ci, val in enumerate(row):
            if val == "":
                continue
            strings.append(val)
            cells.append(f'<c r="{chr(65 + ci)}{ri}" t="s"><v>{len(strings) - 1}</v></c>')
        sheet_rows.append(f'<row r="{ri}">{"".join(cells)}</row>')
    ns = 'xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"'
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("xl/sharedStrings.xml",
                   f'<sst {ns}>' + "".join(f"<si><t>{s}</t></si>" for s in strings) + "</sst>")
        z.writestr("xl/worksheets/sheet1.xml",
                   f'<worksheet {ns}><sheetData>{"".join(sheet_rows)}</sheetData></worksheet>')


def test_parse_payment_orgs_with_gaps(tmp_path):
    p = tmp_path / "r.xlsx"
    make_xlsx(p, [["", ""], ["REYESTRI"],
                  ["№ t/r", "To‘lov tashkiloti nomi", "Tovar belgisi", "Veb-sayti"],
                  ["1", "A AJ", "A", "www.pay.example.uz"],
                  ["2", "B MChJ", "B", ""],                   # bo'sh katak (r atributi bilan)
                  ["", "", "", ""]])
    assert sf.parse_payment_orgs(p) == [
        {"name": "A AJ", "website": "www.pay.example.uz", "subtype": "payment-org"},
        {"name": "B MChJ", "website": "", "subtype": "payment-org"}]


def test_parse_otm_requires_website_field():
    assert sf.parse_otm([{"name_uz": "U", "website": "u.example.uz", "org_type": 4,
                          "ownership_form": 11}])[0]["website"] == "u.example.uz"
    with pytest.raises(sf.FrameError):
        sf.parse_otm([{"name_uz": "U"}])


# ---------- freym qoidalari ----------

def test_units_from_orgs_reasons():
    orgs = [{"name": "A", "website": "www.a.example.uz", "subtype": "bank"},
            {"name": "A2", "website": "https://a.example.uz/", "subtype": "payment-org"},
            {"name": "B", "website": "", "subtype": "bank"},
            {"name": "C", "website": "c.example.com", "subtype": "bank"}]
    units, excluded = sf.units_from_orgs(orgs, "F")
    assert [(u["host"], u["orgs"], u["subtypes"]) for u in units] == [
        ("a.example.uz", ["A", "A2"], {"bank", "payment-org"})]
    assert [(e["name"], e["reason"]) for e in excluded] == [
        ("A2", sf.DUPLICATE), ("B", sf.NO_DOMAIN), ("C", sf.NON_UZ)]


def test_build_g_strict_rule():
    cats = {"vazirlik": [{"id": 1, "link": "https://portal.example.uz/a/", "title": "A"},
                         {"id": 2, "link": "portal.example.uz/b", "title": "B"},
                         {"id": 3, "link": "https://portal.example.uz/oz/c", "title": "C"}],
            "agentlik": [{"id": 4, "link": "sub.portal.example.uz", "title": "D"}]}
    contacts = {"a": "https://portal.example.uz/a",          # portal -> portal birligi
                "b": "https://www.own.example.uz/",          # alohida domen -> o'sha domen
                "c": None}                                   # maydon yo'q -> portal birligi
    units, excluded, info = sf.build_g(cats, contacts, PORTAL)
    by = {u["host"]: u for u in units}
    assert set(by) == {PORTAL, "own.example.uz", "sub.portal.example.uz"}
    assert by[PORTAL]["rule"] == "portal" and by[PORTAL]["orgs"] == ["A", "C"]
    assert by["own.example.uz"]["rule"] == "contacts-website"
    assert by["sub.portal.example.uz"]["rule"] == "link-host"
    assert info["portal_host_merged"] == 2 and info["contacts_without_website_field"] == 1
    assert info["organizations"] == 4 and excluded == []
    with pytest.raises(sf.FrameError):                     # aloqa sahifasi yuklanmagan
        sf.build_g(cats, {"a": None}, PORTAL)


def test_build_em_keeps_registrable_uz_with_rank():
    rows = [["1", "example.com"], ["2", "a.example.uz"], ["3", "co.uz"], ["4", "www.b.example.uz"]]
    assert sf.build_em(rows) == [{"sector": "EM", "host": "a.example.uz", "rank": 2},
                                 {"sector": "EM", "host": "b.example.uz", "rank": 4}]


def test_panel_check_host_and_organization():
    frames = {"F": [{"host": "pay.example.uz"}], "T": [{"host": "u.example.uz"}], "G": [{"host": PORTAL}]}
    panel = {"sites": [
        {"code": "P1", "sector": "F", "new_unit": {"host": "pay.example.uz", "rule": "host"}},
        {"code": "P2", "sector": "G", "new_unit": {"host": "tax.example.uz", "rule": "own-domain"},
         "old_sn": {"url": "https://portal.example.uz/oz/tax"}, "old_sx": {"url": "https://portal.example.uz/oz/tax"}},
        {"code": "P3", "sector": "G", "new_unit": {"host": None, "rule": "final-host"},
         "old_sn": {"url": "https://edu.example.uz"}, "old_sx": {"url": "https://portal.example.uz/oz/edu"}},
        {"code": "P4", "sector": "T", "new_unit": {"host": "x.example.uz", "rule": "host"}},
        {"code": "P5", "sector": "M", "new_unit": {"host": "m.example.uz", "rule": "host"}}]}
    res = {c["code"]: c for c in sf.panel_check(panel, frames, {"tax", "edu"})}
    assert set(res) == {"P1", "P2", "P3", "P4"}                     # M tekshirilmaydi
    assert (res["P1"]["status"], res["P1"]["by"]) == ("found", "host")
    assert (res["P2"]["status"], res["P2"]["by"], res["P2"]["slug"]) == ("found", "organization", "tax")
    assert (res["P3"]["status"], res["P3"]["slug"]) == ("found", "edu")
    assert res["P4"]["status"] == "not-found"


# ---------- butun jarayon ----------

def test_build_end_to_end(tmp_path):
    base = tmp_path / "uz100"
    files = {}

    def add(sid, name, data: bytes, final_url):
        p = base / "sources" / sid / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        files[sid] = {"id": sid, "file": f"{sid}/{name}", "sha256": hashlib.sha256(data).hexdigest(),
                      "final_url": final_url}

    bank = ('<div class="col-md-6 col-lg-4 mb_30 sel1"><div class="structure__title">A</div>'
            '<span class="structure__link">www.a.example.uz</span></div>')
    add("cbu-banks", "b.html", bank.encode(), "https://cb.example/banks/")
    make_xlsx(tmp_path / "p.xlsx", [["Nomi", "Veb-sayti"], ["P", "p.example.com"]])
    add("cbu-payment-orgs-xlsx", "p.xlsx", (tmp_path / "p.xlsx").read_bytes(), "https://cb.example/p.xlsx")
    for sid in sf.G_CATEGORIES:
        payload = '{"data":[{"id":1,"link":"https://portal.example.uz/tax/","title":"X qomitasi"}]}' \
            if sid == "gov-vazirliklar" else '{"data":[]}'
        add(sid, "c.html", rsc_page(payload).encode(), f"https://{PORTAL}/oz/all_ministry/1")
    add("gov-contacts-tax", "c.html",
        rsc_page('{"website":{"label":"Veb-sayt","code_name":"website","value":"https://portal.example.uz/tax"}}').encode(),
        f"https://{PORTAL}/oz/tax/contacts")
    add("otm-list-api", "u.json", json.dumps([{"name_uz": "U", "website": "u.example.uz"}]).encode(),
        "https://edu.example/api")
    add("tranco-29479-top1m", "t.csv", b"1,a.example.uz\n2,shop.example.uz\n3,example.com\n",
        "https://t.example/1")
    (base / "sources" / "sources.json").write_text(json.dumps(list(files.values())))
    panel = tmp_path / "panel.json"
    panel.write_text(json.dumps({"sites": [
        {"code": "P1", "sector": "G", "new_unit": {"host": "tax.example.uz", "rule": "own-domain"},
         "old_sn": {"url": "https://portal.example.uz/oz/tax"}, "old_sx": {"url": ""}}]}))

    r = sf.build(base, panel)
    s = r["summary"]
    assert s["sizes"] == {"F": 1, "G": 1, "T": 1, "EM": 2}
    assert s["excluded"]["F"] == {"no-domain": 0, "non-uz": 1, "duplicate": 0}
    assert s["info"]["G"]["portal_host_merged"] == 1
    assert s["info"]["EM"]["in_other_sector_frame"] == 1           # bank domeni Tranco'da ham
    assert r["missing"] == [] and r["check"][0]["by"] == "organization"
    rows = list(csv.DictReader((base / "frames" / "EM.csv").open()))
    assert rows[0] == {"host": "a.example.uz", "rank": "1", "other_sector_frame": "True"}
    assert json.loads((base / "frames" / "panel_frame_check.json").read_text())[0]["status"] == "found"

    # manba fayli o'zgarsa — to'xtaydi
    (base / "sources" / "cbu-banks" / "b.html").write_text("o'zgartirildi")
    with pytest.raises(sf.FrameError):
        sf.build(base, panel)
