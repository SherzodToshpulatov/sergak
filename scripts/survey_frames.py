"""uz100 (b): yuklangan manbalardan sektor freymlarini tuzish (studies/uz100/sampling.md §1, §3–§6).

    python scripts/survey_frames.py gov-contacts research/uz100   # G aloqa sahifalari manifesti
    python scripts/survey_frames.py build research/uz100          # freymlar + panel tekshiruvi

Kirish: `<dir>/sources/sources.json` (scripts/survey_sources.py) — har manba id'sining oxirgi
yuklangan fayli. Chiqish (lokal, git'ga kirmaydi): `<dir>/frames/{F,G,T,EM}.csv`,
`frames.json` (hajmlar, chiqarish sabablari, manba xeshlari), `panel_frame_check.json`.

Manba id'lari:
  F  cbu-banks (HTML kartochkalar), cbu-payment-orgs-xlsx (reyestr, "Veb-sayti" ustuni)
  G  gov-vazirliklar, gov-qomitalar, gov-agentliklar, gov-inspeksiyalar (portal toifalari) va
     gov-contacts-<slug> (har tashkilot aloqa sahifasi, "Veb-sayt" maydoni)
  T  otm-list-api (OTM ro'yxati JSON, "website")
  EM tranco-29479-top1m

G birligi (§1, §3, qat'iy): portal ro'yxatidagi havola alohida host bo'lsa — o'sha host;
aks holda tashkilotning portal aloqa sahifasidagi "Veb-sayt" maydoni alohida domen bo'lsa —
o'sha domen; bo'lmasa — portal birligi (portal host'i, bitta birlik, birlashtirilgan
tashkilotlar soni yoziladi). Portal host'i manba URL'idan olinadi (kodda domen yo'q).

Normallashtirish (§6): kichik harf, IDNA (punycode), `www.` olib tashlanadi. `.uz` —
Public Suffix List bo'yicha `.uz` ostidagi ro'yxatga olinadigan domen yoki uning subdomeni.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import html as html_lib
import json
import re
import sys
import zipfile
from pathlib import Path
from urllib.parse import urlsplit
from xml.etree import ElementTree as ET

F_IDS = ("cbu-banks", "cbu-payment-orgs-xlsx")
G_CATEGORIES = {"gov-vazirliklar": "vazirlik", "gov-qomitalar": "qo'mita",
                "gov-agentliklar": "agentlik", "gov-inspeksiyalar": "inspeksiya"}
T_ID = "otm-list-api"
EM_ID = "tranco-29479-top1m"
CONTACTS_PREFIX = "gov-contacts-"

NO_DOMAIN, NON_UZ, DUPLICATE = "no-domain", "non-uz", "duplicate"
# Portal yo'lidagi til bo'lagi (/<til>/<tashkilot>). Ikki harfli tashkilot yo'llari ham bor,
# shuning uchun faqat shu kodlar o'tkazib yuboriladi.
PORTAL_LANGS = frozenset({"oz", "uz", "ru", "en", "qr"})


class FrameError(RuntimeError):
    pass


# ---------- normallashtirish ----------

def normalize_host(value: str | None) -> str | None:
    """Matndagi sayt manzilidan host: sxema, yo'l, port olib tashlanadi; kichik harf, IDNA,
    `www.` siz. Bo'sh yoki host bo'lmasa — None."""
    if not value:
        return None
    s = value.strip().strip("\"'").lower()
    if not s or s in ("-", "—", "yo'q", "нет"):
        return None
    if "://" not in s:
        s = "http://" + s
    try:
        host = urlsplit(s).hostname
    except ValueError:
        return None
    if not host or "." not in host:
        return None
    host = host.rstrip(".")
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    # `www.` faqat qolgan qism public suffix bo'lmasa olib tashlanadi: `www.<suffiks>` —
    # o'zi ro'yxatga olingan domen (Tranco'da bunday domen bor)
    if host.startswith("www.") and _psl_obj().privatesuffix(host[4:]) is not None:
        host = host[4:]
    return host


_psl = None


def _psl_obj():
    global _psl
    if _psl is None:
        from publicsuffixlist import PublicSuffixList
        _psl = PublicSuffixList()
    return _psl


def is_uz(host: str) -> bool:
    """Host PSL bo'yicha `.uz` ostida ro'yxatga olinadigan domen (yoki uning subdomeni)."""
    psl = _psl_obj()
    suffix = psl.publicsuffix(host)
    return bool(suffix) and (suffix == "uz" or suffix.endswith(".uz")) \
        and psl.privatesuffix(host) is not None


# ---------- manbalar ----------

def latest_sources(base: Path) -> dict[str, dict]:
    log = json.loads((base / "sources" / "sources.json").read_text(encoding="utf-8"))
    out: dict[str, dict] = {}
    for e in log:
        out[e["id"]] = e                       # oxirgi yozuv ustun
    return out


def source_path(base: Path, entry: dict) -> Path:
    p = base / "sources" / entry["file"]
    if hashlib.sha256(p.read_bytes()).hexdigest() != entry["sha256"]:
        raise FrameError(f"{entry['id']}: fayl xeshi sources.json dagidan farq qiladi")
    return p


def rsc_text(page: str) -> str:
    """Next.js (app router) sahifasidagi self.__next_f.push([1, "..."]) bo'laklari matni."""
    chunks = re.findall(r'self\.__next_f\.push\(\[1,"(.*?)"\]\)</script>', page, re.S)
    return "".join(json.loads('"' + c + '"') for c in chunks)


def parse_gov_category(page: str) -> list[dict]:
    items = re.findall(r'\{"id":(\d+),"link":"([^"]*)","title":"([^"]*)"\}', rsc_text(page))
    return [{"id": int(i), "link": link, "title": title} for i, link, title in items]


def gov_link(link: str) -> tuple[str | None, str | None]:
    """Portal ro'yxatidagi havola -> (host, birinchi yo'l bo'lagi). Sxemasiz havola ham."""
    s = link.strip()
    if "://" not in s:
        s = "https://" + s.lstrip("/")
    parts = urlsplit(s)
    seg = [x for x in parts.path.split("/") if x]
    if seg and seg[0] in PORTAL_LANGS:
        seg = seg[1:]
    return normalize_host(parts.hostname), (seg[0] if seg else None)


def parse_gov_contacts(page: str) -> str | None:
    """Aloqa sahifasidagi tuzilgan "Veb-sayt" maydoni (code_name: website) qiymati."""
    m = re.search(r'"website":\{"label":"[^"]*","code_name":"website","value":"([^"]*)"\}',
                  rsc_text(page))
    return m.group(1) if m else None


def parse_cbu_banks(page: str) -> list[dict]:
    cards = re.split(r'<div class="col-md-6 col-lg-4 mb_30 sel1">', page)[1:]
    rows = []
    for c in cards:
        title = re.search(r'class="structure__title"[^>]*>(.*?)</div>', c, re.S)
        site = re.search(r'class="structure__link"[^>]*>(.*?)</', c, re.S)
        clean = lambda m: html_lib.unescape(re.sub(r"<[^>]+>", "", m.group(1))).strip() if m else None  # noqa: E731
        rows.append({"name": clean(title), "website": clean(site), "subtype": "bank"})
    if not rows:
        raise FrameError("cbu-banks: kartochka topilmadi (sahifa tuzilmasi o'zgargan?)")
    return rows


_NS = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"


def xlsx_rows(path: Path) -> list[list[str]]:
    """Birinchi varaq qatorlari (standart kutubxona: zip + XML)."""
    z = zipfile.ZipFile(path)
    shared = []
    if "xl/sharedStrings.xml" in z.namelist():
        root = ET.fromstring(z.read("xl/sharedStrings.xml"))
        shared = ["".join(t.text or "" for t in si.iter(_NS + "t")) for si in root.findall(_NS + "si")]
    rows = []
    for r in ET.fromstring(z.read("xl/worksheets/sheet1.xml")).iter(_NS + "row"):
        cells: dict[int, str] = {}
        for c in r.findall(_NS + "c"):
            ref = c.get("r", "")
            col = 0
            for ch in re.match(r"[A-Z]*", ref).group(0):
                col = col * 26 + ord(ch) - 64
            v, t = c.find(_NS + "v"), c.get("t")
            if t == "s" and v is not None:
                text = shared[int(v.text)]
            elif t == "inlineStr":
                text = "".join(x.text or "" for x in c.iter(_NS + "t"))
            else:
                text = v.text if v is not None else ""
            cells[(col or len(cells) + 1) - 1] = (text or "").strip()
        rows.append([cells.get(i, "") for i in range(max(cells) + 1)] if cells else [])
    return rows


def parse_payment_orgs(path: Path) -> list[dict]:
    rows = xlsx_rows(path)
    head = next((i for i, r in enumerate(rows) if any("veb-sayt" in x.lower() for x in r)), None)
    if head is None:
        raise FrameError("cbu-payment-orgs-xlsx: 'Veb-sayti' ustuni topilmadi")
    cols = [x.lower() for x in rows[head]]
    w = next(i for i, x in enumerate(cols) if "veb-sayt" in x)
    n = next(i for i, x in enumerate(cols) if "nomi" in x)
    out = []
    for r in rows[head + 1:]:
        if len(r) > n and r[n]:
            out.append({"name": r[n], "website": r[w] if len(r) > w else "",
                        "subtype": "payment-org"})
    return out


def parse_otm(data: list) -> list[dict]:
    if not isinstance(data, list) or not data or "website" not in data[0]:
        raise FrameError("otm-list-api: kutilgan ro'yxat (website maydoni bilan) emas")
    return [{"name": x.get("name_uz") or x.get("name_en"), "website": x.get("website"),
             "subtype": f"org_type={x.get('org_type')};ownership={x.get('ownership_form')}"}
            for x in data]


# ---------- freymlar ----------

def units_from_orgs(orgs: list[dict], sector: str) -> tuple[list[dict], list[dict]]:
    """Tashkilotlar -> birliklar (host bo'yicha birlashtirilgan) va chiqarilganlar (sabab bilan)."""
    units: dict[str, dict] = {}
    excluded = []
    for o in orgs:
        host = normalize_host(o.get("website"))
        if host is None:
            excluded.append({**o, "reason": NO_DOMAIN})
        elif not is_uz(host):
            excluded.append({**o, "host": host, "reason": NON_UZ})
        elif host in units:
            units[host]["orgs"].append(o["name"])
            units[host]["subtypes"].add(o.get("subtype"))
            excluded.append({**o, "host": host, "reason": DUPLICATE})
        else:
            units[host] = {"sector": sector, "host": host, "orgs": [o["name"]],
                           "subtypes": {o.get("subtype")}, "rule": "website"}
    return list(units.values()), excluded


def build_g(categories: dict[str, list[dict]], contacts: dict[str, str | None],
            portal: str) -> tuple[list[dict], list[dict], dict]:
    """G birliklari. contacts: slug -> "Veb-sayt" qiymati (None: maydon yo'q)."""
    units: dict[str, dict] = {}
    excluded = []
    merged = []
    no_field: list[str] = []
    for cat, items in categories.items():
        for it in items:
            org = {"name": it["title"], "category": cat, "link": it["link"]}
            host, slug = gov_link(it["link"])
            rule = "link-host"
            if host == portal:
                if slug is None:
                    raise FrameError(f"G: portal havolasida tashkilot yo'li yo'q: {it['link']}")
                if slug not in contacts:
                    raise FrameError(f"G: '{slug}' aloqa sahifasi yuklanmagan (gov-contacts)")
                if contacts[slug] is None:
                    # maydon yo'q: rasmiy sayt — ro'yxatdagi portal sahifasining o'zi (§3)
                    host, rule = portal, "portal"
                    org["contacts_website"] = None
                    no_field.append(slug)
                else:
                    site = normalize_host(contacts[slug])
                    host, rule = (site, "contacts-website") if site and site != portal \
                        else (portal, "portal")
            org["slug"] = slug
            if host is None:
                excluded.append({**org, "reason": NO_DOMAIN})
                continue
            if not is_uz(host):
                excluded.append({**org, "host": host, "reason": NON_UZ})
                continue
            if rule == "portal":
                merged.append(org)
            if host in units:
                units[host]["orgs"].append(org["name"])
                units[host]["slugs"].append(slug)
                if rule != "portal":
                    excluded.append({**org, "host": host, "reason": DUPLICATE})
            else:
                units[host] = {"sector": "G", "host": host, "orgs": [org["name"]],
                               "slugs": [slug], "subtypes": {cat}, "rule": rule}
            units[host]["subtypes"].add(cat)
    info = {"organizations": sum(len(v) for v in categories.values()),
            "portal_host_merged": len(merged),
            "unique_portal_slugs": len({o["slug"] for o in merged}),
            "contacts_without_website_field": len(set(no_field)),
            "by_category": {c: len(v) for c, v in categories.items()},
            "rules": {r: sum(1 for u in units.values() if u["rule"] == r)
                      for r in ("link-host", "contacts-website", "portal")}}
    return list(units.values()), excluded, info


def build_em(rows: list[list[str]]) -> list[dict]:
    out = []
    for rank, domain in rows:
        host = normalize_host(domain)
        if host and is_uz(host):
            out.append({"sector": "EM", "host": host, "rank": int(rank)})
    return out


def panel_check(panel: dict, frames: dict[str, list[dict]], g_slugs: set[str]) -> list[dict]:
    """F/T: yangi birlik host'i freymda; G: tashkilot (eski URL'dagi portal yo'li yoki host)
    G freymida. final-host qoidali birlik: host preflight'da — tashkilot bo'yicha tekshiriladi."""
    out = []
    for s in panel["sites"]:
        sec = s.get("sector")
        if sec not in ("F", "G", "T"):
            continue
        host = s["new_unit"].get("host")
        hosts = {u["host"] for u in frames[sec]} | {h for u in frames[sec] for h in u.get("alt_hosts", ())}
        res = {"code": s["code"], "frame": sec, "unit_rule": s["new_unit"]["rule"]}
        if host and host in hosts:
            res.update(status="found", by="host")
        elif sec == "G":
            slugs = set()
            for k in ("old_sn", "old_sx"):
                _, slug = gov_link_path((s.get(k) or {}).get("url", ""))
                if slug:
                    slugs.add(slug)
            hit = sorted(slugs & g_slugs)
            res.update(status="found", by="organization", slug=hit[0]) if hit \
                else res.update(status="not-found")
        else:
            res.update(status="not-found")
        out.append(res)
    return out


def gov_link_path(url: str) -> tuple[str | None, str | None]:
    """Portal sahifasi URL'i (/<til>/<tashkilot>/...) -> (host, tashkilot yo'li)."""
    if not url:
        return None, None
    return gov_link(url)


# ---------- buyruqlar ----------

def contacts_manifest(base: Path) -> list[dict]:
    src = latest_sources(base)
    out = []
    for sid in G_CATEGORIES:
        entry = src[sid]
        portal = normalize_host(urlsplit(entry["final_url"]).hostname)
        lang = urlsplit(entry["final_url"]).path.split("/")[1]       # /<til>/all_ministry/<n>
        for it in parse_gov_category(source_path(base, entry).read_text(encoding="utf-8")):
            host, slug = gov_link(it["link"])
            if host == portal and slug:
                out.append({"id": CONTACTS_PREFIX + slug,
                            "url": f"https://{urlsplit(entry['final_url']).hostname}/{lang}/{slug}/contacts",
                            "note": f"G: {G_CATEGORIES[sid]} aloqa sahifasi (Veb-sayt maydoni)"})
    seen, uniq = set(), []
    for e in out:
        if e["id"] not in seen:
            seen.add(e["id"])
            uniq.append(e)
    return uniq


def strip(u: dict) -> dict:
    return {k: (sorted(x for x in v if x) if isinstance(v, set) else v) for k, v in u.items()}


def build(base: Path, panel_path: Path) -> dict:
    src = latest_sources(base)
    used = {}

    def read(sid, mode="text"):
        if sid not in src:
            raise FrameError(f"manba yuklanmagan: {sid}")
        p = source_path(base, src[sid])
        used[sid] = src[sid]["sha256"]
        return p if mode == "path" else p.read_text(encoding="utf-8")

    frames, excluded, info = {}, {}, {}
    f_orgs = parse_cbu_banks(read("cbu-banks")) + parse_payment_orgs(read("cbu-payment-orgs-xlsx", "path"))
    frames["F"], excluded["F"] = units_from_orgs(f_orgs, "F")
    info["F"] = {"organizations": len(f_orgs),
                 "by_subtype": {t: sum(1 for o in f_orgs if o["subtype"] == t)
                                for t in ("bank", "payment-org")}}

    cats = {G_CATEGORIES[sid]: parse_gov_category(read(sid)) for sid in G_CATEGORIES}
    portal = normalize_host(urlsplit(src["gov-vazirliklar"]["final_url"]).hostname)
    # faqat ro'yxatdagi tashkilotlarga kerakli aloqa sahifalari (jurnaldagi boshqa yozuvlar emas)
    needed = {gov_link(it["link"])[1] for items in cats.values() for it in items
              if gov_link(it["link"])[0] == portal}
    contacts = {slug: parse_gov_contacts(read(CONTACTS_PREFIX + slug))
                for slug in sorted(x for x in needed if x and CONTACTS_PREFIX + x in src)}
    frames["G"], excluded["G"], info["G"] = build_g(cats, contacts, portal)
    g_slugs = {s for u in frames["G"] for s in u["slugs"] if s}

    t_orgs = parse_otm(json.loads(read(T_ID)))
    frames["T"], excluded["T"] = units_from_orgs(t_orgs, "T")
    info["T"] = {"organizations": len(t_orgs)}

    with read(EM_ID, "path").open(newline="") as fh:
        em = build_em(list(csv.reader(fh)))
    other = {u["host"] for s in ("F", "G", "T") for u in frames[s]}
    for u in em:
        u["other_sector_frame"] = u["host"] in other
    frames["EM"] = em
    info["EM"] = {"uz_domains": len(em), "in_other_sector_frame": sum(u["other_sector_frame"] for u in em)}

    panel = json.loads(panel_path.read_text(encoding="utf-8"))
    check = panel_check(panel, frames, g_slugs)

    out = base / "frames"
    out.mkdir(parents=True, exist_ok=True)
    for sec, units in frames.items():
        cols = ["host", "rank", "other_sector_frame"] if sec == "EM" else \
            ["host", "rule", "orgs", "subtypes"]
        with (out / f"{sec}.csv").open("w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(cols)
            for u in units:
                u = strip(u)
                w.writerow(["; ".join(u[c]) if isinstance(u.get(c), list) else u.get(c) for c in cols])
    reasons = {sec: {r: sum(1 for e in ex if e["reason"] == r) for r in (NO_DOMAIN, NON_UZ, DUPLICATE)}
               for sec, ex in excluded.items()}
    summary = {"sources_sha256": used,
               "panel_file_sha256": hashlib.sha256(panel_path.read_bytes()).hexdigest(),
               "sizes": {sec: len(u) for sec, u in frames.items()},
               "excluded": reasons, "info": info,
               "excluded_detail": {sec: [strip(e) for e in ex] for sec, ex in excluded.items()}}
    (out / "frames.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n",
                                     encoding="utf-8")
    (out / "panel_frame_check.json").write_text(json.dumps(check, ensure_ascii=False, indent=2)
                                                + "\n", encoding="utf-8")
    missing = [c for c in check if c["status"] != "found"]
    return {"summary": summary, "check": check, "missing": missing}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("command", choices=("gov-contacts", "build"))
    ap.add_argument("dir", type=Path, help="research/uz100")
    ap.add_argument("--panel", type=Path, default=Path("research/panel-2026-04/panel_units.json"))
    args = ap.parse_args(argv)
    try:
        if args.command == "gov-contacts":
            print(json.dumps({"sources": contacts_manifest(args.dir)}, ensure_ascii=False, indent=2))
            return 0
        r = build(args.dir, args.panel)
    except FrameError as e:
        print(f"XATO: {e}", file=sys.stderr)
        return 2
    s = r["summary"]
    print("hajmlar:", s["sizes"])
    print("chiqarilgan:", s["excluded"])
    print("G:", s["info"]["G"])
    print("panel:", [(c["code"], c["frame"], c["status"], c.get("by")) for c in r["check"]])
    if r["missing"]:
        print("TOPILMADI:", [c["code"] for c in r["missing"]], file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
