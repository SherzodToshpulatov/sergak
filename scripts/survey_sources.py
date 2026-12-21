"""uz100 (a): freym manbalarini yuklab olish va qayd etish (studies/uz100/sampling.md §3, §10).

    python scripts/survey_sources.py research/uz100/sources_manifest.json

Manifest (lokal, git'ga kirmaydi — manba URL'larida tadqiqot birliklarining domenlari bor):

    {"sources": [{"id": "cbu-banks", "url": "https://..."}, ...]}

Har manba `<manifest papkasi>/sources/<id>/` ga xom holda yoziladi; `sources.json` ga
url, yakuniy url, status, Content-Type, UTC vaqt, hajm va SHA-256 qo'shiladi.
Bir manba ikki marta yuklansa, avvalgi fayl o'chirilmaydi: yangi yozuv vaqt belgisi bilan
qo'shiladi (`<id>/<UTC>-<fayl nomi>`). `expect_sha256` berilsa va mos kelmasa — skript
to'xtaydi (masalan, Tranco ro'yxati §5 dagi xesh bilan).

So'rovlar oddiy GET, Sergak passiv UA bilan, bir host'ga kamida 1 s oraliq
(`HostRateLimiter`), SSRF himoyasi (`netguard`).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote, urlsplit

from sergak.collectors import netguard
from sergak.collectors.http import USER_AGENT
from sergak.collectors.ratelimit import HostRateLimiter

TIMEOUT = 120.0
MAX_BYTES = 512 * 1024 * 1024


class HashMismatch(RuntimeError):
    pass


def safe_name(url: str, content_type: str | None) -> str:
    """URL'dan fayl nomi: oxirgi yo'l bo'lagi, xavfsiz belgilar; bo'sh bo'lsa index.<ext>."""
    last = unquote(urlsplit(url).path.rstrip("/").rsplit("/", 1)[-1])
    name = re.sub(r"[^A-Za-z0-9._-]+", "_", last).strip("._")
    if not name:
        name = "index"
    if "." not in name:
        ct = (content_type or "").split(";")[0].strip().lower()
        name += {"text/html": ".html", "text/csv": ".csv", "application/json": ".json",
                 "application/zip": ".zip"}.get(ct, ".bin")
    return name


def fetch(client, source: dict, out_dir: Path, limiter: HostRateLimiter, *,
          now=lambda: datetime.now(timezone.utc)) -> dict:
    url = source["url"]
    netguard.check_url(url)
    host = urlsplit(url).hostname
    limiter.before(host)
    try:
        resp = client.get(url)
    finally:
        limiter.after(host)
    resp.raise_for_status()
    body = resp.content
    if len(body) > MAX_BYTES:
        raise RuntimeError(f"{source['id']}: {len(body)} bayt — chegaradan katta")
    digest = hashlib.sha256(body).hexdigest()
    expected = source.get("expect_sha256")
    if expected and expected != digest:
        raise HashMismatch(f"{source['id']}: SHA-256 {digest} != kutilgan {expected}")
    when = now()
    stamp = when.strftime("%Y%m%dT%H%M%SZ")
    ctype = resp.headers.get("content-type")
    target = out_dir / source["id"] / f"{stamp}-{safe_name(str(resp.url), ctype)}"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(body)
    return {"id": source["id"], "url": url, "final_url": str(resp.url),
            "status": resp.status_code, "content_type": ctype,
            "fetched_at": when.isoformat(timespec="seconds"), "bytes": len(body),
            "sha256": digest, "file": str(target.relative_to(out_dir)),
            "expect_sha256": expected, "note": source.get("note")}


def run(manifest_path: Path, *, client=None, limiter=None, only=None) -> list[dict]:
    import httpx
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    out_dir = manifest_path.parent / "sources"
    log_path = out_dir / "sources.json"
    log = json.loads(log_path.read_text(encoding="utf-8")) if log_path.exists() else []
    client = client or httpx.Client(headers={"User-Agent": USER_AGENT}, timeout=TIMEOUT,
                                    follow_redirects=True)
    limiter = limiter or HostRateLimiter()
    added = []
    for source in manifest["sources"]:
        if only and source["id"] not in only:
            continue
        entry = fetch(client, source, out_dir, limiter)
        log.append(entry)
        added.append(entry)
        out_dir.mkdir(parents=True, exist_ok=True)
        log_path.write_text(json.dumps(log, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return added


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("manifest", type=Path)
    ap.add_argument("--only", nargs="*", help="faqat shu id'lar")
    args = ap.parse_args(argv)
    try:
        for e in run(args.manifest, only=set(args.only) if args.only else None):
            print(f"{e['id']}: {e['status']} {e['bytes']} bayt sha256={e['sha256']}")
    except HashMismatch as e:
        print(f"TO'XTADI: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
