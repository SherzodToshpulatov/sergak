"""Sozlamalar (muhit o'zgaruvchilari, SERGAK_API_ prefiksi bilan).

Istisno — platforma qo'shimchalari o'zi o'rnatadigan nomlar (Heroku):
`DATABASE_URL` (Heroku Postgres) va `REDIS_URL` / `KEY_VALUE_URL` (Heroku
Key-Value Store). `SERGAK_API_*` nomi berilgan bo'lsa, u ustun.
"""
from __future__ import annotations

import json
import re
from functools import lru_cache
from typing import Annotated, Literal
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from pydantic import AliasChoices, Field, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

# Aniq origin: sxema://host[:port] — yo'l, so'rov, '*' yo'q.
_ORIGIN = re.compile(r"^(https?)://[a-z0-9.-]+(:[0-9]{1,5})?$")
_WEAK_SSLMODES = {"disable", "allow", "prefer"}


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SERGAK_API_", extra="forbid",
                                      populate_by_name=True,
                                      # xato matnida DATABASE_URL paroli chiqmasin
                                      hide_input_in_errors=True)

    # production (standart) | dev — dev vositalari faqat dev'da va lokal bazada (devmode.py)
    env: Literal["production", "dev"] = "production"
    database_url: str = Field("sqlite:///./sergak_api.db", validation_alias=AliasChoices(
        "SERGAK_API_DATABASE_URL", "DATABASE_URL"))
    redis_url: str = Field("redis://localhost:6379", validation_alias=AliasChoices(
        "SERGAK_API_REDIS_URL", "REDIS_URL", "KEY_VALUE_URL"))
    # Tashqi baza va Redis'ga faqat TLS orqali (Heroku): Postgres — sslmode=require
    # (berilmagan bo'lsa qo'shiladi; disable/allow/prefer — xato), Redis — rediss://.
    require_tls: bool = False
    # Redis TLS sertifikatini tekshirish. Heroku Key-Value Store o'z-o'zidan imzolangan
    # sertifikat beradi — u yerda false (shifrlash qoladi, sertifikat tekshirilmaydi).
    redis_tls_verify: bool = True
    # Worker skan qiladigan joy (vantage). Worker bo'sh qiymat bilan ishga tushmaydi.
    vantage: str = ""
    # IP manzillar HMAC-SHA256(ip_hash_key, ip) ko'rinishida saqlanadi. API bu
    # kalitsiz ishga tushmaydi: IPv4 fazosi kichik, oddiy hash'ni saralab topish mumkin.
    ip_hash_key: str = ""
    rate_limit_per_hour: int = Field(10, ge=1)  # bitta IP'dan soatiga yangi skanlar
    # Butun tizim bo'yicha soatiga yangi web skanlar (barcha IP va domenlar birga).
    global_rate_limit_per_hour: int = Field(100, ge=1)
    # Natijani qayta ishlatish: aynan o'sha host ("www." siz) bo'yicha.
    domain_cooldown_minutes: int = 60
    # Asosiy domen (PSL) bo'yicha soatiga yangi skanlar (subdomenlar yig'indisi).
    domain_quota_per_hour: int = 3
    # Frontend manzil(lar)i: faqat aniq origin'lar ('*' va yo'l — xato). JSON ro'yxat
    # yoki vergul bilan: https://a.example,https://b.example
    cors_origins: Annotated[list[str], NoDecode] = []
    # X-Forwarded-For faqat shunda o'qiladi — oxirgi qiymati (ishonchli proksi qo'shgan).
    trust_proxy: bool = False
    # research hovuziga import (sergak-api import-research). Heroku image'ida false.
    research_import: bool = True
    # research hovuzida guruhdagi anonimlashtirilgan saytlar 1..N-1 bo'lsa,
    # guruh statistikasi qaytarilmaydi (qayta identifikatsiyaga qarshi).
    min_anonymized_per_group: int = 5
    # GET /stats natijasi xotirada (pool, by_sector, rules_version) bo'yicha; 0 — keshsiz
    stats_cache_seconds: int = Field(60, ge=0)
    allowed_ports: list[int] = [80, 443]
    # Sur'at (tarmoq xatti-harakati): bir host'ga (va uning IP manzillariga)
    # ulanishlar orasidagi minimal vaqt; worker'da bir vaqtda bajariladigan skanlar
    # soni; bir host'ga va bir IP'ga bir vaqtda faqat bitta skan (Redis lock) —
    # band bo'lsa job host_lock_defer_seconds ga suriladi.
    per_host_min_interval: float = 1.0
    worker_max_jobs: int = 4
    host_lock_defer_seconds: int = 30
    host_lock_max_tries: int = 20
    # HTTP bosqichidagi vaqtinchalik xato (reset, timeout) bilan yiqilgan skan
    # shuncha soniyadan keyin bir marta qayta navbatga qo'yiladi.
    transient_retry_delay_seconds: int = 60

    @field_validator("cors_origins", mode="before")
    @classmethod
    def _split_origins(cls, v):
        if isinstance(v, str):
            v = v.strip()
            if v.startswith("["):
                return json.loads(v)
            return [x.strip() for x in v.split(",") if x.strip()]
        return v

    @model_validator(mode="after")
    def _check(self) -> "Settings":
        for origin in self.cors_origins:
            if not _ORIGIN.match(origin):
                raise ValueError(f"CORS_ORIGINS: {origin!r} aniq origin emas "
                                 "(kerak: https://domen[:port], '*' va yo'lsiz)")
            if self.require_tls and not origin.startswith("https://"):
                raise ValueError(f"CORS_ORIGINS: {origin!r} — REQUIRE_TLS bilan faqat https")
        self.database_url = normalize_database_url(self.database_url, self.require_tls)
        if self.require_tls and urlsplit(self.redis_url).scheme != "rediss":
            raise ValueError("REDIS_URL: REQUIRE_TLS bilan faqat rediss:// (TLS)")
        return self


def normalize_database_url(url: str, require_tls: bool = False) -> str:
    """Heroku `postgres://` -> `postgresql+psycopg://` (psycopg 3). require_tls
    bo'lsa: sslmode berilmagan — `require` qo'shiladi; disable/allow/prefer — xato."""
    parts = urlsplit(url)
    scheme = parts.scheme
    if scheme in ("postgres", "postgresql"):
        scheme = "postgresql+psycopg"
    if not scheme.startswith("postgresql"):
        if require_tls:
            raise ValueError("DATABASE_URL: REQUIRE_TLS bilan faqat PostgreSQL")
        return url                                 # SQLite va boshqalar — o'zgarishsiz
    if require_tls:
        query = dict(parse_qsl(parts.query, keep_blank_values=True))
        mode = query.get("sslmode")
        if mode is None:
            query["sslmode"] = "require"
        elif mode in _WEAK_SSLMODES:
            raise ValueError(f"DATABASE_URL: sslmode={mode} — REQUIRE_TLS bilan kamida require")
        parts = parts._replace(query=urlencode(query))
    return urlunsplit(parts._replace(scheme=scheme))


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
