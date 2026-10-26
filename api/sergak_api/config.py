"""Sozlamalar (muhit o'zgaruvchilari, SERGAK_API_ prefiksi bilan)."""
from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SERGAK_API_", extra="forbid")

    # production (standart) | dev — dev vositalari faqat dev'da va lokal bazada (devmode.py)
    env: Literal["production", "dev"] = "production"
    database_url: str = "sqlite:///./sergak_api.db"
    redis_url: str = "redis://localhost:6379"
    # Worker skan qiladigan joy (vantage). Worker bo'sh qiymat bilan ishga tushmaydi.
    vantage: str = ""
    # IP manzillar HMAC-SHA256(ip_hash_key, ip) ko'rinishida saqlanadi. API bu
    # kalitsiz ishga tushmaydi: IPv4 fazosi kichik, oddiy hash'ni saralab topish mumkin.
    ip_hash_key: str = ""
    rate_limit_per_hour: int = 10              # bitta IP'dan soatiga yangi skanlar
    # Natijani qayta ishlatish: aynan o'sha host ("www." siz) bo'yicha.
    domain_cooldown_minutes: int = 60
    # Asosiy domen (PSL) bo'yicha soatiga yangi skanlar (subdomenlar yig'indisi).
    domain_quota_per_hour: int = 3
    cors_origins: list[str] = []               # frontend manzil(lar)i
    trust_proxy: bool = False                  # X-Forwarded-For faqat shunda o'qiladi
    # research hovuzida guruhdagi anonimlashtirilgan saytlar 1..N-1 bo'lsa,
    # guruh statistikasi qaytarilmaydi (qayta identifikatsiyaga qarshi).
    min_anonymized_per_group: int = 5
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


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
