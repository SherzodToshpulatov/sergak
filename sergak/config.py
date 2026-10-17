"""Konfiguratsiya: sergak.toml (ixtiyoriy).

    [research]
    canaries = ["www.google.com", "www.wikipedia.org", "www.digicert.com"]

Fayl --config bilan beriladi; berilmasa joriy papkadagi ./sergak.toml
o'qiladi; u ham bo'lmasa standart qiymatlar ishlatiladi. Noma'lum bo'lim va
kalitlarda qat'iy (xato yozilgan kalit jim e'tiborsiz qolmasligi uchun).
"""
from __future__ import annotations

import sys
from pathlib import Path

DEFAULT_PATH = Path("sergak.toml")

# Canary: research skani oldidan tekshiruvli TLS ulanishi bilan sinaladigan,
# ma'lum yaroqli saytlar. Turli CA'lar (Google Trust Services, Let's Encrypt,
# DigiCert) — bitta CA muammosi hamma canary'ni bir xil yiqitmasligi uchun.
DEFAULT_CANARIES = ("www.google.com", "www.wikipedia.org", "www.digicert.com")

_SCHEMA = {"research": {"canaries"}}


class ConfigError(ValueError):
    pass


def _toml():
    if sys.version_info >= (3, 11):
        import tomllib
        return tomllib
    import tomli
    return tomli


def load(path: str | Path | None = None) -> dict:
    """Konfiguratsiya (standart qiymatlar bilan to'ldirilgan)."""
    cfg = {"research": {"canaries": list(DEFAULT_CANARIES)}}
    if path is None:
        if not DEFAULT_PATH.exists():
            return cfg
        path = DEFAULT_PATH
    path = Path(path)
    try:
        raw = _toml().loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as e:
        raise ConfigError(f"konfiguratsiya fayli topilmadi: {path}") from e
    except ValueError as e:                     # TOMLDecodeError
        raise ConfigError(f"{path}: TOML xatosi: {e}") from e

    for section, values in raw.items():
        if section not in _SCHEMA or not isinstance(values, dict):
            raise ConfigError(f"{path}: noma'lum bo'lim [{section}]")
        unknown = sorted(set(values) - _SCHEMA[section])
        if unknown:
            raise ConfigError(f"{path}: [{section}] da noma'lum kalitlar {unknown}")
        cfg[section].update(values)

    canaries = cfg["research"]["canaries"]
    if (not isinstance(canaries, list) or not canaries
            or not all(isinstance(h, str) and h.strip() for h in canaries)):
        raise ConfigError(f"{path}: research.canaries — bo'sh bo'lmagan host nomlari ro'yxati bo'lishi kerak")
    cfg["research"]["canaries"] = [h.strip() for h in canaries]
    return cfg
