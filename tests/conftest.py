"""Testlar tarmoqqa chiqmaydi: research rejimidagi canary tekshiruvi standart
holda muvaffaqiyatli soxta natija qaytaradi. Canary testlari (test_canary.py)
buni o'zi almashtiradi."""
import pytest


@pytest.fixture(autouse=True)
def offline_canaries(monkeypatch):
    from sergak import research
    monkeypatch.setattr(research, "probe", lambda host: {
        "host": host, "ok": True, "reason": None, "issuer": "CN=Test CA", "verified": True})


@pytest.fixture(autouse=True)
def isolated_research_paths(tmp_path, monkeypatch):
    """Research hovuzi va urinishlar jurnalining standart yo'llari test vaqtida
    vaqtinchalik papkaga — testlar repo ichida research/ yaratmasligi uchun."""
    from sergak import research
    monkeypatch.setattr(research, "DEFAULT_POOL", tmp_path / "research" / "pool.jsonl")
    monkeypatch.setattr(research, "DEFAULT_ATTEMPTS", tmp_path / "research" / "attempts.jsonl")
