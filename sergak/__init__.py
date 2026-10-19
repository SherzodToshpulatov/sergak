"""Sergak — veb ilovalar xavfsizligini passiv audit qilish yadrosi."""
__version__ = "0.2.0"

# Aniqlash qoidalari (status/q) versiyasi — shu nomdagi git tegi. Qoidalar
# invarianti (scripts/check_rules_invariant.py) joriy yadro status/q natijasini
# shu teg bilan solishtiradi; tests/test_rules_invariant.py teg mavjudligini
# tekshiradi. API (/scan, /stats) va frontend (profile.json) shu qiymatni oladi.
RULES_VERSION = "rules-v2.0"


def scan(url: str, **kwargs):
    """Qulay kirish nuqtasi: passiv dvigatel bilan bitta URL'ni skan qiladi."""
    from sergak.engine import Engine
    return Engine().scan(url, **kwargs)
