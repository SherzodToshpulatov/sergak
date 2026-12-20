"""Sergak — veb ilovalar xavfsizligini passiv audit qilish yadrosi."""
__version__ = "0.5.0"

# Aniqlash qoidalari (status/q) versiyasi — shu nomdagi git tegi (reliz
# commit'ida qo'yiladi). API (/scan, /stats) va frontend (profile.json) shu
# qiymatni oladi.
#   rules-v2.1 — asosiy o'lchov https://<host>/, alohida HTTP tekshiruvi
#                (https_redirect), HTTPS'siz sayt — TLS missing (DECISIONS.md, 54)
#   rules-v2.2 — HTTP tekshiruvida host unreachable — https_redirect taalluqli
#                emas (DECISIONS.md, 56)
#   rules-v2.3 — SPF domeni CNAME va DMARC majburiy — spf taalluqli emas
#                (DECISIONS.md, 63)
#   rules-v2.3.1 — v2.3 doirasida: CNAME TXT javobining zanjiridan, TXT xato —
#                SPF o'lchanmagan (rules-v2.3 tegi push qilingan — ko'chirilmaydi)
#   rules-v2.4 — takroriy/vergulli XFO va XCTO brauzer algoritmlari bo'yicha
#                (HTML, Fetch §3.6), RFC 5746'siz server — bitta legacy qayta
#                urinish va tls_protocol q = 0.5, challenge sahifasi —
#                valid = False (DECISIONS.md, 103)
RULES_VERSION = "rules-v2.4"
# Qoidalar invarianti (scripts/check_rules_invariant.py) joriy yadro status/q
# natijasini shu teg bilan solishtiradi (review/, korpus). Yangi qoidalar
# versiyasi chiqqanda — uning tegi; v2.0 -> v2.1 farqlari DECISIONS.md da.
RULES_BASELINE = "rules-v2.4"


def scan(url: str, **kwargs):
    """Qulay kirish nuqtasi: passiv dvigatel bilan bitta URL'ni skan qiladi."""
    from sergak.engine import Engine
    return Engine().scan(url, **kwargs)
