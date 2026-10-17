"""Sergak — veb ilovalar xavfsizligini passiv audit qilish yadrosi."""
__version__ = "0.2.0"


def scan(url: str, **kwargs):
    """Qulay kirish nuqtasi: passiv dvigatel bilan bitta URL'ni skan qiladi."""
    from sergak.engine import Engine
    return Engine().scan(url, **kwargs)
