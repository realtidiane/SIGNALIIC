"""Horloge injectable : tout calcul temporel passe par now(), les tests remplacent `source`."""
from datetime import datetime, timezone


def _utc() -> datetime:
    return datetime.now(timezone.utc)


source = _utc


def now() -> datetime:
    return source()
