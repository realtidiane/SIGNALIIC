"""Configuration lue dans l'environnement. Les secrets n'ont volontairement aucune valeur par défaut."""
import base64
import os
from pathlib import Path


def _key(name: str) -> bytes:
    raw = os.environ.get(name, "")
    try:
        key = base64.b64decode(raw, validate=True)
    except ValueError:
        key = b""
    if len(key) != 32:
        raise RuntimeError(f"{name} doit contenir 32 octets encodés en base64 (voir scripts/init_env.py)")
    return key


DATABASE_URL = os.environ["DATABASE_URL"]
DATA_KEY = _key("DATA_KEY")
AUDIT_KEY = _key("AUDIT_KEY")
SIGNING_KEY = _key("SIGNING_KEY")
APP_URL = os.environ.get("APP_URL", "https://localhost:8443").rstrip("/")
SMTP_HOST = os.environ.get("SMTP_HOST", "")
SMTP_PORT = int(os.environ.get("SMTP_PORT", "1025"))
SMTP_FROM = os.environ.get("SMTP_FROM", "no-reply@signaliic.test")
CLAMAV_HOST = os.environ.get("CLAMAV_HOST", "clamav")
CLAMAV_PORT = int(os.environ.get("CLAMAV_PORT", "3310"))
STORAGE_DIR = Path(os.environ.get("STORAGE_DIR", "/data/attachments"))
DEADLINE_REFERENCE = os.environ.get("DEADLINE_REFERENCE", "detected_at")
if DEADLINE_REFERENCE not in ("detected_at", "created_at"):
    raise RuntimeError("DEADLINE_REFERENCE : detected_at ou created_at")
DEBUG = os.environ.get("DEBUG", "") == "1"
