"""Crée .env à partir de .env.example avec des secrets aléatoires. N'écrase jamais un .env existant."""
import base64
import secrets
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[1]
target = root / ".env"
if target.exists():
    sys.exit(".env existe déjà : rien n'a été modifié.")


def key() -> str:
    return base64.b64encode(secrets.token_bytes(32)).decode()


values = {"DB_OWNER_PASSWORD": secrets.token_hex(16), "APP_DB_PASSWORD": secrets.token_hex(16), "DATA_KEY": key(),
          "AUDIT_KEY": key(), "SIGNING_KEY": key(), "DEMO_PASSWORD": "Sic-" + secrets.token_urlsafe(14),
          "SEED_DEMO": "true"}
lines = []
for line in (root / ".env.example").read_text(encoding="utf-8").splitlines():
    name = line.split("=", 1)[0]
    lines.append(f"{name}={values[name]}" if name in values else line)
target.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
print(".env créé. Le mot de passe des comptes de démonstration est la valeur DEMO_PASSWORD de ce fichier.")
