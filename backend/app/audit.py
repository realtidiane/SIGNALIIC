"""Journal d'audit chaîné : chaque entrée porte le HMAC de son contenu et de l'empreinte précédente."""
import base64
import hashlib
import hmac
import json
from datetime import timezone

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from . import clock, config
from .models import AuditLog

GENESIS = "0" * 64
_signer = Ed25519PrivateKey.from_private_bytes(config.SIGNING_KEY)


def entry_dict(e: AuditLog) -> dict:
    return {"at": e.at.astimezone(timezone.utc).isoformat(), "user_id": str(e.user_id or ""),
            "org_id": str(e.org_id or ""), "action": e.action, "target": e.target, "ip": e.ip,
            "detail": e.detail, "prev_hash": e.prev_hash}


def _canonical(body: dict) -> bytes:
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def compute_hash(e: AuditLog) -> str:
    return hmac.new(config.AUDIT_KEY, _canonical(entry_dict(e)), hashlib.sha256).hexdigest()


def log(db: Session, action: str, *, user=None, org_id=None, target="", ip="", detail=None) -> None:
    """Ajoute une entrée dans la transaction courante (à valider par l'appelant)."""
    db.execute(text("SELECT pg_advisory_xact_lock(424242)"))  # sérialise la chaîne
    prev = db.scalar(select(AuditLog.hash).order_by(AuditLog.id.desc()).limit(1)) or GENESIS
    entry = AuditLog(at=clock.now(), user_id=user.id if user else None,
                     org_id=org_id or (user.org_id if user else None), action=action, target=str(target), ip=ip,
                     detail=detail or {}, prev_hash=prev)
    entry.hash = compute_hash(entry)
    db.add(entry)
    db.flush()


def verify(db: Session) -> dict:
    prev, count = GENESIS, 0
    for e in db.scalars(select(AuditLog).order_by(AuditLog.id).execution_options(yield_per=500)):
        if e.prev_hash != prev or not hmac.compare_digest(e.hash, compute_hash(e)):
            return {"valid": False, "count": count, "first_invalid_id": e.id, "head": prev}
        prev, count = e.hash, count + 1
    return {"valid": True, "count": count, "first_invalid_id": None, "head": prev}


def signed_export(db: Session) -> dict:
    """Instantané signé Ed25519 ; conservé hors serveur, il révèle aussi les troncatures."""
    check = verify(db)
    entries = [{"id": e.id, **entry_dict(e), "hash": e.hash}
               for e in db.scalars(select(AuditLog).order_by(AuditLog.id))]
    body = {"generated_at": clock.now().isoformat(), "verification": check, "entries": entries}
    return {**body, "signature": base64.b64encode(_signer.sign(_canonical(body))).decode(),
            "public_key": base64.b64encode(_signer.public_key().public_bytes_raw()).decode()}


def check_export(export: dict, db: Session | None = None) -> list[str]:
    """Vérifie la signature d'un export et, avec une base, que ses entrées y figurent toujours."""
    try:
        body = {k: export[k] for k in ("generated_at", "verification", "entries")}
        _signer.public_key().verify(base64.b64decode(export["signature"]), _canonical(body))
    except Exception:
        return ["signature invalide"]
    if db is None:
        return []
    present = set(db.scalars(select(AuditLog.hash)))
    return [f"entrée {e['id']} absente de la base" for e in export["entries"] if e["hash"] not in present]
