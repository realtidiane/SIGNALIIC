"""Déclarations d'incident. Toute lecture passe par get_incident(), qui impose l'organisation de la session."""
import hashlib
import re
import secrets
import uuid
from datetime import timedelta
from urllib.parse import quote

from fastapi import APIRouter, Depends, File, HTTPException, Request, Response, UploadFile
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import audit, clock, config, deadlines, files, pdf
from ..db import get_db
from ..models import (Attachment, AuditLog, Incident, IncidentAction, IncidentContact, IncidentImpact, IncidentSystem,
                      IncidentValidation, User)
from ..schemas import IncidentIn, ReviewIn
from ..security import client_ip, current_user, require

router = APIRouter(prefix="/api/incidents", tags=["incidents"])
EDITABLE = ("draft", "correction_requested")
MAX_ATTACHMENTS = 10


def get_incident(db: Session, user: User, incident_id: uuid.UUID, lock: bool = False) -> Incident:
    query = select(Incident).where(Incident.id == incident_id, Incident.org_id == user.org_id)
    incident = db.scalar(query.with_for_update() if lock else query)
    if not incident:  # 404 et non 403 : ne pas révéler l'existence d'un incident d'une autre organisation
        raise HTTPException(404, "Incident introuvable.")
    return incident


def summary(incident: Incident, warning_hours: int) -> dict:
    return {"id": str(incident.id), "reference": incident.reference, "title": incident.title, "type": incident.type,
            "severity": incident.severity, "status": incident.status, "detected_at": incident.detected_at,
            "created_at": incident.created_at, "author": incident.author.full_name,
            "deadline": deadlines.status_of(incident, warning_hours)}


def detail(db: Session, user: User, i: Incident) -> dict:
    own = i.created_by == user.id and user.role == "declarant"
    return {
        **summary(i, deadlines.settings(db)["warning_hours"]),
        "started_at": i.started_at, "description": i.description, "submitted_at": i.submitted_at,
        "validated_at": i.validated_at, "transmitted_at": i.transmitted_at, "organization": i.org.name,
        "systems": [{k: getattr(s, k) for k in ("name", "system_type", "ip_address", "applications", "services")}
                    for s in i.systems],
        "impact": {k: getattr(i.impact, k) for k in
                   ("availability", "confidentiality", "integrity", "users_affected", "consequences")}
        if i.impact else None,
        "actions": {a.kind: a.description for a in i.actions},
        "contacts": {c.kind: {"name": c.name, "email": c.email, "phone": c.phone} for c in i.contacts},
        "attachments": [{"id": str(a.id), "name": a.original_name, "size": a.size, "mime": a.mime,
                         "created_at": a.created_at} for a in i.attachments],
        "validations": [{"decision": v.decision, "comment": v.comment, "user": v.user.full_name, "at": v.created_at}
                        for v in i.validations],
        # Droits calculés par le serveur ; chaque route les revérifie.
        "can": {"edit": own and i.status in EDITABLE,
                "review": user.role == "rssi" and i.status == "submitted",
                "transmit": user.role == "rssi" and i.status == "validated",
                "close": user.role == "rssi" and i.status in ("transmitted", "rejected"),
                "attach": (own and i.status in EDITABLE) or (user.role == "rssi" and i.status != "closed")},
    }


def apply(db: Session, incident: Incident, data: IncidentIn) -> list[str]:
    """Applique les seuls champs envoyés ; chaque section envoyée remplace la précédente."""
    sent = data.model_fields_set
    limit = clock.now() + timedelta(minutes=5)
    for name in ("detected_at", "started_at"):
        value = getattr(data, name)
        if value and value > limit:
            raise HTTPException(422, "Une date ne peut pas être dans le futur.")
        if name in sent:
            setattr(incident, name, value)
    for name in ("title", "type", "severity", "description"):
        if name in sent and getattr(data, name) is not None:
            setattr(incident, name, getattr(data, name))
    if data.systems is not None:
        incident.systems = [IncidentSystem(**s.model_dump()) for s in data.systems]
    if data.impact is not None:
        if incident.impact is None:
            incident.impact = IncidentImpact()
        for key, value in data.impact.model_dump().items():
            setattr(incident.impact, key, value)
    if data.actions is not None:
        existing = {a.kind: a for a in incident.actions}
        for kind, description in data.actions.model_dump().items():
            if kind in existing:
                existing[kind].description = description
            else:
                incident.actions.append(IncidentAction(kind=kind, description=description))
    if data.contacts is not None:
        existing = {c.kind: c for c in incident.contacts}
        for kind, values in data.contacts.model_dump().items():
            contact = existing.get(kind)
            if not contact:
                contact = IncidentContact(kind=kind)
                incident.contacts.append(contact)
            for key, value in values.items():
                setattr(contact, key, value)
    incident.updated_at = clock.now()
    deadlines.refresh(db, incident)
    return sorted(sent)


@router.get("")
def list_incidents(status: str | None = None, severity: str | None = None, q: str = "",
                   user: User = Depends(current_user), db: Session = Depends(get_db)):
    query = select(Incident).where(Incident.org_id == user.org_id)
    if status:
        query = query.where(Incident.status == status)
    if severity:
        query = query.where(Incident.severity == severity)
    if q:
        query = query.where(Incident.title.icontains(q[:100], autoescape=True)
                            | Incident.reference.icontains(q[:100], autoescape=True))
    warning = deadlines.settings(db)["warning_hours"]
    return [summary(i, warning) for i in db.scalars(query.order_by(Incident.created_at.desc()).limit(200))]


@router.post("", status_code=201)
def create(data: IncidentIn, request: Request, user: User = Depends(require("declarant")),
           db: Session = Depends(get_db)):
    now = clock.now()
    incident = Incident(org_id=user.org_id, created_by=user.id, created_at=now, status="draft", severity="low",
                        title="", type="", description="",
                        reference=f"INC-{now.year}-{secrets.token_hex(4).upper()}")
    apply(db, incident, data)
    db.add(incident)
    db.flush()
    audit.log(db, "incident_created", user=user, target=incident.id, ip=client_ip(request))
    db.commit()
    db.refresh(incident)
    return detail(db, user, incident)


@router.get("/{incident_id}")
def read(incident_id: uuid.UUID, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    incident = get_incident(db, user, incident_id)
    audit.log(db, "incident_viewed", user=user, target=incident.id, ip=client_ip(request))
    db.commit()
    return detail(db, user, incident)


def own_editable(db: Session, user: User, incident_id: uuid.UUID) -> Incident:
    incident = get_incident(db, user, incident_id, lock=True)
    if incident.created_by != user.id:
        raise HTTPException(403, "Seul l'auteur peut modifier cette déclaration.")
    if incident.status not in EDITABLE:
        raise HTTPException(409, "La déclaration n'est plus modifiable.")
    return incident


SEVERITY_LABELS = {"low": "faible", "medium": "moyenne", "high": "élevée", "critical": "critique"}


def iso(value) -> str | None:
    return value.isoformat() if value else None


def sensitive_changes(incident: Incident, before: dict) -> dict:
    """Changements qui touchent l'obligation légale : gravité et date de détection."""
    changes = {}
    if incident.severity != before["severity"]:
        changes["severity"] = {"from": before["severity"], "to": incident.severity}
    if incident.detected_at != before["detected_at"]:
        changes["detected_at"] = {"from": iso(before["detected_at"]), "to": iso(incident.detected_at)}
    return changes


def alert_rssi(db: Session, incident: Incident, before: dict, changes: dict) -> None:
    """Prévient le RSSI : gravité abaissée ou détection déplacée sur une déclaration soumise au délai."""
    serious = deadlines.settings(db)["serious_severities"]
    lowered = "severity" in changes and before["severity"] in serious and incident.severity not in serious
    moved = ("detected_at" in changes and config.DEADLINE_REFERENCE == "detected_at"
             and incident.deadline_at is not None)
    if not (lowered or moved):
        return
    parts = []
    if lowered:
        parts.append(f"gravité abaissée ({SEVERITY_LABELS[before['severity']]} → "
                     f"{SEVERITY_LABELS[incident.severity]})")
    if moved:
        parts.append("date de détection modifiée")
    message = (" et ".join(parts) + " par le déclarant. L'échéance légale est conservée "
               f"(le {deadlines.dakar_time(incident.deadline_at)}, heure de Dakar) : à vérifier.")
    deadlines.notify(db, incident, deadlines.recipients(db, incident.org_id, "rssi"),
                     f"sensitive_change_{int(clock.now().timestamp())}", message)


@router.patch("/{incident_id}")
def update(incident_id: uuid.UUID, data: IncidentIn, request: Request, user: User = Depends(require("declarant")),
           db: Session = Depends(get_db)):
    incident = own_editable(db, user, incident_id)
    before = {"severity": incident.severity, "detected_at": incident.detected_at}
    changed = apply(db, incident, data)
    changes = sensitive_changes(incident, before)
    # L'ancienne et la nouvelle valeur sont gardées dans le journal chaîné, pas seulement le nom du champ.
    audit.log(db, "incident_updated", user=user, target=incident.id, ip=client_ip(request),
              detail={"fields": changed, **({"changes": changes} if changes else {})})
    alert_rssi(db, incident, before, changes)
    db.commit()
    db.refresh(incident)
    return detail(db, user, incident)


def missing_fields(i: Incident) -> list[str]:
    contacts = {c.kind: c for c in i.contacts}
    checks = {
        "nom de l'incident": i.title, "type": i.type, "date de détection": i.detected_at,
        "description": i.description, "au moins un système concerné": i.systems, "impact": i.impact,
        "actions entreprises": any(a.kind == "taken" and a.description for a in i.actions),
        "responsable de l'incident": contacts.get("owner") and contacts["owner"].name and contacts["owner"].email,
    }
    return [name for name, value in checks.items() if not value]


@router.post("/{incident_id}/submit")
def submit(incident_id: uuid.UUID, request: Request, user: User = Depends(require("declarant")),
           db: Session = Depends(get_db)):
    incident = own_editable(db, user, incident_id)
    missing = missing_fields(incident)
    if missing:
        raise HTTPException(422, "Champs manquants : " + ", ".join(missing) + ".")
    incident.status, incident.submitted_at = "submitted", clock.now()
    deadlines.notify(db, incident, deadlines.recipients(db, user.org_id, "rssi"),
                     f"submitted_{int(clock.now().timestamp())}", "déclaration à valider.")
    audit.log(db, "incident_submitted", user=user, target=incident.id, ip=client_ip(request))
    db.commit()
    return detail(db, user, incident)


@router.post("/{incident_id}/review")
def review(incident_id: uuid.UUID, data: ReviewIn, request: Request, user: User = Depends(require("rssi")),
           db: Session = Depends(get_db)):
    incident = get_incident(db, user, incident_id, lock=True)
    if incident.status != "submitted":
        raise HTTPException(409, "Cette déclaration n'est pas en attente de validation.")
    if data.decision != "validate" and not data.comment:
        raise HTTPException(422, "Un commentaire est obligatoire.")
    if data.decision == "validate":
        incident.status, incident.validated_at = "validated", clock.now()
    elif data.decision == "correction":
        incident.status = "correction_requested"
    elif data.decision == "reject":
        incident.status = "rejected"
    incident.validations.append(IncidentValidation(user_id=user.id, user=user, decision=data.decision,
                                                   comment=data.comment, created_at=clock.now()))
    if data.decision != "observation":
        message = {"validate": "déclaration validée.", "correction": "corrections demandées.",
                   "reject": "déclaration refusée."}[data.decision]
        deadlines.notify(db, incident, [incident.author], f"{data.decision}_{int(clock.now().timestamp())}", message)
    audit.log(db, f"incident_{data.decision}", user=user, target=incident.id, ip=client_ip(request))
    db.commit()
    return detail(db, user, incident)


def transition(db, user, incident_id, request, allowed: tuple, new_status: str, action: str) -> Incident:
    incident = get_incident(db, user, incident_id, lock=True)
    if incident.status not in allowed:
        raise HTTPException(409, "Action impossible dans le statut actuel.")
    incident.status = new_status
    if new_status == "transmitted":
        incident.transmitted_at = clock.now()
    audit.log(db, action, user=user, target=incident.id, ip=client_ip(request))
    db.commit()
    return incident


@router.post("/{incident_id}/transmit")
def transmit(incident_id: uuid.UUID, request: Request, user: User = Depends(require("rssi")),
             db: Session = Depends(get_db)):
    """Enregistre que le dossier validé a été remis au CERT national (remise hors application)."""
    incident = transition(db, user, incident_id, request, ("validated",), "transmitted", "incident_transmitted")
    return detail(db, user, incident)


@router.post("/{incident_id}/close")
def close(incident_id: uuid.UUID, request: Request, user: User = Depends(require("rssi")),
          db: Session = Depends(get_db)):
    incident = transition(db, user, incident_id, request, ("transmitted", "rejected"), "closed", "incident_closed")
    return detail(db, user, incident)


def history_of(db: Session, incident: Incident) -> list[dict]:
    rows = db.execute(select(AuditLog, User.full_name).outerjoin(User, AuditLog.user_id == User.id)
                      .where(AuditLog.org_id == incident.org_id, AuditLog.target == str(incident.id))
                      .order_by(AuditLog.id)).all()
    return [{"id": e.id, "at": e.at, "action": e.action, "user": name or "système", "hash": e.hash}
            for e, name in rows]


@router.get("/{incident_id}/history")
def history(incident_id: uuid.UUID, user: User = Depends(current_user), db: Session = Depends(get_db)):
    return history_of(db, get_incident(db, user, incident_id))


@router.get("/{incident_id}/pdf")
def export_pdf(incident_id: uuid.UUID, request: Request, user: User = Depends(current_user),
               db: Session = Depends(get_db)):
    incident = get_incident(db, user, incident_id)
    audit.log(db, "pdf_exported", user=user, target=incident.id, ip=client_ip(request))
    content = pdf.build(incident, deadlines.status_of(incident), history_of(db, incident))
    db.commit()
    return Response(content, media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{incident.reference}.pdf"'})


def attachable(db: Session, user: User, incident_id: uuid.UUID) -> Incident:
    incident = get_incident(db, user, incident_id, lock=True)
    if user.role == "rssi" and incident.status != "closed":
        return incident
    if user.role != "declarant":
        raise HTTPException(403, "Action non autorisée pour votre rôle.")
    return own_editable(db, user, incident_id)


@router.post("/{incident_id}/attachments", status_code=201)
def upload(incident_id: uuid.UUID, request: Request, file: UploadFile = File(...),
           user: User = Depends(current_user), db: Session = Depends(get_db)):
    incident = attachable(db, user, incident_id)
    if len(incident.attachments) >= MAX_ATTACHMENTS:
        raise HTTPException(422, f"Maximum {MAX_ATTACHMENTS} pièces jointes par incident.")
    limit = deadlines.settings(db)["max_attachment_mb"] * 1024 * 1024
    data = file.file.read(limit + 1)
    if len(data) > limit:
        raise HTTPException(413, "Fichier trop volumineux.")
    name = re.sub(r"[^\w. ()-]", "_", (file.filename or "").replace("\\", "/").split("/")[-1])[-150:]
    mime = files.detect_mime(name, data)
    virus = files.scan(data)
    if virus:
        audit.log(db, "attachment_blocked", user=user, target=incident.id, ip=client_ip(request),
                  detail={"signature": virus})
        db.commit()
        raise HTTPException(422, f"Fichier infecté bloqué ({virus}).")
    stored = files.store(data)
    incident.attachments.append(Attachment(uploaded_by=user.id, original_name=name, stored_name=stored, mime=mime,
                                           size=len(data), sha256=hashlib.sha256(data).hexdigest()))
    audit.log(db, "attachment_added", user=user, target=incident.id, ip=client_ip(request))
    db.commit()
    return detail(db, user, incident)


def get_attachment(incident: Incident, attachment_id: uuid.UUID) -> Attachment:
    attachment = next((a for a in incident.attachments if a.id == attachment_id), None)
    if not attachment:
        raise HTTPException(404, "Pièce jointe introuvable.")
    return attachment


@router.get("/{incident_id}/attachments/{attachment_id}")
def download(incident_id: uuid.UUID, attachment_id: uuid.UUID, request: Request,
             user: User = Depends(current_user), db: Session = Depends(get_db)):
    incident = get_incident(db, user, incident_id)
    attachment = get_attachment(incident, attachment_id)
    content = files.load(attachment.stored_name)
    audit.log(db, "attachment_downloaded", user=user, target=incident.id, ip=client_ip(request))
    db.commit()
    return Response(content, media_type="application/octet-stream", headers={
        "Content-Disposition": f"attachment; filename*=UTF-8''{quote(attachment.original_name)}"})


@router.delete("/{incident_id}/attachments/{attachment_id}")
def remove_attachment(incident_id: uuid.UUID, attachment_id: uuid.UUID, request: Request,
                      user: User = Depends(require("declarant")), db: Session = Depends(get_db)):
    incident = own_editable(db, user, incident_id)
    attachment = get_attachment(incident, attachment_id)
    stored = attachment.stored_name
    incident.attachments.remove(attachment)
    audit.log(db, "attachment_removed", user=user, target=incident.id, ip=client_ip(request))
    db.commit()
    files.delete(stored)
    return detail(db, user, incident)
