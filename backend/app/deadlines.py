"""Échéance de 24 h, paramètres et notifications. Tout est calculé côté serveur avec clock.now()."""
from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import audit, clock, config, mail
from .models import Incident, Notification, Role, Setting, User

WINDOW = timedelta(hours=24)
DEFAULTS = {"serious_severities": ["high", "critical"], "warning_hours": 4, "max_attachment_mb": 10}


def settings(db: Session) -> dict:
    row = db.get(Setting, "app")
    return {**DEFAULTS, **(row.value if row else {})}


def refresh(db: Session, incident: Incident) -> None:
    """(Re)calcule l'échéance tant que la déclaration est modifiable."""
    reference = getattr(incident, config.DEADLINE_REFERENCE)
    serious = incident.severity in settings(db)["serious_severities"]
    incident.deadline_at = reference + WINDOW if reference and serious else None


def status_of(incident: Incident, warning_hours: int = 4, now: datetime | None = None) -> dict:
    """state : none, running, warning, overdue, met (transmis à temps), missed (transmis en retard)."""
    deadline = incident.deadline_at
    if not deadline or incident.status == "rejected":
        return {"deadline_at": None, "remaining_seconds": None, "state": "none"}
    if incident.transmitted_at:
        return {"deadline_at": deadline, "remaining_seconds": None,
                "state": "met" if incident.transmitted_at <= deadline else "missed"}
    remaining = int((deadline - (now or clock.now())).total_seconds())
    state = "overdue" if remaining <= 0 else "warning" if remaining <= warning_hours * 3600 else "running"
    return {"deadline_at": deadline, "remaining_seconds": remaining, "state": state}


def recipients(db: Session, org_id, role: str) -> list[User]:
    return list(db.scalars(select(User).join(Role, User.role_id == Role.id)
                           .where(User.org_id == org_id, Role.name == role, User.is_active)))


def notify(db: Session, incident: Incident, users: list[User], kind: str, message: str) -> int:
    """Crée les notifications manquantes (idempotent grâce à la contrainte d'unicité)."""
    existing = set(db.scalars(select(Notification.user_id).where(
        Notification.incident_id == incident.id, Notification.kind == kind)))
    new = {u.id: u for u in users if u.id not in existing}
    db.add_all(Notification(user_id=uid, incident_id=incident.id, kind=kind,
                            message=f"{incident.reference} : {message}"[:300]) for uid in new)
    db.flush()
    return len(new)


def run_checks(db: Session) -> int:
    """Rappels H+4, H+12, H+20, escalade RSSI et dépassement. Renvoie le nombre de notifications créées."""
    now, created = clock.now(), 0
    open_incidents = db.scalars(select(Incident).where(
        Incident.deadline_at.is_not(None), Incident.transmitted_at.is_(None),
        Incident.status.not_in(("rejected", "closed"))).with_for_update(skip_locked=True))
    for incident in open_incidents:
        start = incident.deadline_at - WINDOW
        author = db.get(User, incident.created_by)
        declarants = [author] if author.is_active else []
        rssi = recipients(db, incident.org_id, "rssi")
        for hours in (4, 12, 20):
            if now >= start + timedelta(hours=hours):
                targets = declarants + (rssi if hours >= 12 else [])
                created += notify(db, incident, targets, f"reminder_h{hours}",
                                  f"H+{hours}, il reste {24 - hours} h avant l'échéance de transmission.")
        escalations = []
        if now >= start + timedelta(hours=20) and not incident.validated_at:
            escalations.append(("escalation_h20", "ESCALADE : déclaration non validée à H+20."))
        if now >= incident.deadline_at:
            escalations.append(("overdue", "DÉLAI DE 24 H DÉPASSÉ : transmission au CERT en retard."))
        for kind, message in escalations:
            added = notify(db, incident, rssi + declarants, kind, message)
            if added:
                audit.log(db, "deadline_" + kind, org_id=incident.org_id, target=incident.id)
                created += added
    db.commit()
    return created


def send_pending_emails(db: Session) -> int:
    """Envoie (et réessaie) les e-mails non partis. Le message ne contient que la référence."""
    sent = 0
    rows = db.execute(select(Notification, User.email).join(User, Notification.user_id == User.id)
                      .where(Notification.emailed_at.is_(None)).limit(100)).all()
    for notification, email in rows:
        if mail.send(email, "SignalIIC : alerte", f"{notification.message}\n\n{config.APP_URL}\n"):
            notification.emailed_at = clock.now()
            db.commit()
            sent += 1
    return sent
