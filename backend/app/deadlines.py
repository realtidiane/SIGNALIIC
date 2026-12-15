"""Échéance de 24 h, paramètres et notifications. Tout est calculé côté serveur avec clock.now()."""
import logging
import time
from datetime import datetime, timedelta, timezone

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from . import audit, clock, config, mail
from .models import Incident, Notification, Role, Setting, User

log = logging.getLogger("signaliic")

WINDOW = timedelta(hours=24)
REMINDER_HOURS = (4, 12, 20)
DEFAULTS = {"serious_severities": ["high", "critical"], "warning_hours": 4, "max_attachment_mb": 10}

EMAIL_BATCH = 100
EMAIL_MAX_ATTEMPTS = 12          # environ 6 h de nouvelles tentatives, l'alerte reste visible dans l'application
EMAIL_MAX_DELAY = timedelta(minutes=60)
EMAIL_BATCH_SECONDS = 20         # relais SMTP en panne (délais d'attente) : on rend la main au cycle suivant

# Objet des e-mails selon le type de notification (préfixe du champ `kind`).
SUBJECTS = (
    ("reminder_h4", "Rappel H+4 : déclaration à transmettre"),
    ("reminder_h12", "Rappel H+12 : déclaration à transmettre"),
    ("reminder_h20", "Rappel H+20 : déclaration à transmettre"),
    ("escalation_h20", "ESCALADE : déclaration non validée à H+20"),
    ("overdue", "DÉLAI DE 24 H DÉPASSÉ"),
    ("submitted", "Déclaration à valider"),
    ("validate", "Déclaration validée"),
    ("correction", "Corrections demandées"),
    ("reject", "Déclaration refusée"),
    ("sensitive_change", "Déclaration modifiée : vérification demandée"),
)


def settings(db: Session) -> dict:
    row = db.get(Setting, "app")
    return {**DEFAULTS, **(row.value if row else {})}


def dakar_time(moment: datetime) -> str:
    """Heure de Dakar : UTC+0 toute l'année, sans heure d'été."""
    return moment.astimezone(timezone.utc).strftime("%d/%m/%Y à %H:%M")


def refresh(db: Session, incident: Incident) -> None:
    """(Re)calcule l'échéance tant que la déclaration est modifiable.

    L'échéance fonctionne comme un cliquet : elle peut avancer (date de détection corrigée vers le passé,
    gravité relevée) mais ne recule jamais et ne disparaît plus une fois l'incident jugé grave. Ni une
    gravité abaissée ni une date de détection repoussée ne suspendent l'obligation de déclaration ; le
    RSSI est prévenu de ces changements (voir incidents.update) et seul un refus de la déclaration
    lève le compte à rebours.
    """
    reference = getattr(incident, config.DEADLINE_REFERENCE)
    serious = incident.severity in settings(db)["serious_severities"]
    candidate = reference + WINDOW if reference and serious else None
    if candidate and (incident.deadline_at is None or candidate < incident.deadline_at):
        incident.deadline_at = candidate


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


def due_steps(incident: Incident, now: datetime, rssi: list[User], declarants: list[User]) -> list[tuple]:
    """Étapes échues à notifier : (kind, message, destinataires, journalisée).

    Au rattrapage (incident saisi tardivement, worker ou relais SMTP arrêté), seule l'étape la plus
    récente est notifiée : les rappels déjà dépassés n'apportent rien et noieraient les destinataires.
    """
    due = f"échéance le {dakar_time(incident.deadline_at)} (heure de Dakar)"
    if now >= incident.deadline_at:
        return [("overdue", f"DÉLAI DE 24 H DÉPASSÉ, {due} : transmission au CERT en retard.",
                 rssi + declarants, True)]
    start = incident.deadline_at - WINDOW
    reached = [hours for hours in REMINDER_HOURS if now >= start + timedelta(hours=hours)]
    if not reached:
        return []
    latest = reached[-1]
    steps = [(f"reminder_h{latest}", f"rappel H+{latest}, transmission au CERT attendue, {due}.",
              declarants + (rssi if latest >= 12 else []), False)]
    if latest >= 20 and not incident.validated_at:
        steps.append(("escalation_h20", f"ESCALADE : déclaration non validée à H+20, {due}.",
                      rssi + declarants, True))
    return steps


def run_checks(db: Session) -> int:
    """Rappels H+4, H+12, H+20, escalade RSSI et dépassement. Renvoie le nombre de notifications créées."""
    now, created = clock.now(), 0
    open_incidents = db.scalars(select(Incident).where(
        Incident.deadline_at.is_not(None), Incident.transmitted_at.is_(None),
        Incident.status.not_in(("rejected", "closed"))).with_for_update(skip_locked=True))
    for incident in open_incidents:
        author = db.get(User, incident.created_by)
        declarants = [author] if author.is_active else []
        rssi = recipients(db, incident.org_id, "rssi")
        for kind, message, targets, journalised in due_steps(incident, now, rssi, declarants):
            added = notify(db, incident, targets, kind, message)
            if added and journalised:
                audit.log(db, "deadline_" + kind, org_id=incident.org_id, target=incident.id)
            created += added
    db.commit()
    return created


def subject_for(kind: str, reference: str) -> str:
    label = next((text for prefix, text in SUBJECTS if kind.startswith(prefix)), "Notification")
    return f"[{reference}] {label}"


def send_pending_emails(db: Session) -> int:
    """Envoie les e-mails non partis, les plus anciens d'abord, avec nouvelles tentatives espacées.

    Un message refusé est réessayé 1, 2, 4… puis 60 min plus tard, et abandonné après EMAIL_MAX_ATTEMPTS
    échecs : des adresses en échec ne bloquent jamais les autres. Le message ne contient que la référence
    et un lien vers la déclaration, jamais son contenu.
    """
    now, sent = clock.now(), 0
    stop_at = time.monotonic() + EMAIL_BATCH_SECONDS
    rows = db.execute(
        select(Notification, User.email, Incident.reference)
        .join(User, Notification.user_id == User.id).join(Incident, Notification.incident_id == Incident.id)
        .where(Notification.emailed_at.is_(None), Notification.email_failed_at.is_(None), User.is_active,
               or_(Notification.email_next_at.is_(None), Notification.email_next_at <= now))
        .order_by(Notification.created_at, Notification.id).limit(EMAIL_BATCH)).all()
    for notification, email, reference in rows:
        body = (f"{notification.message}\n\n"
                f"Ouvrir la déclaration : {config.APP_URL}/incidents/{notification.incident_id}\n\n"
                "Message automatique de SignalIIC : ne pas répondre.\n")
        if mail.send(email, subject_for(notification.kind, reference), body):
            notification.emailed_at = clock.now()
            sent += 1
        else:
            notification.email_attempts += 1
            if notification.email_attempts >= EMAIL_MAX_ATTEMPTS:
                notification.email_failed_at = clock.now()
                log.warning("e-mail abandonné après %s tentatives (notification %s)",
                            notification.email_attempts, notification.id)
            else:
                delay = min(timedelta(minutes=2 ** (notification.email_attempts - 1)), EMAIL_MAX_DELAY)
                notification.email_next_at = clock.now() + delay
        db.commit()
        if time.monotonic() > stop_at:
            break
    return sent
