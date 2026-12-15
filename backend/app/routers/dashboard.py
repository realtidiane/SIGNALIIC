"""Tableau de bord et notifications, calculés à partir de la base."""
import uuid
from collections import Counter
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from .. import clock, deadlines
from ..db import get_db
from ..models import SEVERITIES, STATUSES, AuditLog, Incident, Notification, Organization, User
from ..schemas import DashboardFilters
from ..security import current_user, is_platform_admin

router = APIRouter(prefix="/api", tags=["dashboard"])


@router.get("/dashboard")
def dashboard(f: Annotated[DashboardFilters, Query()], user: User = Depends(current_user),
              db: Session = Depends(get_db)):
    org_id = f.org_id or user.org_id
    foreign = org_id != user.org_id
    if foreign and not is_platform_admin(user):
        raise HTTPException(403, "Vous ne pouvez consulter que votre organisation.")
    query = select(Incident).where(Incident.org_id == org_id)
    if f.since:
        query = query.where(Incident.created_at >= f.since)
    if f.until:
        query = query.where(Incident.created_at <= f.until)
    if f.severity:
        query = query.where(Incident.severity == f.severity)
    if f.status:
        query = query.where(Incident.status == f.status)
    incidents = list(db.scalars(query))
    warning = deadlines.settings(db)["warning_hours"]
    states = [deadlines.status_of(i, warning)["state"] for i in incidents]
    state_count = Counter(states)
    judged = state_count["met"] + state_count["missed"] + state_count["overdue"]
    by_status = Counter(i.status for i in incidents)
    months = Counter(i.created_at.strftime("%Y-%m") for i in incidents)
    organizations = []
    if is_platform_admin(user):
        organizations = [{"id": str(o.id), "name": o.name}
                         for o in db.scalars(select(Organization).order_by(Organization.name))]
    result = {
        "organizations": organizations,
        "totals": {
            "total": len(incidents),
            "open": len(incidents) - by_status["closed"] - by_status["rejected"],
            "processing": by_status["submitted"] + by_status["correction_requested"],
            "validated": sum(1 for i in incidents if i.validated_at),
            "critical": sum(1 for i in incidents if i.severity == "critical"),
            "approaching": state_count["warning"],
            "overdue": state_count["overdue"] + state_count["missed"],
            "compliance": round(100 * state_count["met"] / judged, 1) if judged else None,
        },
        "by_severity": [{"key": s, "value": sum(1 for i in incidents if i.severity == s)} for s in SEVERITIES],
        "by_status": [{"key": s, "value": by_status[s]} for s in STATUSES],
        "timeline": [{"key": k, "value": v} for k, v in sorted(months.items())],
        "activity": [], "urgent": [],
    }
    if not foreign:  # organisation tierce (administrateur) : compteurs uniquement
        rows = db.execute(select(AuditLog, User.full_name).outerjoin(User, AuditLog.user_id == User.id)
                          .where(AuditLog.org_id == org_id).order_by(AuditLog.id.desc()).limit(10)).all()
        result["activity"] = [{"id": e.id, "at": e.at, "action": e.action, "user": n or "système"} for e, n in rows]
        urgent = [(i, s) for i, s in zip(incidents, states) if s in ("warning", "overdue", "running")]
        urgent.sort(key=lambda pair: pair[0].deadline_at)
        result["urgent"] = [{"id": str(i.id), "reference": i.reference, "title": i.title, "severity": i.severity,
                             "deadline": deadlines.status_of(i, warning)} for i, _ in urgent[:5]]
    return result


@router.get("/notifications")
def notifications(user: User = Depends(current_user), db: Session = Depends(get_db)):
    rows = db.scalars(select(Notification).join(Incident, Notification.incident_id == Incident.id)
                      .where(Notification.user_id == user.id, Incident.org_id == user.org_id)
                      .order_by(Notification.created_at.desc()).limit(50))
    return [{"id": str(n.id), "incident_id": str(n.incident_id), "kind": n.kind, "message": n.message,
             "created_at": n.created_at, "read": bool(n.read_at)} for n in rows]


@router.post("/notifications/read-all", status_code=204)
def read_all(user: User = Depends(current_user), db: Session = Depends(get_db)):
    db.execute(update(Notification).where(Notification.user_id == user.id, Notification.read_at.is_(None))
               .values(read_at=clock.now()))
    db.commit()


@router.post("/notifications/{notification_id}/read", status_code=204)
def read_one(notification_id: uuid.UUID, user: User = Depends(current_user), db: Session = Depends(get_db)):
    row = db.get(Notification, notification_id)
    if not row or row.user_id != user.id:
        raise HTTPException(404, "Introuvable.")
    row.read_at = row.read_at or clock.now()
    db.commit()
