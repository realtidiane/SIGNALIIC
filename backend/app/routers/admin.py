"""Organisations, utilisateurs, paramètres et journal d'audit."""
import uuid

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request
from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .. import audit, deadlines, security
from ..db import get_db
from ..models import AuditLog, Incident, MfaCredential, Organization, Role, Setting, User
from ..schemas import OrganizationIn, SettingsIn, UserCreateIn, UserUpdateIn
from ..security import client_ip, is_platform_admin, require
from .auth import issue_token, security_notice

router = APIRouter(prefix="/api", tags=["admin"])
admin = require("admin")


def flush_unique(db: Session, message: str) -> None:
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, message)


def org_out(db: Session, org: Organization) -> dict:
    users = db.scalar(select(func.count()).select_from(User).where(User.org_id == org.id))
    by_status = dict(db.execute(select(Incident.status, func.count()).where(Incident.org_id == org.id)
                                .group_by(Incident.status)).all())
    return {"id": str(org.id), "name": org.name, "sector": org.sector, "contact_email": org.contact_email,
            "is_active": org.is_active, "is_platform": org.is_platform, "users": users,
            "incidents": sum(by_status.values()), "by_status": by_status}


@router.get("/organizations")
def organizations(_: User = Depends(admin), db: Session = Depends(get_db)):
    return [org_out(db, o) for o in db.scalars(select(Organization).order_by(Organization.name))]


@router.post("/organizations", status_code=201)
def create_org(data: OrganizationIn, request: Request, user: User = Depends(admin), db: Session = Depends(get_db)):
    org = Organization(**data.model_dump())
    db.add(org)
    flush_unique(db, "Ce nom d'organisation existe déjà.")
    audit.log(db, "organization_created", user=user, target=org.id, ip=client_ip(request))
    db.commit()
    return org_out(db, org)


@router.patch("/organizations/{org_id}")
def update_org(org_id: uuid.UUID, data: OrganizationIn, request: Request, user: User = Depends(admin),
               db: Session = Depends(get_db)):
    org = db.get(Organization, org_id)
    if not org:
        raise HTTPException(404, "Introuvable.")
    if org.id == user.org_id and not data.is_active:
        raise HTTPException(409, "Vous ne pouvez pas désactiver votre propre organisation.")
    for key, value in data.model_dump().items():
        setattr(org, key, value)
    flush_unique(db, "Ce nom d'organisation existe déjà.")
    audit.log(db, "organization_updated", user=user, target=org.id, ip=client_ip(request))
    db.commit()
    return org_out(db, org)


def user_out(db: Session, u: User) -> dict:
    mfa = db.scalar(select(func.count()).select_from(MfaCredential).where(
        MfaCredential.user_id == u.id, MfaCredential.kind == "totp", MfaCredential.confirmed_at.is_not(None)))
    return {"id": str(u.id), "email": u.email, "full_name": u.full_name, "role": u.role, "org_id": str(u.org_id),
            "org_name": u.org.name, "is_active": u.is_active, "mfa_enabled": bool(mfa),
            "activated": u.password_hash is not None}


PLATFORM_ONLY = "Le rôle administrateur est réservé à l'organisation qui exploite la plateforme."


def check_admin_role(role: str, org: Organization) -> None:
    """Un admin voit les comptes et le journal de toutes les organisations : jamais chez un client."""
    if role == "admin" and not org.is_platform:
        raise HTTPException(422, PLATFORM_ONLY)


def role_by_name(db: Session, name: str) -> Role:
    return db.scalar(select(Role).where(Role.name == name))


@router.get("/users")
def users(_: User = Depends(admin), db: Session = Depends(get_db)):
    return [user_out(db, u) for u in db.scalars(select(User).order_by(User.email)).unique()]


@router.post("/users", status_code=201)
def create_user(data: UserCreateIn, request: Request, tasks: BackgroundTasks, me: User = Depends(admin),
                db: Session = Depends(get_db)):
    org = db.get(Organization, data.org_id)
    if not org:
        raise HTTPException(422, "Organisation inconnue.")
    check_admin_role(data.role, org)
    user = User(email=data.email.lower(), full_name=data.full_name, org=org, role_ref=role_by_name(db, data.role))
    db.add(user)
    flush_unique(db, "Cette adresse e-mail est déjà utilisée.")
    issue_token(db, user, "invite", tasks)
    audit.log(db, "user_invited", user=me, target=user.id, ip=client_ip(request), detail={"role": data.role})
    db.commit()
    return user_out(db, user)


def target_user(db: Session, user_id: uuid.UUID) -> User:
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(404, "Introuvable.")
    return user


@router.patch("/users/{user_id}")
def update_user(user_id: uuid.UUID, data: UserUpdateIn, request: Request, me: User = Depends(admin),
                db: Session = Depends(get_db)):
    user = target_user(db, user_id)
    if user.id == me.id and (data.role is not None or data.is_active is not None):
        raise HTTPException(409, "Vous ne pouvez pas modifier votre propre rôle ou statut.")
    if data.full_name is not None:
        user.full_name = data.full_name
        audit.log(db, "user_updated", user=me, target=user.id, ip=client_ip(request))
    if data.role is not None and data.role != user.role:
        check_admin_role(data.role, user.org)
        previous = user.role
        user.role_ref = role_by_name(db, data.role)
        security.revoke_sessions(db, user.id)
        audit.log(db, "role_changed", user=me, target=user.id, ip=client_ip(request),
                  detail={"from": previous, "to": data.role})
    if data.is_active is not None and data.is_active != user.is_active:
        user.is_active = data.is_active
        security.revoke_sessions(db, user.id)
        audit.log(db, "user_enabled" if data.is_active else "user_disabled", user=me, target=user.id,
                  ip=client_ip(request))
    db.commit()
    return user_out(db, user)


@router.post("/users/{user_id}/reset-mfa", status_code=204)
def reset_mfa(user_id: uuid.UUID, request: Request, tasks: BackgroundTasks, me: User = Depends(admin),
              db: Session = Depends(get_db)):
    user = target_user(db, user_id)
    if user.id == me.id:
        raise HTTPException(409, "Un autre administrateur doit réinitialiser votre MFA.")
    db.execute(delete(MfaCredential).where(MfaCredential.user_id == user.id))
    security.revoke_sessions(db, user.id)
    audit.log(db, "mfa_reset", user=me, target=user.id, ip=client_ip(request))
    db.commit()
    security_notice(tasks, user, "Un administrateur a réinitialisé votre double authentification.")


@router.post("/users/{user_id}/invite", status_code=202)
def resend_invite(user_id: uuid.UUID, request: Request, tasks: BackgroundTasks, me: User = Depends(admin),
                  db: Session = Depends(get_db)):
    user = target_user(db, user_id)
    issue_token(db, user, "invite", tasks)
    audit.log(db, "user_invited", user=me, target=user.id, ip=client_ip(request))
    db.commit()
    return {"message": "Invitation envoyée."}


@router.get("/settings")
def get_settings(_: User = Depends(admin), db: Session = Depends(get_db)):
    return deadlines.settings(db)


@router.put("/settings")
def put_settings(data: SettingsIn, request: Request, me: User = Depends(admin), db: Session = Depends(get_db)):
    db.merge(Setting(key="app", value=data.model_dump()))
    audit.log(db, "settings_changed", user=me, ip=client_ip(request), detail=data.model_dump())
    db.commit()
    return deadlines.settings(db)


@router.get("/audit")
def audit_entries(before: int | None = None, user: User = Depends(require("admin", "rssi")),
                  db: Session = Depends(get_db)):
    query = select(AuditLog, User.email).outerjoin(User, AuditLog.user_id == User.id)
    if not is_platform_admin(user):
        query = query.where(AuditLog.org_id == user.org_id)
    if before:
        query = query.where(AuditLog.id < before)
    rows = db.execute(query.order_by(AuditLog.id.desc()).limit(100)).all()
    return [{"id": e.id, "at": e.at, "user": email or "système", "action": e.action, "target": e.target, "ip": e.ip,
             "prev_hash": e.prev_hash, "hash": e.hash} for e, email in rows]


@router.get("/audit/verify")
def audit_verify(user: User = Depends(require("admin", "rssi")), db: Session = Depends(get_db)):
    return audit.verify(db)  # aucune donnée d'entrée exposée : compteur et empreintes seulement


@router.get("/audit/export")
def audit_export(request: Request, user: User = Depends(admin), db: Session = Depends(get_db)):
    audit.log(db, "audit_exported", user=user, ip=client_ip(request))
    export = audit.signed_export(db)
    db.commit()
    return export
