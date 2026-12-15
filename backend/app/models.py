import uuid
from datetime import datetime

from sqlalchemy import (JSON, BigInteger, CheckConstraint, DateTime, ForeignKey, Index, LargeBinary, String, Text,
                        UniqueConstraint)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship
from sqlalchemy.types import TypeDecorator

from . import clock, crypto

ROLES = ("declarant", "rssi", "lecteur", "admin")
SEVERITIES = ("low", "medium", "high", "critical")
STATUSES = ("draft", "submitted", "correction_requested", "validated", "rejected", "transmitted", "closed")


class Encrypted(TypeDecorator):
    """Texte chiffré au repos, transparent pour l'application."""
    impl = Text
    cache_ok = True

    def __init__(self, context: str = "field"):
        super().__init__()
        self.context = context

    def process_bind_param(self, value, dialect):
        return None if value is None else crypto.encrypt_str(value, self.context)

    def process_result_value(self, value, dialect):
        return None if value is None else crypto.decrypt_str(value, self.context)


class Base(DeclarativeBase):
    type_annotation_map = {datetime: DateTime(timezone=True)}


def pk() -> Mapped[uuid.UUID]:
    return mapped_column(primary_key=True, default=uuid.uuid4)


def fk(target: str, **kw):
    return mapped_column(ForeignKey(target, ondelete=kw.pop("ondelete", "RESTRICT")), **kw)


def created() -> Mapped[datetime]:
    return mapped_column(default=lambda: clock.now())


def one_of(column: str, values) -> CheckConstraint:
    return CheckConstraint(f"{column} IN ({', '.join(repr(v) for v in values)})", name=f"ck_{column}")


class Organization(Base):
    __tablename__ = "organizations"
    id: Mapped[uuid.UUID] = pk()
    name: Mapped[str] = mapped_column(String(120), unique=True)
    sector: Mapped[str] = mapped_column(String(120), default="")
    contact_email: Mapped[str] = mapped_column(String(254), default="")
    is_active: Mapped[bool] = mapped_column(default=True)
    # Organisation qui exploite la plateforme : seule à pouvoir porter le rôle « admin », qui est global.
    is_platform: Mapped[bool] = mapped_column(default=False)
    created_at: Mapped[datetime] = created()


class Role(Base):
    __tablename__ = "roles"
    __table_args__ = (one_of("name", ROLES),)
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(20), unique=True)


class User(Base):
    __tablename__ = "users"
    id: Mapped[uuid.UUID] = pk()
    org_id: Mapped[uuid.UUID] = fk("organizations.id", index=True)
    role_id: Mapped[int] = fk("roles.id")
    email: Mapped[str] = mapped_column(String(254), unique=True)
    full_name: Mapped[str] = mapped_column(String(120))
    password_hash: Mapped[str | None] = mapped_column(String(200))
    is_active: Mapped[bool] = mapped_column(default=True)
    failed_logins: Mapped[int] = mapped_column(default=0)
    locked_until: Mapped[datetime | None]
    created_at: Mapped[datetime] = created()

    role_ref: Mapped[Role] = relationship(lazy="joined")
    org: Mapped[Organization] = relationship(lazy="joined")

    @property
    def role(self) -> str:
        return self.role_ref.name


class UserSession(Base):
    __tablename__ = "user_sessions"
    id: Mapped[uuid.UUID] = pk()
    user_id: Mapped[uuid.UUID] = fk("users.id", ondelete="CASCADE", index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    csrf_token: Mapped[str] = mapped_column(String(64))
    mfa_verified: Mapped[bool] = mapped_column(default=False)
    challenge: Mapped[bytes | None] = mapped_column(LargeBinary)
    ip: Mapped[str] = mapped_column(String(45), default="")
    user_agent: Mapped[str] = mapped_column(String(200), default="")
    created_at: Mapped[datetime] = created()
    last_seen_at: Mapped[datetime] = created()
    expires_at: Mapped[datetime]
    revoked_at: Mapped[datetime | None]

    user: Mapped[User] = relationship(lazy="joined")


class MfaCredential(Base):
    __tablename__ = "mfa_credentials"
    __table_args__ = (one_of("kind", ("totp", "webauthn", "recovery")),)
    id: Mapped[uuid.UUID] = pk()
    user_id: Mapped[uuid.UUID] = fk("users.id", ondelete="CASCADE", index=True)
    kind: Mapped[str] = mapped_column(String(10))
    label: Mapped[str] = mapped_column(String(60), default="")
    secret: Mapped[str | None] = mapped_column(Encrypted("mfa"))  # secret TOTP, clé publique ou empreinte
    credential_id: Mapped[str | None] = mapped_column(String(512), unique=True)
    counter: Mapped[int] = mapped_column(BigInteger, default=0)  # dernier pas TOTP ou compteur WebAuthn
    confirmed_at: Mapped[datetime | None]
    created_at: Mapped[datetime] = created()


class AuthToken(Base):
    __tablename__ = "auth_tokens"
    __table_args__ = (one_of("purpose", ("invite", "reset")),)
    id: Mapped[uuid.UUID] = pk()
    user_id: Mapped[uuid.UUID] = fk("users.id", ondelete="CASCADE", index=True)
    purpose: Mapped[str] = mapped_column(String(10))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    expires_at: Mapped[datetime]
    used_at: Mapped[datetime | None]


class Incident(Base):
    __tablename__ = "incidents"
    __table_args__ = (one_of("severity", SEVERITIES), one_of("status", STATUSES),
                      Index("ix_incidents_org_status", "org_id", "status"))
    id: Mapped[uuid.UUID] = pk()
    org_id: Mapped[uuid.UUID] = fk("organizations.id", index=True)
    created_by: Mapped[uuid.UUID] = fk("users.id")
    reference: Mapped[str] = mapped_column(String(30), unique=True)
    title: Mapped[str] = mapped_column(String(200), default="")
    type: Mapped[str] = mapped_column(String(60), default="")
    severity: Mapped[str] = mapped_column(String(10), default="low")
    status: Mapped[str] = mapped_column(String(25), default="draft")
    detected_at: Mapped[datetime | None]
    started_at: Mapped[datetime | None]
    description: Mapped[str] = mapped_column(Encrypted("incident.description"), default="")
    deadline_at: Mapped[datetime | None] = mapped_column(index=True)
    submitted_at: Mapped[datetime | None]
    validated_at: Mapped[datetime | None]
    transmitted_at: Mapped[datetime | None]
    created_at: Mapped[datetime] = created()
    updated_at: Mapped[datetime] = created()

    author: Mapped[User] = relationship()
    org: Mapped[Organization] = relationship()
    systems: Mapped[list["IncidentSystem"]] = relationship(cascade="all, delete-orphan")
    impact: Mapped["IncidentImpact | None"] = relationship(cascade="all, delete-orphan")
    actions: Mapped[list["IncidentAction"]] = relationship(cascade="all, delete-orphan")
    contacts: Mapped[list["IncidentContact"]] = relationship(cascade="all, delete-orphan")
    attachments: Mapped[list["Attachment"]] = relationship(cascade="all, delete-orphan",
                                                          order_by="Attachment.created_at")
    validations: Mapped[list["IncidentValidation"]] = relationship(order_by="IncidentValidation.created_at")


def incident_fk(**kw):
    return fk("incidents.id", ondelete="CASCADE", index=True, **kw)


class IncidentSystem(Base):
    __tablename__ = "incident_systems"
    id: Mapped[uuid.UUID] = pk()
    incident_id: Mapped[uuid.UUID] = incident_fk()
    name: Mapped[str] = mapped_column(String(120))
    system_type: Mapped[str] = mapped_column(String(60), default="")
    ip_address: Mapped[str] = mapped_column(Encrypted("system.ip"), default="")
    applications: Mapped[str] = mapped_column(String(500), default="")
    services: Mapped[str] = mapped_column(String(500), default="")


class IncidentImpact(Base):
    __tablename__ = "incident_impacts"
    id: Mapped[uuid.UUID] = pk()
    incident_id: Mapped[uuid.UUID] = fk("incidents.id", ondelete="CASCADE", unique=True)
    availability: Mapped[str] = mapped_column(String(10), default="none")
    confidentiality: Mapped[str] = mapped_column(String(10), default="none")
    integrity: Mapped[str] = mapped_column(String(10), default="none")
    users_affected: Mapped[int] = mapped_column(default=0)
    consequences: Mapped[str] = mapped_column(Encrypted("impact.consequences"), default="")


class IncidentAction(Base):
    __tablename__ = "incident_actions"
    __table_args__ = (UniqueConstraint("incident_id", "kind"),
                      one_of("kind", ("taken", "containment", "remediation", "recommendation")))
    id: Mapped[uuid.UUID] = pk()
    incident_id: Mapped[uuid.UUID] = incident_fk()
    kind: Mapped[str] = mapped_column(String(20))
    description: Mapped[str] = mapped_column(Encrypted("action.description"), default="")


class IncidentContact(Base):
    __tablename__ = "incident_contacts"
    __table_args__ = (UniqueConstraint("incident_id", "kind"), one_of("kind", ("owner", "technical", "rssi")))
    id: Mapped[uuid.UUID] = pk()
    incident_id: Mapped[uuid.UUID] = incident_fk()
    kind: Mapped[str] = mapped_column(String(10))
    name: Mapped[str] = mapped_column(String(120), default="")
    email: Mapped[str] = mapped_column(Encrypted("contact.email"), default="")
    phone: Mapped[str] = mapped_column(Encrypted("contact.phone"), default="")


class Attachment(Base):
    __tablename__ = "attachments"
    id: Mapped[uuid.UUID] = pk()
    incident_id: Mapped[uuid.UUID] = incident_fk()
    uploaded_by: Mapped[uuid.UUID] = fk("users.id")
    original_name: Mapped[str] = mapped_column(String(200))
    stored_name: Mapped[str] = mapped_column(String(64), unique=True)
    mime: Mapped[str] = mapped_column(String(100))
    size: Mapped[int]
    sha256: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = created()


class IncidentValidation(Base):
    __tablename__ = "incident_validations"
    __table_args__ = (one_of("decision", ("observation", "correction", "validate", "reject")),)
    id: Mapped[uuid.UUID] = pk()
    incident_id: Mapped[uuid.UUID] = incident_fk()
    user_id: Mapped[uuid.UUID] = fk("users.id")
    decision: Mapped[str] = mapped_column(String(15))
    comment: Mapped[str] = mapped_column(Encrypted("validation.comment"), default="")
    created_at: Mapped[datetime] = created()

    user: Mapped[User] = relationship()


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    at: Mapped[datetime]
    user_id: Mapped[uuid.UUID | None]  # pas de clé étrangère : le journal survit à tout
    org_id: Mapped[uuid.UUID | None] = mapped_column(index=True)
    action: Mapped[str] = mapped_column(String(50))
    target: Mapped[str] = mapped_column(String(80), default="", index=True)
    ip: Mapped[str] = mapped_column(String(45), default="")
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
    prev_hash: Mapped[str] = mapped_column(String(64))
    hash: Mapped[str] = mapped_column(String(64), unique=True)


class Notification(Base):
    __tablename__ = "notifications"
    __table_args__ = (UniqueConstraint("incident_id", "user_id", "kind"),)
    id: Mapped[uuid.UUID] = pk()
    user_id: Mapped[uuid.UUID] = fk("users.id", ondelete="CASCADE", index=True)
    incident_id: Mapped[uuid.UUID] = incident_fk()
    kind: Mapped[str] = mapped_column(String(40))
    message: Mapped[str] = mapped_column(String(300))
    created_at: Mapped[datetime] = created()
    read_at: Mapped[datetime | None]
    emailed_at: Mapped[datetime | None]
    email_attempts: Mapped[int] = mapped_column(default=0)
    email_next_at: Mapped[datetime | None]
    email_failed_at: Mapped[datetime | None]


class Setting(Base):
    __tablename__ = "settings"
    key: Mapped[str] = mapped_column(String(40), primary_key=True)
    value: Mapped[dict] = mapped_column(JSON)
