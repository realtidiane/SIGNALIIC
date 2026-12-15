"""Validation stricte des entrées : champs inconnus refusés, longueurs bornées."""
import uuid
from datetime import datetime
from typing import Annotated, Literal

from pydantic import AfterValidator, AwareDatetime, BaseModel, ConfigDict, EmailStr, Field, StringConstraints


def no_nul(value: str) -> str:
    if "\x00" in value:
        raise ValueError("caractère interdit")
    return value


def text(max_length: int, min_length: int = 0):
    return Annotated[str, StringConstraints(strip_whitespace=True, min_length=min_length, max_length=max_length),
                     AfterValidator(no_nul)]


Short = text(120)
Long = text(5000)
Severity = Literal["low", "medium", "high", "critical"]
Level = Literal["none", "low", "medium", "high"]
Role = Literal["declarant", "rssi", "lecteur", "admin"]
Password = Annotated[str, StringConstraints(min_length=1, max_length=128)]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class LoginIn(Strict):
    email: text(254, 3)
    password: Password


class CodeIn(Strict):
    code: text(20, 6)


class ReauthIn(Strict):
    password: Password


class WebAuthnRegisterIn(Strict):
    label: text(60, 1)
    credential: dict


class WebAuthnVerifyIn(Strict):
    credential: dict


class PasswordForgotIn(Strict):
    email: text(254, 3)


class PasswordResetIn(Strict):
    token: text(100, 20)
    password: Password


class PasswordChangeIn(Strict):
    current_password: Password
    new_password: Password


class ProfileIn(Strict):
    full_name: text(120, 2)


class SystemIn(Strict):
    name: text(120, 1)
    system_type: text(60) = ""
    ip_address: text(45) = ""
    applications: text(500) = ""
    services: text(500) = ""


class ImpactIn(Strict):
    availability: Level = "none"
    confidentiality: Level = "none"
    integrity: Level = "none"
    users_affected: Annotated[int, Field(ge=0, le=100_000_000)] = 0
    consequences: Long = ""


class ActionsIn(Strict):
    taken: Long = ""
    containment: Long = ""
    remediation: Long = ""
    recommendation: Long = ""


class ContactIn(Strict):
    name: Short = ""
    email: text(254) = ""
    phone: text(40) = ""


class ContactsIn(Strict):
    owner: ContactIn = ContactIn()
    technical: ContactIn = ContactIn()
    rssi: ContactIn = ContactIn()


class IncidentIn(Strict):
    """Tout est optionnel : un brouillon peut être partiel. La complétude est exigée à la soumission."""
    title: text(200) | None = None
    type: text(60) | None = None
    severity: Severity | None = None
    detected_at: AwareDatetime | None = None
    started_at: AwareDatetime | None = None
    description: Long | None = None
    systems: Annotated[list[SystemIn], Field(max_length=20)] | None = None
    impact: ImpactIn | None = None
    actions: ActionsIn | None = None
    contacts: ContactsIn | None = None


class ReviewIn(Strict):
    decision: Literal["observation", "correction", "validate", "reject"]
    comment: text(3000) = ""


class OrganizationIn(Strict):
    name: text(120, 2)
    sector: text(120) = ""
    contact_email: text(254) = ""
    is_active: bool = True


class UserCreateIn(Strict):
    email: EmailStr
    full_name: text(120, 2)
    org_id: uuid.UUID
    role: Role


class UserUpdateIn(Strict):
    full_name: text(120, 2) | None = None
    role: Role | None = None
    is_active: bool | None = None


class SettingsIn(Strict):
    serious_severities: Annotated[list[Severity], Field(min_length=1, max_length=4)]
    warning_hours: Annotated[int, Field(ge=1, le=23)]
    max_attachment_mb: Annotated[int, Field(ge=1, le=10)]


class DashboardFilters(BaseModel):
    since: datetime | None = None
    until: datetime | None = None
    severity: Severity | None = None
    status: str | None = None
    org_id: uuid.UUID | None = None
