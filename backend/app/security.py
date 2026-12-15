"""Mots de passe, sessions, CSRF, RBAC et limitation de débit."""
import hashlib
import hmac
import secrets
import time
import uuid
from collections import defaultdict, deque
from datetime import timedelta

from argon2 import PasswordHasher
from argon2.exceptions import Argon2Error, InvalidHashError
from fastapi import Depends, HTTPException, Request, Response
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from . import clock, config
from .db import get_db
from .models import User, UserSession

COOKIE = "__Host-sid"
PENDING_TTL = timedelta(minutes=10)
IDLE_TTL = timedelta(minutes=30)
ABSOLUTE_TTL = timedelta(hours=8)
MAX_FAILURES = 5
LOCK_TIME = timedelta(minutes=15)

hasher = PasswordHasher()  # Argon2id, paramètres RFC 9106 « low memory »
_DUMMY_HASH = hasher.hash(secrets.token_hex())
COMMON_PASSWORDS = {"password1234", "123456789012", "azertyuiop12", "qwertyuiop12", "motdepasse123",
                    "administrator", "changeme1234", "password12345", "passwordpassword", "1234567890123"}


def check_password_policy(password: str, email: str) -> None:
    lowered = password.lower()
    local = email.split("@")[0].lower()
    if not 12 <= len(password) <= 128:
        raise HTTPException(422, "Le mot de passe doit contenir entre 12 et 128 caractères.")
    if lowered in COMMON_PASSWORDS or "signaliic" in lowered or (len(local) >= 4 and local in lowered):
        raise HTTPException(422, "Mot de passe trop prévisible.")


def verify_password(hash_: str | None, password: str) -> bool:
    try:
        ok = hasher.verify(hash_ or _DUMMY_HASH, password)
    except (Argon2Error, InvalidHashError):
        return False
    return ok and hash_ is not None


def digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def client_ip(request: Request) -> str:
    return (request.client.host if request.client else "")[:45]


def open_session(db: Session, response: Response, request: Request, user: User, mfa_verified: bool) -> UserSession:
    token = secrets.token_urlsafe(32)
    now = clock.now()
    session = UserSession(user_id=user.id, user=user, token_hash=digest(token), csrf_token=secrets.token_urlsafe(32),
                          mfa_verified=mfa_verified, ip=client_ip(request),
                          user_agent=request.headers.get("user-agent", "")[:200], created_at=now, last_seen_at=now,
                          expires_at=now + (ABSOLUTE_TTL if mfa_verified else PENDING_TTL))
    db.add(session)
    response.set_cookie(COOKIE, token, httponly=True, secure=True, samesite="strict", path="/")
    return session


def revoke_sessions(db: Session, user_id: uuid.UUID, keep: uuid.UUID | None = None) -> None:
    query = update(UserSession).where(UserSession.user_id == user_id, UserSession.revoked_at.is_(None))
    if keep:
        query = query.where(UserSession.id != keep)
    db.execute(query.values(revoked_at=clock.now()))


def any_session(request: Request, db: Session = Depends(get_db)) -> UserSession:
    """Session valide, MFA ou non. Vérifie aussi Origin et CSRF sur les méthodes non sûres."""
    token = request.cookies.get(COOKIE)
    session = db.scalar(select(UserSession).where(UserSession.token_hash == digest(token))) if token else None
    now = clock.now()
    if (not session or session.revoked_at or now >= session.expires_at or now - session.last_seen_at >= IDLE_TTL
            or not session.user.is_active or not session.user.org.is_active):
        raise HTTPException(401, "Session expirée ou absente.")
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        origin = request.headers.get("origin")
        if origin and origin != config.APP_URL:
            raise HTTPException(403, "Origine refusée.")
        if not hmac.compare_digest(request.headers.get("x-csrf-token", "").encode(), session.csrf_token.encode()):
            raise HTTPException(403, "Jeton CSRF invalide.")
    if now - session.last_seen_at > timedelta(seconds=60):
        session.last_seen_at = now
        db.commit()
    return session


def verified_session(session: UserSession = Depends(any_session)) -> UserSession:
    if not session.mfa_verified:
        raise HTTPException(403, "Authentification MFA requise.")
    return session


def current_user(session: UserSession = Depends(verified_session)) -> User:
    return session.user


def is_platform_admin(user: User) -> bool:
    """Le rôle « admin » est global : il ne vaut que dans l'organisation qui exploite la plateforme."""
    return user.role == "admin" and user.org.is_platform


def require(*roles: str):
    def dependency(user: User = Depends(current_user)) -> User:
        if user.role not in roles or (user.role == "admin" and not is_platform_admin(user)):
            raise HTTPException(403, "Action non autorisée pour votre rôle.")
        return user
    return dependency


# shortcut: compteur en mémoire d'un seul processus ; passer à Redis si l'API est répliquée.
_hits: dict[tuple[str, str], deque] = defaultdict(deque)
LIMITS = {"auth": 30, "api": 600}  # requêtes par minute et par adresse IP


def rate_limited(ip: str, bucket: str) -> bool:
    now = time.monotonic()
    hits = _hits[ip, bucket]
    while hits and now - hits[0] > 60:
        hits.popleft()
    if len(hits) >= LIMITS[bucket]:
        return True
    hits.append(now)
    return False
