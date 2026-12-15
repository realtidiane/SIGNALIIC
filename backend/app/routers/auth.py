"""Connexion, MFA (TOTP, WebAuthn, codes de secours), sessions, mots de passe et profil."""
import json
import secrets
import uuid
from datetime import timedelta
from urllib.parse import urlsplit

import pyotp
import webauthn
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, Response
from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.structs import (AuthenticatorSelectionCriteria, PublicKeyCredentialDescriptor,
                                      UserVerificationRequirement)

from .. import audit, clock, config, mail, security
from ..db import get_db
from ..models import AuthToken, MfaCredential, User, UserSession
from ..schemas import (CodeIn, LoginIn, PasswordChangeIn, PasswordForgotIn, PasswordResetIn, ProfileIn, ReauthIn,
                       WebAuthnRegisterIn, WebAuthnVerifyIn)

router = APIRouter(prefix="/api/auth", tags=["auth"])
RP_ID = urlsplit(config.APP_URL).hostname
BAD_LOGIN = "Identifiants invalides ou compte temporairement verrouillé."


def creds(db: Session, user: User, kind: str) -> list[MfaCredential]:
    return list(db.scalars(select(MfaCredential).where(
        MfaCredential.user_id == user.id, MfaCredential.kind == kind, MfaCredential.confirmed_at.is_not(None))))


def state(db: Session, session: UserSession) -> dict:
    user = session.user
    return {"mfa_verified": session.mfa_verified, "mfa_enrolled": bool(creds(db, user, "totp")),
            "webauthn_enrolled": bool(creds(db, user, "webauthn")), "csrf_token": session.csrf_token,
            "user": {"id": str(user.id), "email": user.email, "full_name": user.full_name, "role": user.role,
                     "org_id": str(user.org_id), "org_name": user.org.name}}


def locked(user: User) -> bool:
    return bool(user.locked_until and user.locked_until > clock.now())


def register_failure(db: Session, user: User, request: Request, action: str) -> None:
    user.failed_logins += 1
    if user.failed_logins >= security.MAX_FAILURES:
        user.locked_until = clock.now() + security.LOCK_TIME
        user.failed_logins = 0
        security.revoke_sessions(db, user.id)
        audit.log(db, "account_locked", user=user, ip=security.client_ip(request))
    audit.log(db, action, user=user, ip=security.client_ip(request))
    db.commit()


@router.post("/login")
def login(data: LoginIn, request: Request, response: Response, db: Session = Depends(get_db)):
    user = db.scalar(select(User).where(User.email == data.email.lower()))
    ok = security.verify_password(user.password_hash if user else None, data.password)
    if not user or not user.is_active or not user.org.is_active or locked(user):
        audit.log(db, "login_refused", user=user, ip=security.client_ip(request))
        db.commit()
        raise HTTPException(401, BAD_LOGIN)
    if not ok:
        register_failure(db, user, request, "login_failed")
        raise HTTPException(401, BAD_LOGIN)
    session = security.open_session(db, response, request, user, mfa_verified=False)
    db.commit()
    return state(db, session)


def complete_mfa(db: Session, session: UserSession, request: Request, response: Response, method: str) -> dict:
    """Rotation de session : le jeton d'avant MFA est détruit. Le compteur d'échecs n'est remis à zéro qu'ici."""
    user = session.user
    session.revoked_at = clock.now()
    user.failed_logins, user.locked_until = 0, None
    fresh = security.open_session(db, response, request, user, mfa_verified=True)
    audit.log(db, "login", user=user, ip=security.client_ip(request), detail={"mfa": method})
    db.commit()
    return state(db, fresh)


def pending_user(session: UserSession) -> User:
    if locked(session.user):
        raise HTTPException(401, BAD_LOGIN)
    return session.user


@router.get("/me")
def me(session: UserSession = Depends(security.any_session), db: Session = Depends(get_db)):
    return state(db, session)


@router.post("/mfa/totp/setup")
def totp_setup(session: UserSession = Depends(security.any_session), db: Session = Depends(get_db)):
    user = session.user
    if creds(db, user, "totp"):
        raise HTTPException(409, "Le MFA est déjà activé.")
    db.execute(delete(MfaCredential).where(MfaCredential.user_id == user.id, MfaCredential.kind == "totp"))
    secret = pyotp.random_base32()
    db.add(MfaCredential(user_id=user.id, kind="totp", secret=secret))
    db.commit()
    return {"secret": secret, "uri": pyotp.TOTP(secret).provisioning_uri(user.email, issuer_name="SignalIIC")}


def matching_step(secret: str, code: str, after: int) -> int | None:
    """Pas TOTP correspondant au code (±30 s), strictement postérieur au dernier utilisé (anti-rejeu)."""
    current = int(clock.now().timestamp()) // 30
    totp = pyotp.TOTP(secret)
    for step in (current - 1, current, current + 1):
        if step > after and secrets.compare_digest(totp.at(step * 30).encode(), code.encode()):
            return step
    return None


@router.post("/mfa/totp/verify")
def totp_verify(data: CodeIn, request: Request, response: Response,
                session: UserSession = Depends(security.any_session), db: Session = Depends(get_db)):
    user = pending_user(session)
    cred = db.scalar(select(MfaCredential).where(MfaCredential.user_id == user.id, MfaCredential.kind == "totp")
                     .with_for_update())
    step = matching_step(cred.secret, data.code, cred.counter) if cred else None
    if step is None:
        register_failure(db, user, request, "mfa_failed")
        raise HTTPException(401, "Code invalide.")
    cred.counter = step
    codes: list[str] = []
    if cred.confirmed_at is None:
        cred.confirmed_at = clock.now()
        codes = [secrets.token_hex(5) for _ in range(8)]
        db.add_all(MfaCredential(user_id=user.id, kind="recovery", secret=security.digest(c),
                                 confirmed_at=clock.now()) for c in codes)
        audit.log(db, "mfa_enabled", user=user, ip=security.client_ip(request))
    return {**complete_mfa(db, session, request, response, "totp"), "recovery_codes": codes}


@router.post("/mfa/recovery")
def recovery(data: CodeIn, request: Request, response: Response,
             session: UserSession = Depends(security.any_session), db: Session = Depends(get_db)):
    user = pending_user(session)
    wanted = security.digest(data.code.lower())
    match = next((c for c in creds(db, user, "recovery") if secrets.compare_digest(c.secret, wanted)), None)
    if not match:
        register_failure(db, user, request, "mfa_failed")
        raise HTTPException(401, "Code invalide.")
    db.delete(match)
    return complete_mfa(db, session, request, response, "recovery")


# --- WebAuthn : second facteur optionnel, ajouté après l'activation TOTP ---

def descriptors(db: Session, user: User):
    return [PublicKeyCredentialDescriptor(id=base64url_to_bytes(c.credential_id)) for c in creds(db, user, "webauthn")]


@router.post("/mfa/webauthn/register/options")
def webauthn_register_options(data: ReauthIn, request: Request,
                              session: UserSession = Depends(security.verified_session), db: Session = Depends(get_db)):
    user = session.user
    # Ajouter un facteur d'authentification exige de prouver à nouveau le mot de passe.
    if not security.verify_password(user.password_hash, data.password):
        register_failure(db, user, request, "reauth_failed")
        raise HTTPException(400, "Mot de passe incorrect.")
    options = webauthn.generate_registration_options(
        rp_id=RP_ID, rp_name="SignalIIC", user_id=user.id.bytes, user_name=user.email,
        user_display_name=user.full_name, exclude_credentials=descriptors(db, user),
        authenticator_selection=AuthenticatorSelectionCriteria(user_verification=UserVerificationRequirement.PREFERRED))
    session.challenge = options.challenge
    db.commit()
    return json.loads(webauthn.options_to_json(options))


def take_challenge(db: Session, session: UserSession) -> bytes:
    """Un défi ne sert qu'une fois, succès ou échec."""
    challenge, session.challenge = session.challenge, None
    db.commit()
    if not challenge:
        raise HTTPException(400, "Aucun défi en cours.")
    return challenge


@router.post("/mfa/webauthn/register/verify")
def webauthn_register_verify(data: WebAuthnRegisterIn, request: Request, tasks: BackgroundTasks,
                             session: UserSession = Depends(security.verified_session), db: Session = Depends(get_db)):
    challenge = take_challenge(db, session)
    try:
        result = webauthn.verify_registration_response(credential=data.credential, expected_challenge=challenge,
                                                       expected_rp_id=RP_ID, expected_origin=config.APP_URL)
    except Exception:
        raise HTTPException(400, "Clé de sécurité refusée.")
    db.add(MfaCredential(user_id=session.user_id, kind="webauthn", label=data.label,
                         credential_id=bytes_to_base64url(result.credential_id),
                         secret=bytes_to_base64url(result.credential_public_key), counter=result.sign_count,
                         confirmed_at=clock.now()))
    audit.log(db, "webauthn_added", user=session.user, ip=security.client_ip(request))
    db.commit()
    security_notice(tasks, session.user, "Une clé de sécurité a été ajoutée à votre compte.")
    return {"ok": True}


@router.post("/mfa/webauthn/options")
def webauthn_auth_options(session: UserSession = Depends(security.any_session), db: Session = Depends(get_db)):
    # Sinon une session déjà vérifiée obtiendrait un défi et enregistrerait une clé sans redonner le mot de passe.
    if session.mfa_verified:
        raise HTTPException(409, "Session déjà authentifiée.")
    options = webauthn.generate_authentication_options(rp_id=RP_ID, allow_credentials=descriptors(db, session.user))
    session.challenge = options.challenge
    db.commit()
    return json.loads(webauthn.options_to_json(options))


@router.post("/mfa/webauthn/verify")
def webauthn_auth_verify(data: WebAuthnVerifyIn, request: Request, response: Response,
                         session: UserSession = Depends(security.any_session), db: Session = Depends(get_db)):
    user = pending_user(session)
    challenge = take_challenge(db, session)
    cred = next((c for c in creds(db, user, "webauthn") if c.credential_id == data.credential.get("id")), None)
    try:
        if not cred:
            raise ValueError("clé inconnue")
        result = webauthn.verify_authentication_response(
            credential=data.credential, expected_challenge=challenge, expected_rp_id=RP_ID,
            expected_origin=config.APP_URL, credential_public_key=base64url_to_bytes(cred.secret),
            credential_current_sign_count=cred.counter)
    except Exception:
        register_failure(db, user, request, "mfa_failed")
        raise HTTPException(401, "Clé de sécurité refusée.")
    cred.counter = result.new_sign_count
    return complete_mfa(db, session, request, response, "webauthn")


@router.get("/mfa/credentials")
def list_credentials(user: User = Depends(security.current_user), db: Session = Depends(get_db)):
    return {"webauthn": [{"id": str(c.id), "label": c.label, "created_at": c.created_at}
                         for c in creds(db, user, "webauthn")],
            "recovery_codes_left": len(creds(db, user, "recovery"))}


@router.delete("/mfa/credentials/{cred_id}", status_code=204)
def remove_credential(cred_id: uuid.UUID, request: Request, tasks: BackgroundTasks,
                      user: User = Depends(security.current_user), db: Session = Depends(get_db)):
    cred = db.get(MfaCredential, cred_id)
    if not cred or cred.user_id != user.id or cred.kind != "webauthn":
        raise HTTPException(404, "Introuvable.")
    db.delete(cred)
    audit.log(db, "webauthn_removed", user=user, ip=security.client_ip(request))
    db.commit()
    security_notice(tasks, user, "Une clé de sécurité a été retirée de votre compte.")


# --- sessions ---

@router.post("/logout", status_code=204)
def logout(request: Request, response: Response, session: UserSession = Depends(security.any_session),
           db: Session = Depends(get_db)):
    session.revoked_at = clock.now()
    audit.log(db, "logout", user=session.user, ip=security.client_ip(request))
    db.commit()
    response.delete_cookie(security.COOKIE, path="/", secure=True, httponly=True, samesite="strict")


@router.get("/sessions")
def sessions(current: UserSession = Depends(security.verified_session), db: Session = Depends(get_db)):
    now = clock.now()
    rows = db.scalars(select(UserSession).where(
        UserSession.user_id == current.user_id, UserSession.revoked_at.is_(None), UserSession.mfa_verified,
        UserSession.expires_at > now, UserSession.last_seen_at > now - security.IDLE_TTL)
        .order_by(UserSession.created_at.desc()))
    return [{"id": str(s.id), "ip": s.ip, "user_agent": s.user_agent, "created_at": s.created_at,
             "last_seen_at": s.last_seen_at, "current": s.id == current.id} for s in rows]


@router.delete("/sessions/{session_id}", status_code=204)
def revoke(session_id: uuid.UUID, request: Request, current: UserSession = Depends(security.verified_session),
           db: Session = Depends(get_db)):
    target = db.get(UserSession, session_id)
    if not target or target.user_id != current.user_id:
        raise HTTPException(404, "Introuvable.")
    target.revoked_at = clock.now()
    audit.log(db, "session_revoked", user=current.user, ip=security.client_ip(request))
    db.commit()


# --- mot de passe et profil ---

def security_notice(tasks: BackgroundTasks, user: User, change: str) -> None:
    tasks.add_task(mail.send, user.email, "SignalIIC : sécurité de votre compte",
                   f"Bonjour {user.full_name},\n\n{change}\n\n"
                   "Si vous n'êtes pas à l'origine de ce changement, prévenez votre administrateur.\n")


def issue_token(db: Session, user: User, purpose: str, tasks: BackgroundTasks) -> str:
    """Crée un lien à usage unique ; seul son condensat est stocké."""
    db.execute(update(AuthToken).where(AuthToken.user_id == user.id, AuthToken.used_at.is_(None))
               .values(used_at=clock.now()))
    token = secrets.token_urlsafe(32)
    ttl = timedelta(hours=72) if purpose == "invite" else timedelta(minutes=30)
    db.add(AuthToken(user_id=user.id, purpose=purpose, token_hash=security.digest(token),
                     expires_at=clock.now() + ttl))
    link = f"{config.APP_URL}/mot-de-passe#token={token}"  # fragment : jamais transmis dans les journaux HTTP
    subject = "Invitation SignalIIC" if purpose == "invite" else "Réinitialisation de votre mot de passe SignalIIC"
    tasks.add_task(mail.send, user.email, subject,
                   f"Bonjour {user.full_name},\n\nDéfinissez votre mot de passe :\n{link}\n\n"
                   "Ce lien est à usage unique et expire. Ignorez ce message si vous n'êtes pas concerné.\n")
    return token


@router.post("/password/forgot", status_code=202)
def forgot(data: PasswordForgotIn, request: Request, tasks: BackgroundTasks, db: Session = Depends(get_db)):
    user = db.scalar(select(User).where(User.email == data.email.lower()))
    if user and user.is_active:
        issue_token(db, user, "reset", tasks)
        audit.log(db, "password_reset_requested", user=user, ip=security.client_ip(request))
        db.commit()
    return {"message": "Si un compte existe, un e-mail vient d'être envoyé."}


@router.post("/password/reset", status_code=204)
def reset(data: PasswordResetIn, request: Request, tasks: BackgroundTasks, db: Session = Depends(get_db)):
    row = db.scalar(select(AuthToken).where(AuthToken.token_hash == security.digest(data.token)).with_for_update())
    if not row or row.used_at or row.expires_at <= clock.now():
        raise HTTPException(400, "Lien invalide ou expiré.")
    user = db.get(User, row.user_id)
    if not user.is_active:
        raise HTTPException(400, "Lien invalide ou expiré.")
    security.check_password_policy(data.password, user.email)
    user.password_hash = security.hasher.hash(data.password)
    user.failed_logins, user.locked_until = 0, None
    row.used_at = clock.now()
    security.revoke_sessions(db, user.id)
    audit.log(db, "password_set", user=user, ip=security.client_ip(request))
    db.commit()
    security_notice(tasks, user, "Votre mot de passe a été défini.")


@router.post("/password/change", status_code=204)
def change_password(data: PasswordChangeIn, request: Request, tasks: BackgroundTasks,
                    session: UserSession = Depends(security.verified_session), db: Session = Depends(get_db)):
    user = session.user
    if not security.verify_password(user.password_hash, data.current_password):
        register_failure(db, user, request, "password_change_failed")
        raise HTTPException(400, "Mot de passe actuel incorrect.")
    security.check_password_policy(data.new_password, user.email)
    user.password_hash = security.hasher.hash(data.new_password)
    security.revoke_sessions(db, user.id, keep=session.id)
    audit.log(db, "password_changed", user=user, ip=security.client_ip(request))
    db.commit()
    security_notice(tasks, user, "Votre mot de passe a été modifié.")


@router.patch("/profile")
def profile(data: ProfileIn, request: Request, session: UserSession = Depends(security.verified_session),
            db: Session = Depends(get_db)):
    session.user.full_name = data.full_name
    audit.log(db, "profile_updated", user=session.user, ip=security.client_ip(request))
    db.commit()
    return state(db, session)
