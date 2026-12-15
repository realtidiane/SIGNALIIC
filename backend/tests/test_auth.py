import hashlib
import json
import os
import re
import struct

import cbor2
import pyotp
from conftest import PASSWORD, code, login, make_org, make_user, new_client, password_login
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from sqlalchemy import select
from webauthn.helpers import bytes_to_base64url

from app.models import User


def test_mfa_is_mandatory_and_enrollment_rotates_session(time):
    user = make_user(make_org("Demo A"), "declarant", mfa=False)
    client, response = password_login(user["email"])
    assert response.json()["mfa_verified"] is False
    for path in ("/api/incidents", "/api/dashboard", "/api/notifications", "/api/auth/sessions"):
        assert client.get(path).status_code == 403, path
    pending_cookie = client.cookies["__Host-sid"]
    secret = client.post("/api/auth/mfa/totp/setup").json()["secret"]
    verified = client.post("/api/auth/mfa/totp/verify", json={"code": code(secret)})
    assert verified.status_code == 200 and len(verified.json()["recovery_codes"]) == 8
    assert client.cookies["__Host-sid"] != pending_cookie
    assert client.get("/api/incidents").status_code == 200
    stale = new_client()
    stale.cookies.set("__Host-sid", pending_cookie)
    assert stale.get("/api/auth/me").status_code == 401
    assert client.post("/api/auth/mfa/totp/setup", headers={"x-csrf-token": verified.json()["csrf_token"]}
                       ).status_code == 409


def test_cookie_flags():
    user = make_user(make_org("Demo A"), "lecteur")
    cookie = password_login(user["email"])[1].headers["set-cookie"].lower()
    assert all(flag in cookie for flag in ("httponly", "secure", "samesite=strict", "path=/"))


def test_totp_code_cannot_be_replayed(time):
    user = make_user(make_org("Demo A"), "lecteur")
    current = code(user["secret"])
    first, _ = password_login(user["email"])
    assert first.post("/api/auth/mfa/totp/verify", json={"code": current}).status_code == 200
    second, _ = password_login(user["email"])
    assert second.post("/api/auth/mfa/totp/verify", json={"code": current}).status_code == 401


def test_recovery_code_works_once():
    user = make_user(make_org("Demo A"), "lecteur", mfa=False)
    client, _ = password_login(user["email"])
    secret = client.post("/api/auth/mfa/totp/setup").json()["secret"]
    recovery = client.post("/api/auth/mfa/totp/verify", json={"code": pyotp.TOTP(secret).now()}
                           ).json()["recovery_codes"][0]
    for expected in (200, 401):
        other, _ = password_login(user["email"])
        assert other.post("/api/auth/mfa/recovery", json={"code": recovery}).status_code == expected


def test_lockout_after_five_failures_then_expires(time):
    user = make_user(make_org("Demo A"), "lecteur")
    for _ in range(5):
        assert password_login(user["email"], "mauvais-mot-de-passe")[1].status_code == 401
    assert password_login(user["email"])[1].status_code == 401
    time.advance(minutes=16)
    assert password_login(user["email"])[1].status_code == 200


def test_mfa_brute_force_is_not_reset_by_password_step():
    user = make_user(make_org("Demo A"), "lecteur")
    for _ in range(5):
        client, response = password_login(user["email"])
        assert response.status_code == 200
        assert client.post("/api/auth/mfa/totp/verify", json={"code": "000000x"}).status_code == 401
    assert password_login(user["email"])[1].status_code == 401


def test_no_account_enumeration():
    user = make_user(make_org("Demo A"), "lecteur")
    wrong = password_login(user["email"], "mauvais-mot-de-passe")[1]
    unknown = password_login("personne@demo.example", "mauvais-mot-de-passe")[1]
    assert (wrong.status_code, wrong.json()) == (unknown.status_code, unknown.json())
    known = new_client().post("/api/auth/password/forgot", json={"email": user["email"]})
    ghost = new_client().post("/api/auth/password/forgot", json={"email": "personne@demo.example"})
    assert (known.status_code, known.json()) == (ghost.status_code, ghost.json())


def test_csrf_and_origin():
    user = make_user(make_org("Demo A"), "lecteur")
    client = login(user)
    token = client.headers.pop("x-csrf-token")
    body = {"full_name": "Nom modifié"}
    assert client.patch("/api/auth/profile", json=body).status_code == 403
    assert client.patch("/api/auth/profile", json=body, headers={"x-csrf-token": "faux"}).status_code == 403
    good = {"x-csrf-token": token}
    assert client.patch("/api/auth/profile", json=body,
                        headers={**good, "origin": "https://evil.example"}).status_code == 403
    assert client.patch("/api/auth/profile", json=body, headers=good).status_code == 200


def test_idle_and_absolute_expiry_and_logout(time):
    user = make_user(make_org("Demo A"), "lecteur")
    idle = login(user)
    time.advance(minutes=31)
    assert idle.get("/api/auth/me").status_code == 401
    active = login(user)
    for _ in range(20):
        time.advance(minutes=25)
        active.get("/api/auth/me")
    assert active.get("/api/auth/me").status_code == 401  # plus de 8 h
    out = login(user)
    cookie = out.cookies["__Host-sid"]
    assert out.post("/api/auth/logout").status_code == 204
    replay = new_client()
    replay.cookies.set("__Host-sid", cookie)
    assert replay.get("/api/auth/me").status_code == 401


def test_sessions_can_be_listed_and_revoked():
    user = make_user(make_org("Demo A"), "lecteur")
    first, second = login(user), login(user)
    rows = second.get("/api/auth/sessions").json()
    assert len(rows) == 2
    other = next(r for r in rows if not r["current"])
    assert second.delete(f"/api/auth/sessions/{other['id']}").status_code == 204
    assert first.get("/api/auth/me").status_code == 401
    stranger = login(make_user(make_org("Demo B"), "lecteur"))
    mine = second.get("/api/auth/sessions").json()[0]["id"]
    assert stranger.delete(f"/api/auth/sessions/{mine}").status_code == 404


def token_from(mail_body: str) -> str:
    return re.search(r"#token=([\w-]+)", mail_body).group(1)


def test_password_reset_is_single_use_expiring_and_revokes_sessions(outbox, time):
    user = make_user(make_org("Demo A"), "lecteur")
    session = login(user)
    anonymous = new_client()
    anonymous.post("/api/auth/password/forgot", json={"email": user["email"]})
    token = token_from(outbox[-1][2])
    weak = anonymous.post("/api/auth/password/reset", json={"token": token, "password": "court"})
    assert weak.status_code == 422
    new = {"token": token, "password": "Une-toute-nouvelle-phrase-7"}
    assert anonymous.post("/api/auth/password/reset", json=new).status_code == 204
    assert anonymous.post("/api/auth/password/reset", json=new).status_code == 400
    assert session.get("/api/auth/me").status_code == 401
    assert password_login(user["email"], PASSWORD)[1].status_code == 401
    assert password_login(user["email"], new["password"])[1].json()["mfa_enrolled"] is True  # MFA conservé
    anonymous.post("/api/auth/password/forgot", json={"email": user["email"]})
    time.advance(minutes=31)
    expired = {"token": token_from(outbox[-1][2]), "password": "Encore-une-autre-phrase-9"}
    assert anonymous.post("/api/auth/password/reset", json=expired).status_code == 400


def test_invitation_flow(a, outbox):
    admin = a["admin"]
    created = admin.post("/api/users", json={"email": "nouveau@demo.example", "full_name": "Nouveau Fictif",
                                             "org_id": str(a.org.id), "role": "lecteur"})
    assert created.status_code == 201 and created.json()["activated"] is False
    assert outbox[-1][0] == "nouveau@demo.example"
    body = {"token": token_from(outbox[-1][2]), "password": "Phrase-de-passe-invitee-5"}
    assert new_client().post("/api/auth/password/reset", json=body).status_code == 204
    response = password_login("nouveau@demo.example", body["password"])[1]
    assert response.status_code == 200 and response.json()["mfa_enrolled"] is False


def test_password_change_notifies_the_owner(a, outbox):
    body = {"current_password": PASSWORD, "new_password": "Une-toute-nouvelle-phrase-7"}
    assert a["lecteur"].post("/api/auth/password/change", json=body).status_code == 204
    assert [subject for _, subject, _ in outbox] == ["SignalIIC : sécurité de votre compte"]


def test_verified_session_cannot_get_a_challenge_without_password(a):
    assert a["lecteur"].post("/api/auth/mfa/webauthn/options").status_code == 409


def test_refused_access_is_logged(a, caplog):
    assert a["lecteur"].get("/api/users").status_code == 403
    assert "refus 403 GET /api/users" in caplog.text


def test_password_change(a):
    client = a["lecteur"]
    bad = {"current_password": "faux", "new_password": "Une-toute-nouvelle-phrase-7"}
    assert client.post("/api/auth/password/change", json=bad).status_code == 400
    assert client.post("/api/auth/password/change", json={**bad, "current_password": PASSWORD}).status_code == 204
    assert client.get("/api/auth/me").status_code == 200


def test_passwords_are_argon2id(db):
    make_user(make_org("Demo A"), "lecteur")
    assert db.scalar(select(User.password_hash)).startswith("$argon2id$")


def test_rate_limit():
    client = new_client()
    codes = [client.post("/api/auth/password/forgot", json={"email": "x@demo.example"}).status_code
             for _ in range(32)]
    assert codes[0] == 202 and codes[-1] == 429


class SoftKey:
    """Authentificateur WebAuthn logiciel minimal (ES256, attestation « none »)."""
    origin, rp_id = "https://localhost:8443", "localhost"

    def __init__(self):
        self.key, self.id, self.count = ec.generate_private_key(ec.SECP256R1()), os.urandom(16), 0

    def client_data(self, kind, challenge) -> bytes:
        return json.dumps({"type": kind, "challenge": challenge, "origin": self.origin}).encode()

    def auth_data(self, flags, attested=b"") -> bytes:
        return hashlib.sha256(self.rp_id.encode()).digest() + bytes([flags]) + struct.pack(">I", self.count) + attested

    def wrap(self, response: dict) -> dict:
        ident = bytes_to_base64url(self.id)
        return {"id": ident, "rawId": ident, "type": "public-key",
                "response": {k: bytes_to_base64url(v) for k, v in response.items()}}

    def register(self, options: dict) -> dict:
        n = self.key.public_key().public_numbers()
        cose = cbor2.dumps({1: 2, 3: -7, -1: 1, -2: n.x.to_bytes(32, "big"), -3: n.y.to_bytes(32, "big")})
        attested = bytes(16) + struct.pack(">H", len(self.id)) + self.id + cose
        attestation = cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": self.auth_data(0x45, attested)})
        return self.wrap({"clientDataJSON": self.client_data("webauthn.create", options["challenge"]),
                          "attestationObject": attestation})

    def authenticate(self, options: dict) -> dict:
        self.count += 1
        client = self.client_data("webauthn.get", options["challenge"])
        auth = self.auth_data(0x05)
        signature = self.key.sign(auth + hashlib.sha256(client).digest(), ec.ECDSA(hashes.SHA256()))
        return self.wrap({"clientDataJSON": client, "authenticatorData": auth, "signature": signature})


def test_webauthn_as_second_factor():
    user = make_user(make_org("Demo A"), "lecteur")
    client, key = login(user), SoftKey()
    url = "/api/auth/mfa/webauthn/register/options"
    assert client.post(url, json={"password": "mauvais"}).status_code == 400
    options = client.post(url, json={"password": PASSWORD}).json()
    body = {"label": "Clé de test", "credential": key.register(options)}
    assert client.post("/api/auth/mfa/webauthn/register/verify", json=body).status_code == 200
    assert client.post("/api/auth/mfa/webauthn/register/verify", json=body).status_code == 400  # défi consommé

    other, _ = password_login(user["email"])
    assert other.get("/api/incidents").status_code == 403
    options = other.post("/api/auth/mfa/webauthn/options").json()
    assertion = key.authenticate(options)
    assert other.post("/api/auth/mfa/webauthn/verify", json={"credential": assertion}).status_code == 200
    assert other.get("/api/incidents").status_code == 200

    replay, _ = password_login(user["email"])
    replay.post("/api/auth/mfa/webauthn/options")
    assert replay.post("/api/auth/mfa/webauthn/verify", json={"credential": assertion}).status_code == 401
    intruder, _ = password_login(user["email"])
    options = intruder.post("/api/auth/mfa/webauthn/options").json()
    forged = SoftKey().authenticate(options)
    assert intruder.post("/api/auth/mfa/webauthn/verify", json={"credential": forged}).status_code == 401
