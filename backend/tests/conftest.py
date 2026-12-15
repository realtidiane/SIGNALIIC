"""Tests contre un vrai PostgreSQL et un vrai ClamAV (voir docs/test-report.md pour les lancer).
La base visée par TEST_OWNER_URL est EFFACÉE : elle doit avoir « test » dans son nom."""
import base64
import os
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from sqlalchemy import create_engine, make_url, text

OWNER_URL = os.environ.get("TEST_OWNER_URL", "postgresql+psycopg://postgres:test@127.0.0.1:55432/signaliic_test")
url = make_url(OWNER_URL)
assert "test" in url.database, "base de test obligatoire"

for name in ("DATA_KEY", "AUDIT_KEY", "SIGNING_KEY"):
    os.environ[name] = base64.b64encode(os.urandom(32)).decode()
os.environ.update(
    DATABASE_URL=url.set(username="signaliic_app", password="app-test").render_as_string(hide_password=False),
    MIGRATION_DATABASE_URL=OWNER_URL, APP_URL="https://localhost:8443", SMTP_HOST="",
    STORAGE_DIR=tempfile.mkdtemp(prefix="signaliic-"),
    CLAMAV_HOST=os.environ.get("TEST_CLAMAV_HOST", "127.0.0.1"),
    CLAMAV_PORT=os.environ.get("TEST_CLAMAV_PORT", "13310"),
)

import pyotp  # noqa: E402
from alembic import command  # noqa: E402
from alembic.config import Config  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import select  # noqa: E402

from app import clock, mail, security  # noqa: E402
from app.db import SessionLocal, engine  # noqa: E402
from app.main import app  # noqa: E402
from app.models import Base, MfaCredential, Organization, Role, User  # noqa: E402

PASSWORD = "Un-mot-de-passe-solide-42"
BACKEND = Path(__file__).resolve().parents[1]
owner = create_engine(OWNER_URL)


@pytest.fixture(scope="session", autouse=True)
def schema():
    with owner.begin() as c:
        c.execute(text("""DO $$ BEGIN
            IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='signaliic_app')
            THEN CREATE ROLE signaliic_app LOGIN PASSWORD 'app-test'; END IF; END $$"""))
        c.execute(text("DROP SCHEMA public CASCADE"))
        c.execute(text("CREATE SCHEMA public"))
    config = Config(str(BACKEND / "alembic.ini"))
    config.set_main_option("script_location", str(BACKEND / "alembic"))
    command.upgrade(config, "head")
    yield
    engine.dispose()


class FakeClock:
    def __init__(self):
        self.current = datetime.now(timezone.utc).replace(microsecond=0)

    def __call__(self):
        return self.current

    def advance(self, **kwargs):
        self.current += timedelta(**kwargs)


@pytest.fixture
def time(monkeypatch):
    fake = FakeClock()
    monkeypatch.setattr(clock, "source", fake)
    return fake


@pytest.fixture
def outbox(monkeypatch):
    sent = []
    monkeypatch.setattr(mail, "send", lambda to, subject, body: sent.append((to, subject, body)) or True)
    return sent


@pytest.fixture(autouse=True)
def clean():
    security._hits.clear()
    tables = ", ".join(t.name for t in Base.metadata.sorted_tables if t.name != "roles")
    with owner.begin() as c:
        c.execute(text("ALTER TABLE audit_logs DISABLE TRIGGER audit_append_only"))
        c.execute(text(f"TRUNCATE {tables} CASCADE"))
        c.execute(text("ALTER TABLE audit_logs ENABLE TRIGGER audit_append_only"))


@pytest.fixture
def db():
    with SessionLocal() as session:
        yield session


def make_org(name: str, platform: bool = False) -> Organization:
    with SessionLocal() as db:
        org = Organization(name=name, is_platform=platform)
        db.add(org)
        db.commit()
        return org


def make_user(org: Organization, role: str, email: str | None = None, mfa: bool = True) -> dict:
    email = email or f"{role}@{org.name.lower().replace(' ', '-')}.example"
    secret = pyotp.random_base32()
    with SessionLocal() as db:
        user = User(org_id=org.id, email=email, full_name=f"Fictif {role}",
                    role_ref=db.scalar(select(Role).where(Role.name == role)),
                    password_hash=security.hasher.hash(PASSWORD))
        db.add(user)
        db.flush()
        if mfa:
            db.add(MfaCredential(user_id=user.id, kind="totp", secret=secret, confirmed_at=clock.now()))
        db.commit()
        return {"id": str(user.id), "email": email, "secret": secret, "org_id": str(org.id), "role": role}


def new_client() -> TestClient:
    return TestClient(app, base_url="https://localhost:8443")


def password_login(email: str, password: str = PASSWORD) -> tuple[TestClient, object]:
    client = new_client()
    response = client.post("/api/auth/login", json={"email": email, "password": password})
    if response.status_code == 200:
        client.headers["x-csrf-token"] = response.json()["csrf_token"]
    return client, response


def code(secret: str) -> str:
    return pyotp.TOTP(secret).at(clock.now())


def login(user: dict) -> TestClient:
    client, response = password_login(user["email"])
    assert response.status_code == 200, response.text
    with SessionLocal() as db:  # autorise plusieurs connexions dans le même pas TOTP
        for cred in db.scalars(select(MfaCredential).where(MfaCredential.kind == "totp",
                                                           MfaCredential.user_id == user["id"])):
            cred.counter = 0
        db.commit()
    response = client.post("/api/auth/mfa/totp/verify", json={"code": code(user["secret"])})
    assert response.status_code == 200, response.text
    client.headers["x-csrf-token"] = response.json()["csrf_token"]
    return client


ROLES = ("declarant", "rssi", "lecteur", "admin")


class Tenant:
    # Les deux organisations de test portent un compte « admin » ; ce rôle n'est valide que dans une
    # organisation plateforme (voir test_revue_constats.py pour le cas d'une organisation cliente).
    def __init__(self, name: str, platform: bool = True):
        self.org = make_org(name, platform)
        self.users = {role: make_user(self.org, role) for role in ROLES}

    def __getitem__(self, role: str) -> TestClient:
        return login(self.users[role])


@pytest.fixture
def a():
    return Tenant("Demo A")


@pytest.fixture
def b():
    return Tenant("Demo B")


def payload(**over) -> dict:
    data = {
        "title": "Rançongiciel fictif", "type": "Rançongiciel", "severity": "critical",
        "detected_at": clock.now().isoformat(), "description": "Chiffrement de fichiers sur un serveur fictif.",
        "systems": [{"name": "SRV-01", "system_type": "Serveur", "ip_address": "192.0.2.55"}],
        "impact": {"availability": "high", "users_affected": 12, "consequences": "Arrêt partiel."},
        "actions": {"taken": "Isolation réseau."},
        "contacts": {"owner": {"name": "Responsable fictif", "email": "resp@demo.example", "phone": "000"}},
    }
    return {**data, **over}


def declare(client: TestClient, **over) -> dict:
    response = client.post("/api/incidents", json=payload(**over))
    assert response.status_code == 201, response.text
    return response.json()
