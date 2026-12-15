import json
from concurrent.futures import ThreadPoolExecutor

import pytest
from conftest import declare, make_org, make_user, owner, password_login
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app import audit, cli
from app.db import SessionLocal


def tamper(statement: str) -> None:
    """Simule un administrateur de base (propriétaire) qui neutralise le trigger."""
    with owner.begin() as c:
        c.execute(text("ALTER TABLE audit_logs DISABLE TRIGGER audit_append_only"))
        c.execute(text(statement))
        c.execute(text("ALTER TABLE audit_logs ENABLE TRIGGER audit_append_only"))


def test_chain_records_actions_and_verifies(a, db):
    declarant = a["declarant"]
    url = f"/api/incidents/{declare(declarant)['id']}"
    declarant.get(url)
    declarant.post("/api/auth/logout")
    actions = set(db.scalars(text("SELECT action FROM audit_logs")))
    assert {"login", "logout", "incident_created", "incident_viewed"} <= actions
    result = a["admin"].get("/api/audit/verify").json()
    assert result["valid"] and result["count"] >= 4


@pytest.mark.parametrize("statement", ["UPDATE audit_logs SET action='x'", "DELETE FROM audit_logs"])
def test_application_role_and_trigger_forbid_changes(a, db, statement):
    a["declarant"]
    with pytest.raises(DBAPIError, match="permission denied|droit refusé"):
        db.execute(text(statement))
    db.rollback()
    with pytest.raises(DBAPIError, match="ajout seul"):
        with owner.begin() as c:
            c.execute(text(statement))


def test_tampering_is_detected(a, db):
    declarant = a["declarant"]
    declare(declarant)
    assert audit.verify(db)["valid"]
    tamper("UPDATE audit_logs SET ip='203.0.113.9' WHERE id=(SELECT min(id) FROM audit_logs)")
    db.expire_all()
    result = audit.verify(db)
    assert result["valid"] is False and result["first_invalid_id"]


def test_deletion_in_the_middle_is_detected(a, db):
    declarant = a["declarant"]
    declare(declarant)
    declare(declarant)
    tamper("DELETE FROM audit_logs WHERE id=(SELECT min(id)+1 FROM audit_logs)")
    assert audit.verify(db)["valid"] is False


def test_signed_export_reveals_truncation_and_forgery(a, db, tmp_path, capsys):
    declare(a["declarant"])
    export = a["admin"].get("/api/audit/export").json()
    assert audit.check_export(export) == []
    path = tmp_path / "export.json"
    path.write_text(json.dumps(export), encoding="utf-8")
    assert cli.main(["verify-audit", str(path)]) == 0
    export["entries"][0]["action"] = "falsifié"
    assert audit.check_export(export) == ["signature invalide"]
    tamper("DELETE FROM audit_logs WHERE id=(SELECT max(id) FROM audit_logs)")
    db.expire_all()
    assert audit.verify(db)["valid"] is True  # la chaîne seule ne voit pas une troncature
    assert cli.main(["verify-audit", str(path)]) == 1  # l'export signé, si


def test_organisation_and_user_management(a, db, outbox):
    admin = a["admin"]
    org = admin.post("/api/organizations", json={"name": "Nouvelle Org"}).json()
    assert admin.post("/api/organizations", json={"name": "Nouvelle Org"}).status_code == 409
    changed = admin.patch(f"/api/organizations/{org['id']}", json={"name": "Nouvelle Org", "sector": "Test"})
    assert changed.json()["sector"] == "Test"
    duplicate = {"email": a.users["rssi"]["email"], "full_name": "Doublon", "org_id": org["id"], "role": "rssi"}
    assert admin.post("/api/users", json=duplicate).status_code in (409, 422)
    target = a["declarant"]
    uid = a.users["declarant"]["id"]
    assert admin.patch(f"/api/users/{uid}", json={"role": "lecteur"}).json()["role"] == "lecteur"
    assert target.get("/api/auth/me").status_code == 401  # session révoquée
    assert admin.patch(f"/api/users/{uid}", json={"is_active": False}).json()["is_active"] is False
    assert password_login(a.users["declarant"]["email"])[1].status_code == 401
    me = a.users["admin"]["id"]
    assert admin.patch(f"/api/users/{me}", json={"role": "lecteur"}).status_code == 409
    assert admin.post(f"/api/users/{a.users['rssi']['id']}/reset-mfa").status_code == 204
    assert password_login(a.users["rssi"]["email"])[1].json()["mfa_enrolled"] is False
    assert "role_changed" in set(db.scalars(text("SELECT action FROM audit_logs")))


def test_deactivated_organisation_cuts_access(a):
    other = make_org("Fermée")
    user = make_user(other, "lecteur", email="u@fermee.example")
    admin = a["admin"]
    admin.patch(f"/api/organizations/{other.id}", json={"name": "Fermée", "is_active": False})
    assert password_login(user["email"])[1].status_code == 401


def test_cli_creates_first_admin(outbox, capsys):
    assert cli.main(["create-admin", "chef@demo.example", "Chef Fictif", "Org CLI"]) == 0
    assert "#token=" in capsys.readouterr().out


def test_concurrent_writes_do_not_fork_the_chain(db):
    def write(n):
        with SessionLocal() as session:
            audit.log(session, "concurrent", target=n)
            session.commit()

    with ThreadPoolExecutor(8) as pool:
        list(pool.map(write, range(80)))
    result = audit.verify(db)
    assert result["valid"] and result["count"] == 80
