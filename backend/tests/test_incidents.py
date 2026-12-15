import io

from conftest import declare, payload
from pypdf import PdfReader
from sqlalchemy import text


def test_partial_draft_autosave_and_submission_rules(a):
    declarant = a["declarant"]
    draft = declarant.post("/api/incidents", json={"title": "Brouillon"}).json()
    assert draft["status"] == "draft" and draft["deadline"]["state"] == "none"
    url = f"/api/incidents/{draft['id']}"
    refused = declarant.post(url + "/submit")
    assert refused.status_code == 422 and "description" in refused.json()["detail"]
    assert declarant.patch(url, json={"description": "Texte"}).json()["title"] == "Brouillon"
    complete = declarant.patch(url, json=payload()).json()
    assert complete["systems"][0]["ip_address"] == "192.0.2.55"
    assert declarant.patch(url, json=payload()).status_code == 200  # réécriture idempotente des sections
    assert declarant.post(url + "/submit").json()["status"] == "submitted"
    assert declarant.patch(url, json={"title": "Trop tard"}).status_code == 409


def test_input_validation(a):
    declarant = a["declarant"]
    for bad in ({"severity": "apocalyptique"}, {"title": "x" * 201}, {"status": "validated"},
                {"detected_at": "2999-01-01T00:00:00Z"}, {"detected_at": "2026-01-01T00:00:00"},
                {"title": "a\u0000b"}, {"impact": {"users_affected": -1}}):
        assert declarant.post("/api/incidents", json=bad).status_code == 422, bad


def test_review_workflow(a, time):
    declarant, rssi = a["declarant"], a["rssi"]
    url = f"/api/incidents/{declare(declarant)['id']}"
    assert rssi.post(url + "/review", json={"decision": "validate"}).status_code == 409  # pas encore soumise
    declarant.post(url + "/submit")
    assert rssi.post(url + "/review", json={"decision": "correction"}).status_code == 422
    assert rssi.post(url + "/review", json={"decision": "observation", "comment": "Vu."}).json()["status"] == "submitted"
    returned = rssi.post(url + "/review", json={"decision": "correction", "comment": "Préciser le périmètre."})
    assert returned.json()["status"] == "correction_requested"
    declarant.patch(url, json={"description": "Périmètre précisé."})
    declarant.post(url + "/submit")
    assert rssi.post(url + "/transmit").status_code == 409  # validation obligatoire d'abord
    validated = rssi.post(url + "/review", json={"decision": "validate"}).json()
    assert validated["status"] == "validated" and validated["validated_at"]
    assert [v["decision"] for v in validated["validations"]] == ["observation", "correction", "validate"]
    assert rssi.post(url + "/transmit").json()["deadline"]["state"] == "met"
    assert rssi.post(url + "/close").json()["status"] == "closed"
    actions = [h["action"] for h in rssi.get(url + "/history").json()]
    assert {"incident_created", "incident_validate", "incident_correction", "incident_transmitted"} <= set(actions)


def test_reject_requires_justification_and_is_final(a):
    declarant, rssi = a["declarant"], a["rssi"]
    url = f"/api/incidents/{declare(declarant)['id']}"
    declarant.post(url + "/submit")
    assert rssi.post(url + "/review", json={"decision": "reject"}).status_code == 422
    assert rssi.post(url + "/review", json={"decision": "reject", "comment": "Faux positif."}).json()[
        "status"] == "rejected"
    assert declarant.patch(url, json={"title": "x"}).status_code == 409


def test_roles(a):
    declarant, rssi, reader, admin = a["declarant"], a["rssi"], a["lecteur"], a["admin"]
    url = f"/api/incidents/{declare(declarant)['id']}"
    for client in (rssi, reader, admin):
        assert client.get(url).status_code == 200
        assert client.post("/api/incidents", json=payload()).status_code == 403
        assert client.patch(url, json={"title": "x"}).status_code == 403
    declarant.post(url + "/submit")
    for client in (declarant, reader, admin):
        assert client.post(url + "/review", json={"decision": "validate"}).status_code == 403
        assert client.post(url + "/transmit").status_code == 403
    for client in (declarant, rssi, reader):
        for path in ("/api/users", "/api/organizations", "/api/settings", "/api/audit/export"):
            assert client.get(path).status_code == 403, path
        assert client.post("/api/organizations", json={"name": "Pirate"}).status_code == 403
    assert reader.get("/api/audit").status_code == 403


def test_sensitive_fields_are_encrypted_in_database(a, db):
    declare(a["declarant"])
    rows = db.execute(text("""SELECT i.description, s.ip_address, c.email, m.consequences, x.description
        FROM incidents i JOIN incident_systems s ON s.incident_id=i.id
        JOIN incident_contacts c ON c.incident_id=i.id AND c.kind='owner'
        JOIN incident_impacts m ON m.incident_id=i.id JOIN incident_actions x ON x.incident_id=i.id
        LIMIT 1""")).one()
    assert all(value.startswith("v1:") for value in rows)
    assert not any(word in " ".join(rows) for word in ("serveur", "192.0.2", "resp@demo", "Arrêt"))
    assert all(v.startswith("v1:") for v in db.scalars(text("SELECT secret FROM mfa_credentials")))


def test_injection_strings_are_stored_literally(a):
    declarant = a["declarant"]
    hostile = "<script>alert(1)</script>'; DROP TABLE incidents;--"
    created = declare(declarant, title=hostile, description=hostile)
    url = f"/api/incidents/{created['id']}"
    assert declarant.get(url).json()["title"] == hostile
    assert declarant.get("/api/incidents", params={"q": "' OR 1=1 --"}).json() == []
    assert declarant.get("/api/incidents", params={"q": "%"}).json() == []
    assert declarant.get(url + "/pdf").status_code == 200


def test_security_headers(a):
    headers = a["lecteur"].get("/api/incidents").headers
    assert headers["x-content-type-options"] == "nosniff" and headers["x-frame-options"] == "DENY"
    assert "default-src 'none'" in headers["content-security-policy"] and headers["cache-control"] == "no-store"


def test_pdf_dossier(a):
    declarant, rssi = a["declarant"], a["rssi"]
    incident = declare(declarant, description="Paragraphe long. " * 280)
    url = f"/api/incidents/{incident['id']}"
    declarant.post(url + "/submit")
    rssi.post(url + "/review", json={"decision": "validate", "comment": "Conforme."})
    response = rssi.get(url + "/pdf")
    assert response.headers["content-type"] == "application/pdf"
    assert "attachment" in response.headers["content-disposition"]
    pages = PdfReader(io.BytesIO(response.content)).pages
    content = "\n".join(page.extract_text() for page in pages)
    assert len(pages) >= 2 and f"Page 1 / {len(pages)}" in content
    for expected in (incident["reference"], "SRV-01", "192.0.2.55", "Isolation réseau", "Responsable fictif",
                     "Chronologie", "Validée", "Conforme.", "incident_validate", "CERT national"):
        assert expected in content, expected


def test_dashboard_uses_database(a, time):
    declarant = a["declarant"]
    declare(declarant, severity="critical")
    declare(declarant, severity="low", title="Mineur")
    data = declarant.get("/api/dashboard").json()
    assert data["totals"]["total"] == 2 and data["totals"]["critical"] == 1
    assert declarant.get("/api/dashboard", params={"severity": "low"}).json()["totals"]["total"] == 1
    assert declarant.get("/api/dashboard", params={"until": "2000-01-01T00:00:00Z"}).json()["totals"]["total"] == 0
    time.advance(hours=25)
    assert a["rssi"].get("/api/dashboard").json()["totals"]["overdue"] == 1
    assert a["rssi"].get("/api/dashboard").json()["totals"]["compliance"] == 0.0
