"""Un utilisateur de l'organisation B ne peut jamais lire ni modifier un incident de l'organisation A."""
import re
import uuid

import pytest
from conftest import ROLES, declare, payload

from app.main import app

PDF = b"%PDF-1.4\nfictif\n"
BODIES = {"update": {"title": "PIRATE"}, "review": {"decision": "validate"}}


def incident_routes() -> list[tuple[str, str]]:
    """Toutes les routes portant {incident_id}, lues dans l'application : une nouvelle route est testée d'office."""
    return sorted((method.upper(), path) for path, operations in app.openapi()["paths"].items()
                  if "{incident_id}" in path for method in operations)


def test_route_inventory_is_not_empty():
    assert len(incident_routes()) >= 11


@pytest.mark.parametrize("role", ROLES)
def test_other_organisation_is_refused_on_every_incident_route(a, b, role, time):  # horloge figée
    declarant = a["declarant"]
    incident = declare(declarant)
    upload = declarant.post(f"/api/incidents/{incident['id']}/attachments",
                            files={"file": ("preuve.pdf", PDF)})
    assert upload.status_code == 201, upload.text
    attachment_id = upload.json()["attachments"][0]["id"]
    before = declarant.get(f"/api/incidents/{incident['id']}").json()
    intruder = b[role]
    for method, path in incident_routes():
        url = path.replace("{incident_id}", incident["id"]).replace("{attachment_id}", attachment_id)
        body = None
        if method == "PATCH":
            body = BODIES["update"]
        elif path.endswith("/review"):
            body = BODIES["review"]
        kwargs = {"json": body} if body else {}
        if method == "POST" and path.endswith("/attachments"):
            kwargs = {"files": {"file": ("x.pdf", PDF)}}
        response = intruder.request(method, url, **kwargs)
        assert response.status_code in (403, 404), f"{role} {method} {path} -> {response.status_code}"
        assert not any(secret in response.text for secret in ("Rançongiciel", "192.0.2.55", incident["reference"]))
    after = declarant.get(f"/api/incidents/{incident['id']}").json()
    assert after == before


@pytest.mark.parametrize("role", ROLES)
def test_lists_dashboard_notifications_and_audit_do_not_leak(a, b, role):
    declarant = a["declarant"]
    incident = declare(declarant)
    assert declarant.post(f"/api/incidents/{incident['id']}/submit").status_code == 200
    intruder = b[role]
    assert intruder.get("/api/incidents").json() == []
    assert intruder.get("/api/incidents", params={"q": "Rançon"}).json() == []
    dashboard = intruder.get("/api/dashboard").json()
    assert dashboard["totals"]["total"] == 0 and dashboard["urgent"] == []
    assert incident["id"] not in intruder.get("/api/notifications").text
    foreign = intruder.get("/api/dashboard", params={"org_id": str(a.org.id)})
    if role == "admin":  # compteurs uniquement
        assert foreign.json()["totals"]["total"] == 1
        assert foreign.json()["activity"] == [] and foreign.json()["urgent"] == []
        assert incident["id"] not in foreign.text and incident["title"] not in foreign.text
    else:
        assert foreign.status_code == 403
    journal = intruder.get("/api/audit")
    if role == "rssi":
        assert incident["id"] not in journal.text
    elif role != "admin":
        assert journal.status_code == 403


def test_cannot_read_notification_of_another_user(a, b):
    declarant = a["declarant"]
    incident = declare(declarant)
    declarant.post(f"/api/incidents/{incident['id']}/submit")
    notification = a["rssi"].get("/api/notifications").json()[0]
    assert b["rssi"].post(f"/api/notifications/{notification['id']}/read").status_code == 404


def test_organisation_cannot_be_forced_in_payload(a, b):
    response = a["declarant"].post("/api/incidents", json={**payload(), "org_id": str(b.org.id)})
    assert response.status_code == 422
    assert b["rssi"].get("/api/incidents").json() == []


def test_unknown_id_and_foreign_id_look_identical(a, b):
    incident = declare(a["declarant"])
    intruder = b["rssi"]
    foreign = intruder.get(f"/api/incidents/{incident['id']}")
    missing = intruder.get(f"/api/incidents/{uuid.uuid4()}")
    assert (foreign.status_code, foreign.json()) == (missing.status_code, missing.json()) == (404, foreign.json())
    assert re.search("introuvable", foreign.text)
