from datetime import datetime, timedelta

from conftest import declare
from sqlalchemy import select

from app import deadlines
from app.models import Notification, User


def kinds(db, email: str) -> set[str]:
    db.expire_all()
    return set(db.scalars(select(Notification.kind).join(User, User.id == Notification.user_id)
                          .where(User.email == email)))


def test_deadline_is_24h_after_detection_and_computed_server_side(a, time):
    detected = time() - timedelta(hours=3)
    incident = declare(a["declarant"], detected_at=detected.isoformat())
    deadline = incident["deadline"]
    assert datetime.fromisoformat(deadline["deadline_at"]) == detected + timedelta(hours=24)
    assert deadline["remaining_seconds"] == 21 * 3600 and deadline["state"] == "running"


def test_states_over_time(a, time):
    declarant = a["declarant"]
    url = f"/api/incidents/{declare(declarant)['id']}"
    for hours, expected in ((19, "running"), (1, "warning"), (4, "overdue")):
        time.advance(hours=hours)
        assert a["declarant"].get(url).json()["deadline"]["state"] == expected


def test_non_serious_incident_has_no_countdown(a, db):
    declarant = a["declarant"]
    assert declare(declarant, severity="medium")["deadline"]["state"] == "none"
    assert deadlines.run_checks(db) == 0


def test_reminders_h4_h12_h20_and_rssi_escalation(a, db, time, outbox):
    declare(a["declarant"])
    declarant, rssi = a.users["declarant"]["email"], a.users["rssi"]["email"]
    time.advance(hours=3, minutes=59)
    assert deadlines.run_checks(db) == 0
    time.advance(minutes=1)  # H+4
    assert deadlines.run_checks(db) == 1
    assert kinds(db, declarant) == {"reminder_h4"} and kinds(db, rssi) == set()
    assert deadlines.run_checks(db) == 0  # pas de doublon
    time.advance(hours=8)  # H+12
    deadlines.run_checks(db)
    assert "reminder_h12" in kinds(db, rssi) and "escalation_h20" not in kinds(db, rssi)
    time.advance(hours=8)  # H+20
    deadlines.run_checks(db)
    assert {"reminder_h20", "escalation_h20"} <= kinds(db, rssi)
    time.advance(hours=4)  # H+24
    deadlines.run_checks(db)
    assert "overdue" in kinds(db, rssi) and "overdue" in kinds(db, declarant)
    assert kinds(db, a.users["lecteur"]["email"]) == set()
    total = len(list(db.scalars(select(Notification.id))))
    assert deadlines.send_pending_emails(db) == total == len(outbox)
    assert deadlines.send_pending_emails(db) == 0


def test_no_escalation_once_validated_and_nothing_after_transmission(a, db, time):
    declarant = a["declarant"]
    url = f"/api/incidents/{declare(declarant)['id']}"
    declarant.post(url + "/submit")
    a["rssi"].post(url + "/review", json={"decision": "validate"})
    time.advance(hours=21)
    deadlines.run_checks(db)
    assert "escalation_h20" not in kinds(db, a.users["rssi"]["email"])
    a["rssi"].post(url + "/transmit")
    time.advance(hours=10)
    assert deadlines.run_checks(db) == 0


def test_late_transmission_is_missed(a, time):
    declarant = a["declarant"]
    url = f"/api/incidents/{declare(declarant)['id']}"
    declarant.post(url + "/submit")
    time.advance(hours=26)
    a["rssi"].post(url + "/review", json={"decision": "validate"})
    assert a["rssi"].post(url + "/transmit").json()["deadline"]["state"] == "missed"


def test_failed_email_is_retried(a, db, time, monkeypatch):
    declare(a["declarant"])
    time.advance(hours=5)
    deadlines.run_checks(db)
    monkeypatch.setattr(deadlines.mail, "send", lambda *args: False)
    assert deadlines.send_pending_emails(db) == 0
    monkeypatch.setattr(deadlines.mail, "send", lambda *args: True)
    assert deadlines.send_pending_emails(db) == 0  # nouvelle tentative espacée : pas avant 1 min
    time.advance(minutes=1)
    assert deadlines.send_pending_emails(db) == 1


def test_email_is_abandoned_after_max_attempts_but_stays_in_app(a, db, time, monkeypatch):
    declare(a["declarant"])
    time.advance(hours=5)
    deadlines.run_checks(db)
    monkeypatch.setattr(deadlines.mail, "send", lambda *args: False)
    for _ in range(deadlines.EMAIL_MAX_ATTEMPTS):
        deadlines.send_pending_emails(db)
        time.advance(hours=1)
    monkeypatch.setattr(deadlines.mail, "send", lambda *args: True)
    assert deadlines.send_pending_emails(db) == 0
    assert len(a["declarant"].get("/api/notifications").json()) == 1


def test_admin_settings_change_serious_levels(a):
    admin = a["admin"]
    body = {"serious_severities": ["medium", "high", "critical"], "warning_hours": 6, "max_attachment_mb": 5}
    assert admin.put("/api/settings", json=body).json() == body
    assert declare(a["declarant"], severity="medium")["deadline"]["state"] == "running"
