"""Données de démonstration, entièrement fictives. Sans effet si des utilisateurs existent déjà.
Lancement : SEED_DEMO=true DEMO_PASSWORD=... python -m app.seed
"""
import os
from datetime import timedelta

from sqlalchemy import func, select

from . import audit, clock, deadlines, security
from .db import SessionLocal
from .models import (Incident, IncidentAction, IncidentContact, IncidentImpact, IncidentSystem, IncidentValidation,
                     Organization, Role, User)

ORGS = [("TerangaSec Conseil", "Conseil en cybersécurité", "tsc"), ("Organisation Démo A", "Énergie", "demo-a"),
        ("Organisation Démo B", "Eau et assainissement", "demo-b")]
PEOPLE = {"declarant": "Déclarant", "rssi": "RSSI", "lecteur": "Lecteur"}

# titre, type, gravité, statut, détecté il y a (h), transmis après (h)
SCENARIOS = [
    ("Rançongiciel sur le serveur de supervision", "Rançongiciel", "critical", "submitted", 21, None),
    ("Accès non autorisé au portail d'exploitation", "Intrusion", "high", "draft", 5, None),
    ("Campagne d'hameçonnage ciblant la maintenance", "Hameçonnage", "medium", "validated", 72, None),
    ("Indisponibilité du service de télérelève", "Déni de service", "high", "transmitted", 24 * 20, 11),
    ("Exfiltration suspectée de plans techniques", "Fuite de données", "critical", "transmitted", 24 * 45, 30),
    ("Poste infecté par un logiciel malveillant", "Logiciel malveillant", "low", "closed", 24 * 70, 40),
    ("Compte administrateur compromis", "Compromission de compte", "high", "correction_requested", 13, None),
    ("Balayage réseau depuis une adresse externe", "Reconnaissance", "low", "rejected", 24 * 10, None),
]


def seed(db, password: str) -> None:
    if db.scalar(select(func.count()).select_from(User)):
        print("Base déjà initialisée : aucune donnée ajoutée.")
        return
    security.check_password_policy(password, "")
    roles = {r.name: r for r in db.scalars(select(Role))}
    hashed = security.hasher.hash(password)
    now = clock.now()
    for index, (name, sector, slug) in enumerate(ORGS):
        org = Organization(name=name, sector=sector, contact_email=f"contact@{slug}.example",
                           is_platform=index == 0)
        db.add(org)
        db.flush()
        users = {}
        people = dict(PEOPLE, **({"admin": "Administrateur"} if index == 0 else {}))
        for role, title in people.items():
            users[role] = User(email=f"{role}@{slug}.example", full_name=f"{title} {slug.upper()} (fictif)",
                               org_id=org.id, role_ref=roles[role], password_hash=hashed)
            db.add(users[role])
        db.flush()
        scenarios = SCENARIOS[:4] if index == 0 else SCENARIOS
        for number, (title, kind, severity, status, age, sent_after) in enumerate(scenarios):
            detected = now - timedelta(hours=age)
            incident = Incident(
                org_id=org.id, created_by=users["declarant"].id, reference=f"INC-DEMO-{index + 1}{number + 1:02d}",
                title=title, type=kind, severity=severity, status=status, detected_at=detected,
                started_at=detected - timedelta(hours=2), created_at=detected + timedelta(minutes=20),
                description=f"Scénario fictif de démonstration : {title.lower()}.",
                systems=[IncidentSystem(name="SRV-DEMO-01", system_type="Serveur", ip_address="192.0.2.10",
                                        applications="Supervision", services="Exploitation")],
                impact=IncidentImpact(availability="medium", confidentiality="low", integrity="low",
                                      users_affected=40 + 15 * number, consequences="Ralentissement des opérations."),
                actions=[IncidentAction(kind="taken", description="Isolation du segment réseau concerné."),
                         IncidentAction(kind="containment", description="Blocage des comptes suspects.")],
                contacts=[IncidentContact(kind=k, name=f"Contact {k} fictif", email=f"{k}@{slug}.example",
                                          phone="+000 00 000 00 00") for k in ("owner", "technical", "rssi")])
            deadlines.refresh(db, incident)
            if status != "draft":
                incident.submitted_at = detected + timedelta(hours=1)
            if status in ("validated", "transmitted", "closed"):
                incident.validated_at = detected + timedelta(hours=(sent_after or 9) - 1)
            if sent_after:
                incident.transmitted_at = detected + timedelta(hours=sent_after)
            db.add(incident)
            db.flush()
            decision = {"validated": "validate", "transmitted": "validate", "closed": "validate",
                        "correction_requested": "correction", "rejected": "reject"}.get(status)
            if decision:
                db.add(IncidentValidation(incident_id=incident.id, user_id=users["rssi"].id, decision=decision,
                                          comment="Commentaire fictif de démonstration.",
                                          created_at=incident.validated_at or detected + timedelta(hours=2)))
            audit.log(db, "incident_created", user=users["declarant"], target=incident.id,
                      detail={"source": "seed"})
    db.commit()
    print("Données de démonstration créées.")


if __name__ == "__main__":
    if os.environ.get("SEED_DEMO", "").lower() == "true":
        with SessionLocal() as session:
            seed(session, os.environ["DEMO_PASSWORD"])
