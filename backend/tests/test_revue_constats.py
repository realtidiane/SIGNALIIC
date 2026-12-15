"""Constats de la revue du 14/12/2026, corrigés le 15/12/2026.

Chaque test décrit le comportement attendu. Ils échouaient tous sur la version revue et servent
désormais de tests de non-régression.
"""
import smtplib
from datetime import timedelta

from conftest import declare, login, make_org, make_user
from sqlalchemy import select

from app import deadlines, mail
from app.models import AuditLog, Incident, Notification, Organization, User


def kinds(db, email: str) -> set[str]:
    db.expire_all()
    return set(db.scalars(select(Notification.kind).join(User, User.id == Notification.user_id)
                          .where(User.email == email)))


# --- 1. Rattrapage : un seul rappel, le plus récent ---------------------------------------------

def test_rattrapage_n_envoie_que_le_dernier_rappel_echu(a, db, time):
    """Incident grave détecté il y a 21 h (saisie tardive, redémarrage du worker, panne SMTP…)."""
    declare(a["declarant"], detected_at=(time() - timedelta(hours=21)).isoformat())
    deadlines.run_checks(db)
    recu = kinds(db, a.users["declarant"]["email"])
    # Avant : {'reminder_h4', 'reminder_h12', 'reminder_h20', 'escalation_h20'} créés d'un coup.
    assert "reminder_h4" not in recu and "reminder_h12" not in recu, recu


# --- 2. L'échéance légale ne doit pas pouvoir disparaître ou reculer -------------------------

def test_baisser_la_gravite_ne_supprime_pas_l_echeance(a):
    declarant = a["declarant"]
    incident = declare(declarant, severity="critical")
    assert incident["deadline"]["state"] != "none"
    modifie = declarant.patch(f"/api/incidents/{incident['id']}", json={"severity": "low"}).json()
    # Avant : l'échéance devient None, plus aucun rappel ni escalade.
    assert modifie["deadline"]["state"] != "none", modifie["deadline"]


def test_reculer_la_date_de_detection_ne_repousse_pas_l_echeance(a, time):
    declarant = a["declarant"]
    incident = declare(declarant, detected_at=(time() - timedelta(hours=18)).isoformat())
    avant = incident["deadline"]["deadline_at"]
    modifie = declarant.patch(f"/api/incidents/{incident['id']}",
                              json={"detected_at": time().isoformat()}).json()
    # Avant : l'échéance recule de 18 h et le journal ne garde que le nom du champ modifié.
    assert modifie["deadline"]["deadline_at"] <= avant, (avant, modifie["deadline"]["deadline_at"])


# --- 3. E-mails -------------------------------------------------------------------------------

def test_e_mail_porte_date_et_message_id(monkeypatch):
    envoyes = []

    class FauxSMTP:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def send_message(self, msg):
            envoyes.append(msg)

    monkeypatch.setattr(mail.config, "SMTP_HOST", "smtp.test")
    monkeypatch.setattr(smtplib, "SMTP", FauxSMTP)
    assert mail.send("rssi@demo.example", "Test", "Corps")
    msg = envoyes[0]
    assert msg["Date"] and msg["Message-ID"], dict(msg.items())


def test_objet_de_l_alerte_porte_la_reference_de_l_incident(a, db, time, outbox):
    incident = declare(a["declarant"])
    time.advance(hours=4)
    deadlines.run_checks(db)
    deadlines.send_pending_emails(db)
    sujets = {subject for _, subject, _ in outbox}
    # Avant : « SignalIIC : alerte » pour toutes les alertes.
    assert sujets == {f"[{incident['reference']}] Rappel H+4 : déclaration à transmettre"}, sujets
    corps = outbox[0][2]
    assert f"/incidents/{incident['id']}" in corps  # lien direct vers la déclaration
    assert "heure de Dakar" in corps and incident["title"] not in corps  # heure limite, jamais le contenu


def test_au_rattrapage_d_un_incident_deja_en_retard_seul_le_depassement_est_signale(a, db, time):
    declare(a["declarant"], detected_at=(time() - timedelta(hours=30)).isoformat())
    deadlines.run_checks(db)
    assert kinds(db, a.users["rssi"]["email"]) == {"overdue"}


def test_le_rssi_est_prevenu_et_le_journal_garde_l_ancienne_gravite(a, db):
    declarant = a["declarant"]
    incident = declare(declarant, severity="critical")
    declarant.patch(f"/api/incidents/{incident['id']}", json={"severity": "low"})
    alertes = a["rssi"].get("/api/notifications").json()
    assert any("gravité abaissée (critique → faible)" in n["message"] for n in alertes), alertes
    db.expire_all()
    detail = db.scalar(select(AuditLog.detail).where(AuditLog.action == "incident_updated"))
    assert detail["changes"]["severity"] == {"from": "critical", "to": "low"}


def test_cent_e_mails_en_echec_ne_bloquent_pas_les_autres(a, db, time, monkeypatch):
    org = db.scalar(select(Organization))
    bloque = db.get(User, make_user(org, "rssi", email="boite-pleine@demo.example")["id"])
    incident = db.get(Incident, declare(a["declarant"])["id"])
    db.add_all(Notification(user_id=bloque.id, incident_id=incident.id, kind=f"k{i}", message="x")
               for i in range(100))
    db.commit()
    deadlines.notify(db, incident, [db.get(User, a.users["rssi"]["id"])], "test_normal", "message normal")
    db.commit()
    monkeypatch.setattr(mail, "send", lambda to, subject, body: to != "boite-pleine@demo.example")
    for _ in range(3):  # trois cycles du worker (90 s)
        deadlines.send_pending_emails(db)
    db.expire_all()
    normal = db.scalar(select(Notification).where(Notification.kind == "test_normal"))
    # Avant : les 100 échecs repassent en tête à chaque cycle (limit(100) sans ordre ni compteur).
    assert normal.emailed_at is not None


# --- 4. Rôle « admin » : global, mais attribuable dans n'importe quelle organisation -----------

def test_le_role_admin_est_reserve_a_l_organisation_plateforme(a):
    """L'admin de la plateforme ne doit pas pouvoir créer un super-administrateur chez un client."""
    client = make_org("Client fictif")
    reponse = a["admin"].post("/api/users", json={
        "email": "client-admin@client.example", "full_name": "Admin client fictif",
        "org_id": str(client.id), "role": "admin"})
    # Avant : 201. Ce compte client verrait alors les comptes et le journal de toutes les organisations.
    assert reponse.status_code in (403, 422), reponse.status_code


def test_un_admin_hors_organisation_plateforme_n_a_aucun_droit(a):
    client = make_org("Client fictif")
    intrus = login(make_user(client, "admin", email="admin@client.example"))
    assert intrus.get("/api/users").status_code == 403
    assert intrus.get("/api/audit").status_code == 403
    autre = intrus.get("/api/dashboard", params={"org_id": a.users["rssi"]["org_id"]})
    assert autre.status_code == 403


def test_promouvoir_admin_dans_une_organisation_cliente_est_refuse(a):
    client = make_org("Client fictif")
    utilisateur = make_user(client, "rssi", email="rssi@client.example")
    reponse = a["admin"].patch(f"/api/users/{utilisateur['id']}", json={"role": "admin"})
    assert reponse.status_code == 422
