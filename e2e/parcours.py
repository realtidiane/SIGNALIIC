"""Parcours complet dans un vrai navigateur contre la pile Docker démarrée sur une base de démonstration NEUVE
(le script active le MFA des comptes de démonstration).

  pip install playwright pyotp pypdf        # utilise Chrome déjà installé (ou BROWSER_CHANNEL=msedge)
  python e2e/parcours.py [dossier_captures]
"""
import os
import re
import sys
import time
from pathlib import Path

import pyotp
from playwright.sync_api import expect, sync_playwright
from pypdf import PdfReader

ROOT = Path(__file__).resolve().parents[1]
ENV = dict(line.split("=", 1) for line in (ROOT / ".env").read_text(encoding="utf-8").splitlines()
           if "=" in line and not line.startswith("#"))
BASE = ENV.get("APP_URL", "https://localhost:8443")
MAIL = f"http://localhost:{ENV.get('MAILPIT_PORT', '8025')}"
OUT = Path(sys.argv[1] if len(sys.argv) > 1 else ROOT / "e2e" / "captures")
OUT.mkdir(parents=True, exist_ok=True)
EICAR = ("X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*").encode()
problems: list[str] = []
secrets: dict[str, str] = {}


def step(message: str) -> None:
    print("OK  ", message, flush=True)


def watch(page, who: str) -> None:
    def console(msg):
        # Les réponses 4xx attendues (session absente, fichier infecté) apparaissent en « Failed to load resource ».
        if msg.type == "error" and "Failed to load resource" not in msg.text:
            problems.append(f"{who}: {msg.text}")
    page.on("console", console)
    page.on("pageerror", lambda exc: problems.append(f"{who}: {exc}"))


def sign_in(browser, email: str):
    context = browser.new_context(ignore_https_errors=True, locale="fr-FR", viewport={"width": 1440, "height": 900},
                                  accept_downloads=True)
    context.add_init_script("document.addEventListener('securitypolicyviolation', "
                            "e => console.error('CSP: ' + e.violatedDirective + ' ' + e.blockedURI))")
    page = context.new_page()
    watch(page, email)
    page.goto(BASE)
    page.get_by_label("Adresse e-mail").fill(email)
    page.get_by_label("Mot de passe", exact=True).fill(ENV["DEMO_PASSWORD"])
    page.get_by_role("button", name="Se connecter").click()
    secret = page.locator("code")
    expect(secret).to_be_visible()
    secrets[email] = secret.inner_text()
    if email.startswith("declarant"):
        page.screenshot(path=OUT / "01-mfa.png")
    page.get_by_label("Code à 6 chiffres").fill(pyotp.TOTP(secrets[email]).now())
    page.get_by_role("button", name="Vérifier").click()
    page.get_by_role("button", name="J'ai conservé mes codes").click()
    expect(page.get_by_role("heading", name="Tableau de bord")).to_be_visible()
    step(f"connexion et activation MFA : {email}")
    return page


def declare(page) -> str:
    page.get_by_role("link", name="Nouvelle déclaration").click()
    page.get_by_label("Nom de l'incident").fill("Intrusion fictive sur le poste de supervision")
    page.get_by_label("Type d'incident").select_option("Intrusion")
    page.get_by_label("Gravité").select_option("critical")
    detected = time.strftime("%Y-%m-%dT%H:%M", time.localtime(time.time() - 3 * 3600))
    page.get_by_label("Détection").fill(detected)
    page.get_by_label("Description détaillée").fill("Connexion non autorisée détectée sur un poste fictif.")
    expect(page.get_by_text("Brouillon enregistré à")).to_be_visible(timeout=10000)
    draft_url = page.url
    assert re.search(r"/declaration/[0-9a-f-]{36}$", draft_url), draft_url
    page.reload()
    expect(page.get_by_label("Nom de l'incident")).to_have_value("Intrusion fictive sur le poste de supervision")
    step("sauvegarde automatique du brouillon, reprise après rechargement")
    next_button = page.get_by_role("button", name="Suivant")
    next_button.click()
    page.get_by_label("Nom du système").fill("SCADA-DEMO")
    page.get_by_label("Adresse IP").fill("192.0.2.44")
    next_button.click()
    page.get_by_label("Impact sur la disponibilité").select_option("high")
    page.get_by_label("Utilisateurs concernés").fill("35")
    next_button.click()
    page.get_by_label("Actions entreprises").fill("Poste isolé du réseau.")
    next_button.click()
    owner = page.get_by_role("group", name="Responsable de l'incident")
    owner.get_by_label("Nom").fill("Responsable Fictif")
    owner.get_by_label("E-mail professionnel").fill("resp@demo-a.example")
    next_button.click()
    expect(page.get_by_text("SCADA-DEMO")).to_be_visible()
    page.screenshot(path=OUT / "03-recapitulatif.png", full_page=True)
    page.get_by_role("button", name="Transmettre pour validation").click()
    expect(page.get_by_role("heading", name="Intrusion fictive sur le poste de supervision")).to_be_visible()
    expect(page.get_by_text("À valider", exact=True)).to_be_visible()
    step("assistant en 6 étapes et transmission au RSSI")
    return page.url


def attachments(page) -> None:
    # Une déclaration soumise n'accepte plus de pièce du déclarant : on passe par un nouveau brouillon.
    page.get_by_role("link", name="Nouvelle déclaration").click()
    page.get_by_label("Nom de l'incident").fill("Brouillon avec pièces jointes")
    page.get_by_role("button", name="Enregistrer le brouillon").click()
    expect(page.get_by_role("heading", name="Brouillon avec pièces jointes")).to_be_visible()
    picker = page.locator("input[type=file]")
    picker.set_input_files({"name": "preuve.log", "mimeType": "text/plain", "buffer": b"trace fictive\n"})
    expect(page.get_by_text("preuve.log")).to_be_visible()
    picker.set_input_files({"name": "eicar.txt", "mimeType": "text/plain", "buffer": EICAR})
    expect(page.get_by_role("alert").filter(has_text="Fichier infecté bloqué")).to_be_visible(timeout=30000)
    expect(page.get_by_text("eicar.txt", exact=False).filter(has_text="Ko")).to_have_count(0)
    picker.set_input_files({"name": "faux.pdf", "mimeType": "application/pdf", "buffer": b"MZ pas un pdf"})
    expect(page.get_by_role("alert").filter(has_text="ne correspond pas")).to_be_visible()
    with page.expect_download() as download:
        page.get_by_role("link", name="Télécharger preuve.log").click()
    assert Path(download.value.path()).read_bytes() == b"trace fictive\n"
    page.get_by_role("button", name="Supprimer preuve.log").click()
    expect(page.get_by_text("Aucune pièce jointe.")).to_be_visible()
    step("pièces jointes : ajout, EICAR bloqué par ClamAV, faux PDF refusé, téléchargement, suppression")


def main() -> int:
    with sync_playwright() as p:
        channel = os.environ.get("BROWSER_CHANNEL", "chrome")
        browser = p.chromium.launch(channel=channel)

        declarant = sign_in(browser, "declarant@demo-a.example")
        declarant.screenshot(path=OUT / "02-dashboard-declarant.png", full_page=True)
        url = declare(declarant)
        attachments(declarant)

        rssi = sign_in(browser, "rssi@demo-a.example")
        rssi.get_by_role("link", name="Validation RSSI").click()
        rssi.get_by_role("row").filter(has_text="Intrusion fictive").get_by_role("link").click()
        rssi.get_by_label("Commentaire").fill("Conforme, transmission autorisée.")
        rssi.get_by_role("button", name="Valider", exact=True).click()
        expect(rssi.get_by_text("Validé", exact=True)).to_be_visible()
        with rssi.expect_download() as download:
            rssi.get_by_role("link", name="Exporter en PDF").click()
        pdf = OUT / "dossier.pdf"
        download.value.save_as(pdf)
        content = "\n".join(page.extract_text() for page in PdfReader(pdf).pages)
        assert "SCADA-DEMO" in content and "Conforme, transmission autorisée." in content
        rssi.get_by_role("button", name="Marquer transmis au CERT").click()
        expect(rssi.get_by_text("Délai respecté")).to_be_visible()
        rssi.screenshot(path=OUT / "04-detail-transmis.png", full_page=True)
        step("validation RSSI, export PDF téléchargé, transmission dans les délais")

        rssi.get_by_role("link", name=re.compile("^Notifications")).first.click()
        expect(rssi.get_by_text("déclaration à valider").first).to_be_visible()
        rssi.get_by_role("button", name="Tout marquer comme lu").click()
        step("notifications dans l'application")

        cdp = rssi.context.new_cdp_session(rssi)
        cdp.send("WebAuthn.enable")
        cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {
            "protocol": "ctap2", "transport": "internal", "hasResidentKey": True, "hasUserVerification": True,
            "isUserVerified": True, "automaticPresenceSimulation": True}})
        rssi.get_by_role("link", name="Mon profil").click()
        rssi.get_by_label("Mot de passe actuel pour ajouter une clé").fill(ENV["DEMO_PASSWORD"])
        rssi.get_by_label("Nom de la clé").fill("Clé virtuelle")
        rssi.get_by_role("button", name="Ajouter").click()
        expect(rssi.get_by_text("Clé de sécurité enregistrée.")).to_be_visible()
        rssi.get_by_role("button", name="Déconnexion").click()
        rssi.get_by_label("Adresse e-mail").fill("rssi@demo-a.example")
        rssi.get_by_label("Mot de passe", exact=True).fill(ENV["DEMO_PASSWORD"])
        rssi.get_by_role("button", name="Se connecter").click()
        rssi.get_by_role("button", name="Utiliser une clé de sécurité").click()
        expect(rssi.get_by_role("button", name="Déconnexion")).to_be_visible()
        step("WebAuthn : enregistrement puis connexion avec la clé")

        other = sign_in(browser, "rssi@demo-b.example")
        incident_id = url.rsplit("/", 1)[1]
        other.goto(f"{BASE}/incidents/{incident_id}")
        expect(other.get_by_role("alert").filter(has_text="Incident introuvable")).to_be_visible()
        assert other.request.get(f"{BASE}/api/incidents/{incident_id}/pdf").status == 404
        step("isolation : l'organisation B obtient 404 par URL directe")

        admin = sign_in(browser, "admin@tsc.example")
        admin.screenshot(path=OUT / "05-dashboard-admin.png", full_page=True)
        admin.get_by_role("link", name="Organisations").click()
        admin.get_by_role("button", name="Nouvelle organisation").click()
        admin.get_by_label("Nom").fill("Organisation Démo C")
        admin.get_by_role("button", name="Enregistrer").click()
        expect(admin.get_by_role("heading", name="Organisation Démo C")).to_be_visible()
        admin.get_by_role("link", name="Utilisateurs").click()
        admin.get_by_role("button", name="Inviter un utilisateur").click()
        admin.get_by_label("Nom complet").fill("Invité Fictif")
        admin.get_by_label("Adresse e-mail").fill("invite@demo-c.example")
        admin.get_by_label("Organisation").select_option(label="Organisation Démo C")
        admin.get_by_role("dialog").get_by_label("Rôle").select_option("lecteur")
        admin.get_by_role("button", name="Envoyer l'invitation").click()
        expect(admin.get_by_role("cell", name="invite@demo-c.example")).to_be_visible()

        api = admin.context.request
        link = None
        for _ in range(20):
            for message in api.get(f"{MAIL}/api/v1/messages").json()["messages"]:
                if message["To"][0]["Address"] == "invite@demo-c.example":
                    text = api.get(f"{MAIL}/api/v1/message/{message['ID']}").json()["Text"]
                    link = re.search(r"https://\S+#token=[\w-]+", text).group(0)
            if link:
                break
            time.sleep(0.5)
        assert link, "e-mail d'invitation non reçu"
        guest = browser.new_context(ignore_https_errors=True).new_page()
        watch(guest, "invité")
        guest.goto(link)
        guest.get_by_label("Nouveau mot de passe").fill("Une-longue-phrase-fictive-8")
        guest.get_by_label("Confirmation").fill("Une-longue-phrase-fictive-8")
        guest.get_by_role("button", name="Enregistrer").click()
        guest.get_by_label("Adresse e-mail").fill("invite@demo-c.example")
        guest.get_by_label("Mot de passe", exact=True).fill("Une-longue-phrase-fictive-8")
        guest.get_by_role("button", name="Se connecter").click()
        expect(guest.get_by_text("Activez la double authentification")).to_be_visible()
        step("invitation par e-mail réel (Mailpit), mot de passe défini, MFA exigé")

        admin.get_by_role("link", name="Paramètres").click()
        admin.get_by_role("button", name="Enregistrer").click()
        expect(admin.get_by_text("Paramètres enregistrés.")).to_be_visible()
        admin.get_by_role("link", name="Journal d'audit").click()
        admin.get_by_role("button", name="Vérifier l'intégrité").click()
        expect(admin.get_by_text("Chaîne intègre")).to_be_visible()
        with admin.expect_download() as export:
            admin.get_by_role("link", name="Export signé").click()
        export.value.save_as(OUT / "audit.json")
        admin.screenshot(path=OUT / "06-audit.png")
        step("administration, paramètres, vérification et export signé du journal")

        admin.get_by_role("link", name="Tableau de bord").click()
        admin.get_by_role("button", name="Passer en mode sombre").click()
        admin.screenshot(path=OUT / "07-dashboard-sombre.png", full_page=True)
        admin.set_viewport_size({"width": 390, "height": 844})
        expect(admin.get_by_role("button", name="Ouvrir le menu")).to_be_visible()
        overflow = admin.evaluate("document.documentElement.scrollWidth - window.innerWidth")
        assert overflow <= 0, f"débordement horizontal mobile : {overflow}px"
        admin.screenshot(path=OUT / "08-mobile.png")
        step("mode sombre et affichage mobile sans débordement")
        browser.close()

    if problems:
        print("ERREURS NAVIGATEUR :", *problems, sep="\n  ")
        return 1
    print("Parcours complet réussi, aucune erreur console ni violation CSP.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
