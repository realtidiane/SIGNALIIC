# SignalIIC

**Plateforme web de déclaration et de suivi des incidents de cybersécurité pour les exploitants d'infrastructures d'information critiques (IIC).**

Au Sénégal, la loi n° 2026-20 impose aux exploitants d'IIC de déclarer sans délai tout incident grave et de transmettre les informations disponibles sous 24 heures. SignalIIC guide cette déclaration, fait respecter le délai, fait valider le dossier par le RSSI et garde une trace vérifiable de chaque action.

![Tableau de bord de SignalIIC](docs/captures/02-tableau-de-bord.png)

> Projet personnel de démonstration. TerangaSec Conseil, les organisations « Démo A » et « Démo B » et toutes les données affichées sont **fictives**.

---

## Le problème

Dans beaucoup d'organisations, un incident se déclare encore par courriel et par téléphone :

- les informations arrivent incomplètes et en plusieurs versions ;
- personne ne voit le temps qui reste avant l'échéance légale ;
- on ne sait plus qui a validé quoi, ni quand ;
- des informations très sensibles (failles en cours, systèmes touchés) circulent sans protection.

## Ce que fait SignalIIC

| | |
|---|---|
| **Déclarer** | Assistant en 6 étapes (informations, systèmes, impact, mesures, contacts, récapitulatif), brouillon enregistré automatiquement, pièces jointes contrôlées. |
| **Tenir le délai** | Compte à rebours de 24 h, rappels à H+4, H+12 et H+20, escalade vers le RSSI, alerte de dépassement, dans l'application et par e-mail. |
| **Valider** | Le RSSI demande des corrections, ajoute des observations, valide ou refuse avec justification, puis enregistre la transmission au CERT national. |
| **Transmettre** | Dossier PDF complet, avec l'historique des opérations, prêt à être remis au CERT. |
| **Piloter** | Tableau de bord par organisation : incidents ouverts, gravité, statuts, échéances proches ou dépassées, taux de respect des délais. |
| **Prouver** | Journal d'audit chaîné cryptographiquement, vérifiable en un clic, exportable avec une signature. |

### Rôles

| Rôle | Peut |
|---|---|
| **Déclarant** | créer, compléter et soumettre ses déclarations ; joindre des preuves |
| **RSSI** | valider, demander des corrections, refuser, exporter le PDF, enregistrer la transmission au CERT ; consulter le journal de son organisation |
| **Lecteur** | consulter les incidents et le tableau de bord de son organisation, sans rien modifier |
| **Administrateur** | gérer les organisations et les comptes, régler les paramètres, vérifier et exporter le journal d'audit ; ce rôle n'existe que dans l'organisation qui exploite la plateforme |

Plusieurs organisations partagent la même instance : chacune ne voit que ses propres déclarations, et l'administrateur de la plateforme gère les comptes sans pouvoir lire les déclarations des autres organisations.

---

## Captures d'écran

| | |
|---|---|
| ![Connexion avec double authentification obligatoire](docs/captures/01-connexion-mfa.png) | ![Assistant de déclaration, étape récapitulatif](docs/captures/03-assistant-declaration.png) |
| **Double authentification obligatoire** dès la première connexion (QR code masqué ici) | **Assistant de déclaration** : récapitulatif avant envoi au RSSI |
| ![Fiche d'un incident transmis au CERT](docs/captures/04-fiche-incident.png) | ![Journal d'audit chaîné](docs/captures/05-journal-audit.png) |
| **Fiche d'incident** : délai respecté, validation RSSI, historique avec empreintes | **Journal d'audit** : chaque entrée est liée à la précédente par son empreinte |
| ![Tableau de bord en mode sombre](docs/captures/06-mode-sombre.png) | <img src="docs/captures/07-mobile.png" alt="Version mobile" width="260"> |
| **Mode sombre** | **Version mobile** |

---

## Le parcours d'une déclaration

```mermaid
stateDiagram-v2
    direction LR
    [*] --> Brouillon : le déclarant crée
    Brouillon --> AValider : soumission
    AValider --> Corrections : le RSSI demande des corrections
    Corrections --> AValider : nouvelle soumission
    AValider --> Validee : le RSSI valide
    AValider --> Refusee : le RSSI refuse
    Validee --> Transmise : transmission au CERT enregistrée
    Transmise --> Cloturee
    Refusee --> Cloturee
    AValider : À valider
    Validee : Validée
    Refusee : Refusée
    Transmise : Transmise au CERT
    Cloturee : Clôturée
```

## Le délai de 24 heures

Pour un incident de gravité **élevée** ou **critique** (niveaux réglables par l'administrateur), le compte à rebours part de la **date de détection** :

| Moment | Qui est prévenu | Message |
|---|---|---|
| H+4 | déclarant | rappel |
| H+12 | déclarant et RSSI | rappel |
| H+20 | déclarant et RSSI | rappel, plus une **escalade** si la déclaration n'est pas encore validée |
| H+24 | déclarant et RSSI | **délai dépassé** |

- Le délai s'arrête à l'enregistrement de la transmission au CERT : la déclaration est alors marquée « délai respecté » ou « transmise en retard ».
- L'échéance fonctionne comme un **cliquet** : elle peut avancer, jamais reculer ni disparaître. Baisser la gravité ou repousser la date de détection ne suspend pas l'obligation ; l'ancienne et la nouvelle valeur sont journalisées et le RSSI est prévenu.
- Les e-mails ne contiennent jamais le contenu de la déclaration : seulement la référence, l'heure limite et un lien.
- Tout le calcul est fait côté serveur, avec une horloge injectable qui permet de tester chaque étape.

---

## Sécurité

| Domaine | Mesures |
|---|---|
| **Authentification** | mots de passe Argon2id ; double authentification obligatoire (application TOTP, clé de sécurité WebAuthn ou codes de secours) ; codes TOTP non réutilisables ; verrouillage après 5 échecs |
| **Sessions** | cookie `__Host-`, `HttpOnly`, `Secure`, `SameSite=Strict` ; jeton CSRF et contrôle de l'origine ; nouvelle session après la double authentification ; expiration après 30 min d'inactivité ou 8 h |
| **Cloisonnement** | chaque requête est filtrée par l'organisation de l'utilisateur ; un incident d'une autre organisation renvoie la même erreur qu'un incident inexistant ; un test parcourt toutes les routes pour chaque rôle |
| **Données** | champs sensibles et pièces jointes chiffrés en AES-256-GCM, clé hors de la base |
| **Journal d'audit** | chaîne HMAC-SHA256, table en ajout seul (déclencheur et droits PostgreSQL), vérification d'intégrité, export signé Ed25519 qui, comparé plus tard à la base, révèle aussi les suppressions |
| **Pièces jointes** | type vérifié sur le contenu réel, documents Office à macros refusés, antivirus ClamAV (fichier refusé si l'antivirus est indisponible) |
| **Infrastructure** | base de données sur un réseau interne, compte applicatif à droits minimaux, conteneurs en lecture seule sans privilèges, CSP stricte, HSTS, limitation de débit |
| **Méthode** | modèle de menaces STRIDE avant et après développement, traçabilité OWASP ASVS niveau 2, 90 tests automatisés |

Les limites connues sont décrites honnêtement dans [docs/security.md](docs/security.md).

---

## Architecture

```mermaid
flowchart LR
    nav([Navigateur]) -- HTTPS 8443 --> web[web<br/>nginx : interface React,<br/>TLS, en-têtes, débit]
    web -- /api --> api[backend<br/>FastAPI]
    api --> db[(PostgreSQL<br/>réseau interne)]
    api --> av[ClamAV]
    api --> files[(pièces jointes<br/>chiffrées)]
    worker[worker<br/>échéances et e-mails] --> db
    worker -- SMTP --> mail[Mailpit<br/>ou relais SMTP]
```

**Technologies** : React, TypeScript, Vite, Tailwind CSS, Recharts · Python, FastAPI, SQLAlchemy, Alembic, PostgreSQL · nginx, ClamAV, Mailpit · Docker Compose.

---

## Démarrer

**Prérequis** : Docker Desktop, 4 Go de RAM, 10 Go de disque, Python 3.

```powershell
python scripts/init_env.py
docker compose up -d --build --wait
```

`init_env.py` génère un fichier `.env` avec des secrets aléatoires et active les données de démonstration. Le premier démarrage prend quelques minutes (téléchargement des signatures ClamAV).

| Adresse | Usage |
|---|---|
| https://localhost:8443 | l'application (certificat auto-signé : accepter l'avertissement) |
| http://localhost:8025 | Mailpit : les e-mails envoyés par l'application |

**Comptes de démonstration** : `admin@tsc.example`, puis `declarant@`, `rssi@` et `lecteur@` sur les domaines `tsc.example`, `demo-a.example` et `demo-b.example`. Le mot de passe est la valeur `DEMO_PASSWORD` du fichier `.env`. La première connexion demande d'activer la double authentification.

Sans données de démonstration, la création du premier administrateur et les sauvegardes sont décrites dans [docs/deployment.md](docs/deployment.md).

## Tests

```powershell
docker compose --profile test run --rm --build tests
```

90 tests sur un vrai PostgreSQL et un vrai ClamAV : authentification, cloisonnement entre organisations, circuit de validation, délais (avec horloge simulée), pièces jointes, journal d'audit. Un parcours complet dans un navigateur est aussi disponible : `python e2e/parcours.py`.

---

## Documentation

| Document | Contenu |
|---|---|
| [plan.md](docs/plan.md) | phases du projet et hypothèses |
| [user-stories.md](docs/user-stories.md) | récits utilisateur et matrice des droits |
| [architecture.md](docs/architecture.md) | services et choix techniques |
| [database-model.md](docs/database-model.md) | modèle de données |
| [threat-model-before.md](docs/threat-model-before.md) / [threat-model-after.md](docs/threat-model-after.md) | analyse de menaces STRIDE |
| [asvs-traceability.md](docs/asvs-traceability.md) | traçabilité OWASP ASVS |
| [security.md](docs/security.md) | mesures de sécurité et limites |
| [deployment.md](docs/deployment.md) | installation, sauvegarde, restauration |
| [test-report.md](docs/test-report.md) | résultats des tests |

## Limites

- La transmission au CERT national se fait hors de l'application (dépôt du PDF) : aucune interface d'échange n'est publiée à ce jour.
- Le certificat HTTPS est auto-signé en démonstration.
- Aucun test d'intrusion ni audit indépendant n'a encore été réalisé.

## Auteur

**Cheikh Ahmed Tidiane SY** · cybersécurité, réseaux et télécoms, développement · [portfolio](https://tidiane-portfolio.vercel.app) · [GitHub](https://github.com/realtidiane)
