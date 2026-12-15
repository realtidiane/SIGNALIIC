# Déploiement

## Prérequis
Docker et Docker Compose, 4 Go de RAM, 10 Go de disque. Python 3 pour générer `.env`. Accès Internet au premier démarrage (images et signatures ClamAV).

## Lancement
Depuis la racine du projet :

```powershell
python scripts/init_env.py
```

```powershell
docker compose up -d --build --wait
```

`init_env.py` crée `.env` avec des secrets aléatoires et n'écrase jamais un fichier existant. Le premier démarrage peut prendre plusieurs minutes (ClamAV).

| Adresse | Usage |
|---|---|
| https://localhost:8443 | Application (certificat auto-signé : accepter l'avertissement) |
| http://localhost:8088 | Redirection vers HTTPS |
| http://localhost:8025 | Mailpit : e-mails de démonstration |

Les ports n'écoutent que sur `127.0.0.1`. La base, l'API et ClamAV ne sont pas publiés.

## Comptes de démonstration (`SEED_DEMO=true`, base vide)
| Organisation | Comptes |
|---|---|
| TerangaSec Conseil | `admin@`, `declarant@`, `rssi@`, `lecteur@tsc.example` |
| Organisation Démo A | `declarant@`, `rssi@`, `lecteur@demo-a.example` |
| Organisation Démo B | `declarant@`, `rssi@`, `lecteur@demo-b.example` |

Mot de passe : la valeur `DEMO_PASSWORD` de `.env`. La première connexion impose l'activation TOTP (application d'authentification). Toutes les données sont fictives.

## Sans données de démonstration
Mettre `SEED_DEMO=false` avant le premier démarrage, puis :

```powershell
docker compose exec backend python -m app.cli create-admin admin@example.org "Nom Prénom" "Mon organisation"
```

La commande affiche un lien d'activation valable 72 h.

## Configuration (`.env`)
`APP_URL` doit être l'adresse exacte saisie dans le navigateur (contrôle d'Origin et WebAuthn). `HTTPS_PORT`, `HTTP_PORT`, `MAILPIT_PORT`, `DEADLINE_REFERENCE` (`detected_at` ou `created_at`), `SMTP_HOST`, `SMTP_PORT`.

## Sauvegarde
```powershell
docker compose run --rm backup
```

Crée dans `backups/` la base, les pièces jointes et leurs empreintes SHA-256. Conserver `.env` séparément : sans les clés, la sauvegarde est inutilisable.

## Restauration
La restauration **remplace** les données actuelles.

```powershell
docker compose stop backend worker
```

```powershell
docker compose run --rm restore <horodatage>
```

```powershell
docker compose up -d --wait
```

```powershell
docker compose exec backend python -m app.cli verify-audit
```

## Arrêt
`docker compose down` conserve les volumes. Ajouter `-v` efface **toutes** les données.

## Certificat de production
Remplacer `tls.crt` et `tls.key` dans le volume `certs`, et adapter `APP_URL`, les ports et la redirection de `frontend/nginx.conf`.

## Tests
Suite complète, avec base et antivirus jetables :

```powershell
docker compose --profile test run --rm --build tests
```

Parcours navigateur (nécessite Chrome et une base de démonstration **neuve**, car il active le MFA des comptes) :

```powershell
pip install playwright pyotp pypdf
```

```powershell
python e2e/parcours.py
```
