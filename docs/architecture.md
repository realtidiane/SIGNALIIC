# Architecture

```
Navigateur ──HTTPS:8443──> web (nginx : SPA React + en-têtes + TLS)
                              │ /api
                              ▼
                         backend (FastAPI) ──> db (PostgreSQL, réseau interne seul)
                              │    └────────> clamav (INSTREAM)
                              ▼
                         volume chiffré des pièces jointes
                         worker (échéances H+4/12/20/24) ──> db, mailpit
```

| Service | Rôle | Limite mémoire |
|---|---|---|
| web | TLS, fichiers statiques, proxy `/api`, limitation de débit | 64 Mo |
| backend | API REST | 384 Mo |
| worker | notifications et escalades (même image) | 192 Mo |
| db | PostgreSQL 17 | 256 Mo |
| clamav | antivirus | 2 Go |
| mailpit | capture des e-mails de démonstration | 64 Mo |

Total plafonné sous 3 Go (cible : machine 4 Go / 10 Go disque).

## Choix structurants
- **Sessions serveur** (jeton aléatoire, seul son SHA-256 est stocké) en cookie `HttpOnly; Secure; SameSite=Strict` + jeton CSRF en en-tête. Pas de JWT : la révocation est immédiate.
- **Isolation** : toute lecture d'incident passe par `get_incident()` qui filtre sur l'organisation de la session ; un identifiant étranger renvoie 404. Un test parcourt automatiquement toutes les routes `/incidents/{id}`.
- **Chiffrement applicatif** AES-256-GCM des champs sensibles, secrets TOTP et pièces jointes ; la clé vit hors de la base.
- **Deux rôles PostgreSQL** : propriétaire (migrations) et applicatif (sans UPDATE/DELETE sur `audit_logs`).
- **Horloge injectable** (`app/clock.py`) : le calcul des délais est serveur et testable.
- **Pas de Redis** : un seul worker, tâches idempotentes garanties par une contrainte d'unicité.

## Organisation du code
- `backend/app/` : `config`, `clock`, `db`, `models`, `crypto`, `security`, `audit`, `deadlines`, `files`, `pdf`, `mail`, `worker`, `cli`, `seed`, `routers/`
- `backend/alembic/` : migrations ; `backend/tests/` : tests
- `frontend/src/` : interface
