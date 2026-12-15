# Plan de développement SignalIIC

| Phase | Contenu | Critère de sortie |
|---|---|---|
| 1 | Analyse du besoin, hypothèses | ce document, `user-stories.md` |
| 2 | Modèle de données, architecture | `database-model.md`, `architecture.md` |
| 3 | Menaces STRIDE | `threat-model-before.md` |
| 4 | Socle : config, chiffrement, sessions, MFA, RBAC, audit chaîné | tests auth/isolation/audit |
| 5 | Modules : incidents, délais, pièces jointes, validation, PDF, admin, dashboard | tests par module |
| 6 | Interface React reliée à l'API | build TypeScript sans erreur, parcours navigateur |
| 7 | Tests fonctionnels et sécurité | `pytest` vert |
| 8 | Docker Compose (HTTPS, ClamAV, sauvegardes) | `docker compose up` + healthchecks verts |
| 9 | Documentation | dossier `docs/` complet |
| 10 | Vérification finale | `test-report.md`, `threat-model-after.md` |

## Hypothèses (cahier des charges DV01 non fourni)

| # | Hypothèse | Réglage |
|---|---|---|
| H1 | L'événement de référence du délai de 24 h est la date/heure de **détection**. | `DEADLINE_REFERENCE=detected_at` (ou `created_at`) |
| H2 | Un incident grave est de gravité `high` ou `critical`. | `SERIOUS_SEVERITIES` |
| H3 | Le délai s'arrête à la **transmission au CERT national**, possible seulement après validation RSSI. | — |
| H4 | La transmission est une action manuelle (dépôt du PDF) puis enregistrée dans l'application ; aucune API CERT n'est spécifiée. | — |
| H5 | L'administrateur gère toutes les organisations mais ne lit que les incidents de la sienne ; pour les autres il n'obtient que des compteurs. Ce rôle n'existe que dans l'organisation qui exploite la plateforme. | `organizations.is_platform` |
| H6 | Redis n'est pas nécessaire : un worker unique interroge PostgreSQL. | — |
| H7 | E-mails de démonstration capturés par Mailpit (aucun envoi réel). | `SMTP_HOST` |
