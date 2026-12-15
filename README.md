# SignalIIC

Déclaration et suivi des incidents de sécurité des opérateurs d'infrastructures critiques (projet interne TerangaSec Conseil). Toutes les données de démonstration sont fictives.

## Démarrer
```powershell
python scripts/init_env.py
```

```powershell
docker compose up -d --build --wait
```

Ouvrir https://localhost:8443. Comptes et détails : [docs/deployment.md](docs/deployment.md).

## Documentation
| Document | Contenu |
|---|---|
| [plan.md](docs/plan.md) | phases et hypothèses |
| [user-stories.md](docs/user-stories.md) | récits utilisateur et droits |
| [architecture.md](docs/architecture.md) | services et choix |
| [database-model.md](docs/database-model.md) | modèle de données |
| [threat-model-before.md](docs/threat-model-before.md) / [after](docs/threat-model-after.md) | STRIDE |
| [asvs-traceability.md](docs/asvs-traceability.md) | traçabilité ASVS |
| [security.md](docs/security.md) | mesures et limites |
| [deployment.md](docs/deployment.md) | installation, sauvegarde, tests |
| [test-report.md](docs/test-report.md) | résultats |

**Stack** : React, TypeScript, Vite, Tailwind, composants de style shadcn/ui, Recharts · FastAPI, SQLAlchemy, Alembic, PostgreSQL · nginx, ClamAV, Mailpit.
