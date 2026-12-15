# Rapport de tests (2026-12-14)

Poste : Windows 11, Docker Desktop. Tous les résultats ci-dessous ont été exécutés.

## Résumé
| Vérification | Résultat |
|---|---|
| `pytest` dans Docker (PostgreSQL et ClamAV réels) | **78 réussis, 0 échec** |
| `alembic check` (modèles / migrations) | aucune différence |
| Build TypeScript + Vite | réussi (avertissement : bloc JavaScript > 500 Ko) |
| Parcours navigateur `e2e/parcours.py` (Chrome) | 14 étapes réussies, aucune erreur console ni violation CSP |
| Sauvegarde, destruction des incidents, restauration | comptes identiques avant/après (22 incidents, 57 entrées d'audit, 11 utilisateurs, 15 décisions), fichier témoin restauré, chaîne valide |
| `npm audit`, `pip-audit` | aucune vulnérabilité connue |
| Mémoire au repos (6 services) | environ 1,2 Go, dont ClamAV 0,95 Go |
| Disque (images + volumes) | environ 1,4 Go |

## Couverture par fichier
| Fichier | Sujet |
|---|---|
| `test_auth.py` | MFA, TOTP, codes de secours, WebAuthn, sessions, CSRF, verrouillage, débit, mots de passe |
| `test_isolation.py` | organisation A / B sur toutes les routes incident, listes, tableau de bord, notifications, audit |
| `test_incidents.py` | brouillon, validation des entrées, circuit RSSI, rôles, chiffrement, PDF, tableau de bord |
| `test_deadlines.py` | échéance 24 h, H+4/12/20, escalade, dépassement, reprise d'envoi (horloge injectée) |
| `test_attachments.py` | type réel, taille, EICAR, antivirus indisponible, chiffrement |
| `test_audit_admin.py` | chaîne, altération, export signé, concurrence, administration |

## Problèmes rencontrés et corrigés
| Problème | Correction |
|---|---|
| Migration : module `app` introuvable | `prepend_sys_path` |
| Test de suppression au milieu de la chaîne incorrect | il supprimait la dernière entrée |
| Mot de passe de démonstration généré refusé par la politique | nouveau préfixe |
| Port 8080 refusé par Windows | redirection sur 8088 |
| Violations CSP `eval` (Zod) | `z.config({ jitless: true })` |
| Contournement du mot de passe à l'ajout d'une clé WebAuthn | voir N1 dans `threat-model-after.md` |
| Test d'isolation instable (temps restant qui change d'une seconde) | horloge figée |

## Non vérifié
- Machine réelle limitée à 4 Go, montée en charge, fonctionnement de plusieurs jours.
- Relais SMTP réel (seul Mailpit a été utilisé).
- Clé de sécurité physique (authentificateur virtuel seulement).
- Firefox, Safari, Edge ; audit d'accessibilité WCAG.
- Hôte Linux ou macOS.
- Test d'intrusion indépendant.
- Conformité au cahier des charges DV01, non fourni : voir les hypothèses dans `plan.md`.

## Revue et correctifs du 15/12/2026

Sept constats de revue, chacun reproduit par un test qui échouait sur la version du 14/12, puis corrigé. Détail : N7 à N11 dans [threat-model-after.md](threat-model-after.md) ; tests dans `backend/tests/test_revue_constats.py`.

| Vérification | Résultat |
|---|---|
| `pytest` (PostgreSQL 16 local, ClamAV remplacé par un simulateur du protocole INSTREAM) | **90 réussis, 0 échec** (78 existants, dont 1 adapté, + 12 nouveaux) |
| `alembic check` après la migration `0003` | aucune différence |
| Migration `0003` sur une base existante | organisation qui porte déjà un admin marquée `is_platform` ; retour arrière vers `0002` puis remontée sans erreur |
| Premier cycle du worker sur les données de démonstration | 30 e-mails « SignalIIC : alerte » avant, 19 e-mails après, chacun avec la référence et l'étape dans l'objet |

Test adapté : `test_failed_email_is_retried` attend désormais 1 minute avant la nouvelle tentative (nouvelles tentatives espacées).

### À refaire sur le poste
- `docker compose --profile test run --rm --build tests` (PostgreSQL 17 et vrai ClamAV).
- `docker compose up -d --build --wait` : la migration `0003` s'applique au démarrage du service `migrate`.
- Parcours navigateur `e2e/parcours.py` : l'interface n'a pas été modifiée, mais le rôle admin est désormais refusé hors de l'organisation plateforme.
