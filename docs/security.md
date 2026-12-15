# Sécurité

Ce document décrit les mesures réellement présentes dans le code, puis leurs limites.

## Authentification et sessions
- Mot de passe : Argon2id ; 12 à 128 caractères ; refus d'une courte liste de mots de passe courants, du nom de l'application et de la partie locale de l'adresse.
- Second facteur obligatoire : TOTP (un code ne sert qu'une fois) ; codes de secours à usage unique ; clé WebAuthn en option, dont l'ajout redemande le mot de passe.
- Verrouillage 15 minutes après 5 échecs ; le compteur n'est remis à zéro qu'après la réussite du second facteur.
- Session serveur : jeton aléatoire, seul son SHA-256 est en base ; cookie `__Host-sid` `HttpOnly; Secure; SameSite=Strict` ; rotation après MFA ; expiration 30 min d'inactivité, 8 h au total, 10 min avant MFA ; liste et révocation des sessions.
- Invitation (72 h) et réinitialisation (30 min) : lien à usage unique, jeton haché, placé dans le fragment d'URL.
- E-mail d'alerte au titulaire après changement de mot de passe, ajout ou retrait de clé, réinitialisation MFA.

## Autorisation et isolation
- Toute lecture ou écriture d'incident passe par `get_incident()`, qui filtre sur l'organisation de la session. Un identifiant étranger renvoie 404, comme un identifiant inexistant.
- Les rôles sont vérifiés côté serveur. L'interface ne fait que masquer les actions.
- Les schémas d'entrée refusent les champs inconnus : impossible d'imposer `org_id` ou `role`.

## Navigateur
CSRF : cookie `SameSite=Strict`, jeton en en-tête, contrôle d'`Origin`. CSP sans `unsafe-inline` ni `unsafe-eval`, HSTS, `X-Frame-Options`, `nosniff`, `Referrer-Policy`, `no-store` sur l'API.

## Données
- AES-256-GCM sur les champs sensibles, les secrets TOTP et les pièces jointes. La clé `DATA_KEY` n'est pas dans la base.
- Pièces jointes : extension autorisée **et** contenu vérifié, ClamAV (refus si l'antivirus est indisponible), 10 Mo, 10 fichiers par incident, nom de stockage aléatoire, hors racine web.
- Secrets dans `.env` (non versionné). L'API refuse de démarrer sans clés.
- La base n'est accessible que sur le réseau Docker interne.

## Journal d'audit
Chaque entrée porte un HMAC-SHA256 de son contenu et de l'empreinte précédente. Protections en couches :
1. le rôle SQL de l'application n'a ni `UPDATE` ni `DELETE` sur `audit_logs` ;
2. un trigger refuse toute modification ;
3. la vérification (interface ou `python -m app.cli verify-audit`) recalcule la chaîne ;
4. l'export signé Ed25519, **conservé hors du serveur**, permet de détecter la suppression des dernières entrées.

```powershell
docker compose exec backend python -m app.cli export-audit > audit-export.json
```

### Ce que le journal ne garantit pas
- Un administrateur PostgreSQL propriétaire peut désactiver le trigger et supprimer les **dernières** entrées : la chaîne restante reste valide. Seul un export antérieur le révèle.
- Quelqu'un qui détient la base **et** `AUDIT_KEY` (administrateur système) peut réécrire toute la chaîne. Seul un export antérieur le révèle.
- Le journal est « infalsifiable de façon détectable », pas immuable. Pour une preuve opposable : copier les exports vers un stockage en écriture unique (WORM) géré par une autre personne, ou faire horodater l'empreinte de tête par un tiers.

## Sauvegardes
Voir [deployment.md](deployment.md). La sauvegarde contient des données chiffrées ; les clés du `.env` se conservent séparément. Sans `DATA_KEY`, les données sont irrécupérables.

## Risques résiduels et limites connues
| Sujet | Limite |
|---|---|
| Administrateur applicatif | Le rôle « admin », global, est réservé à l'organisation qui exploite la plateforme (`is_platform`). Il peut toutefois inviter dans n'importe quelle organisation un compte non administrateur dont il contrôle l'adresse, et ainsi lire ses incidents. L'action est journalisée, pas empêchée. Une double validation serait nécessaire. |
| Administrateur système | Il a accès aux clés et aux volumes. |
| Délai de 24 h | La date de détection et la gravité restent modifiables par le déclarant, mais l'échéance fonctionne comme un cliquet : elle peut avancer, jamais reculer ni disparaître. L'ancienne et la nouvelle valeur sont journalisées et le RSSI est prévenu. Une erreur de saisie qui avance trop l'échéance ne se corrige pas dans l'application : seul un refus de la déclaration arrête le compte à rebours. |
| Paramètres | Un administrateur peut changer les gravités soumises au délai (journalisé). |
| Limitation de débit | Compteur en mémoire d'un seul processus. |
| Mots de passe compromis | Liste locale courte, pas de base de fuites (ASVS 2.1.7 partiel). |
| Brouillons | Pas de contrôle de concurrence : deux éditeurs simultanés, le dernier enregistrement gagne. |
| Chiffrement interne | nginx → API → base en clair sur le réseau Docker interne. |
| Certificat | Auto-signé en démonstration ; à remplacer en production. |
| Clés | Variables d'environnement, pas de coffre-fort ni de rotation de clés. |
| CERT national | Transmission manuelle du PDF ; aucune API n'est spécifiée. |
| Vérification externe | Ni test d'intrusion, ni audit indépendant. |

## Avant une mise en production
Certificat reconnu, `SEED_DEMO=false`, relais SMTP réel, export d'audit planifié vers un stockage séparé, sauvegardes planifiées et testées, supervision des journaux (`refus 401/403/404/429`), test d'intrusion.
