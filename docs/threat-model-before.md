# Modèle de menaces STRIDE (avant développement)

Actifs : A1 comptes et sessions · A2 déclarations d'incident · A3 pièces jointes · A4 journal d'audit · A5 secrets et clés · A6 disponibilité (échéance 24 h).
Frontières de confiance : navigateur ↔ nginx ; nginx ↔ API ; API ↔ base/fichiers/ClamAV ; administrateur système ↔ tout.
Risque = probabilité × impact (F faible, M moyen, É élevé, C critique).

| ID | STRIDE | Actif | Menace | Risque | Protection prévue | Test prévu |
|---|---|---|---|---|---|---|
| S1 | Spoofing | A1 | Vol / devinette de mot de passe, bourrage d'identifiants | C | Argon2id, MFA obligatoire, verrouillage de compte, limitation de débit | connexion sans MFA refusée ; verrouillage après 5 échecs |
| S2 | Spoofing | A1 | Rejeu d'un code TOTP ou d'un jeton de session | É | dernier pas TOTP mémorisé, rotation de session après MFA, cookie Secure/HttpOnly, expiration | rejeu refusé ; ancien jeton invalide |
| S3 | Spoofing | A1 | Détournement de la réinitialisation / invitation | É | jeton aléatoire haché, usage unique, expiration, réponse identique | réutilisation refusée |
| S4 | Spoofing | A2 | CSRF au nom d'un utilisateur connecté | É | SameSite=Strict, jeton CSRF, contrôle d'Origin | POST sans jeton refusé |
| T1 | Tampering | A2 | Modification d'une déclaration validée | É | machine à états côté serveur | PATCH après soumission refusé |
| T2 | Tampering | A2 | Injection SQL / XSS stockée | C | ORM paramétré, validation Pydantic, échappement React, CSP stricte | charges d'injection stockées comme texte |
| T3 | Tampering | A4 | Altération ou suppression d'entrées d'audit | C | chaîne HMAC, trigger ajout seul, rôle SQL restreint, export signé | modification détectée par la vérification |
| T4 | Tampering | A3 | Fichier malveillant ou déguisé | C | liste d'extensions, contrôle du contenu réel, ClamAV, fermeture en cas d'indisponibilité | EICAR et faux PDF bloqués |
| R1 | Repudiation | A4 | Un utilisateur nie une validation | M | audit horodaté avec utilisateur et IP | chaque action crée une entrée |
| I1 | Information Disclosure | A2 | Accès aux incidents d'une autre organisation (IDOR) | C | filtrage serveur par organisation, UUID, 404 | A ne lit ni ne modifie B sur toutes les routes |
| I2 | Information Disclosure | A2/A3 | Vol de la base ou du volume | É | AES-GCM applicatif, base non exposée | colonnes illisibles en SQL |
| I3 | Information Disclosure | A5 | Secrets dans le dépôt, les journaux ou les erreurs | É | variables d'environnement, erreurs génériques | refus de démarrer sans clés |
| I4 | Information Disclosure | A1 | Énumération des comptes | M | messages et réponses identiques | même réponse compte connu / inconnu |
| D1 | DoS | A6 | Inondation de requêtes | É | limites nginx et applicative, taille de corps | 429 au-delà du seuil |
| D2 | DoS | A6 | Verrouillage volontaire du compte d'autrui | M | verrouillage temporaire (15 min) | déverrouillage après délai |
| D3 | DoS | A6 | Fichiers volumineux saturant disque/mémoire | M | 10 Mo par fichier, 10 fichiers par incident | dépassement refusé |
| E1 | Elevation of Privilege | A1 | Changement de rôle par l'utilisateur lui-même | C | champs `role`/`org` absents des API de profil, RBAC serveur | lecteur/déclarant refusés sur l'admin |
| E2 | Elevation of Privilege | A1 | Session partiellement authentifiée utilisée avant MFA | C | toutes les routes métier exigent `mfa_verified` | 403 avant MFA |
| E3 | Elevation of Privilege | A2 | Déclarant qui valide sa propre déclaration | É | validation réservée au RSSI | 403 |
| E4 | Elevation of Privilege | A5 | Administrateur base de données malveillant | É | clés hors base, exports signés conservés ailleurs | documenté (risque résiduel) |
