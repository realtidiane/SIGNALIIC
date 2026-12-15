# User stories

## Tous les utilisateurs
- US-01 : en tant qu'invité, je définis mon mot de passe via un lien à usage unique reçu par e-mail.
- US-02 : à la première connexion, je dois activer le MFA (TOTP) avant tout accès.
- US-03 : je me connecte avec mot de passe puis code TOTP, clé WebAuthn ou code de secours.
- US-04 : je réinitialise mon mot de passe sans que l'on puisse deviner si un compte existe.
- US-05 : je consulte et révoque mes sessions actives.
- US-06 : je reçois des notifications dans l'application et par e-mail.

## Déclarant
- US-10 : je déclare un incident en 6 étapes, avec sauvegarde automatique du brouillon.
- US-11 : je vois le temps restant avant l'échéance de 24 h.
- US-12 : je joins des preuves ; un fichier infecté ou non autorisé est refusé.
- US-13 : je transmets la déclaration au RSSI et la corrige s'il le demande.

## RSSI
- US-20 : je vois la file des déclarations en attente, triée par échéance.
- US-21 : je demande des corrections, ajoute des observations, valide ou refuse avec justification.
- US-22 : j'exporte le dossier PDF et enregistre sa transmission au CERT.
- US-23 : je suis alerté (escalade) si une déclaration n'est pas validée à H+20.

## Lecteur
- US-30 : je consulte les incidents et le tableau de bord de mon organisation, sans rien modifier.

## Administrateur
- US-40 : je crée et modifie des organisations.
- US-41 : j'invite des utilisateurs, leur affecte un rôle, désactive un compte, réinitialise un MFA.
- US-42 : je vérifie l'intégrité du journal d'audit et en exporte une copie signée.

## Matrice des permissions

| Action (dans sa propre organisation) | Déclarant | RSSI | Lecteur | Admin |
|---|:-:|:-:|:-:|:-:|
| Lire incidents, pièces jointes, PDF | ✔ | ✔ | ✔ | ✔ |
| Créer un incident | ✔ | | | |
| Modifier / soumettre **ses** brouillons | ✔ | | | |
| Ajouter une pièce jointe | ✔ (les siens) | ✔ | | |
| Corriger / valider / refuser / transmettre | | ✔ | | |
| Journal d'audit | | organisation | | global |
| Gérer organisations et utilisateurs | | | | ✔ |
