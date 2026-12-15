# Traçabilité OWASP ASVS 4.0.3, niveau 2

Auto-évaluation portant sur les exigences les plus pertinentes pour SignalIIC. **Ce n'est ni la revue exhaustive des exigences L2, ni une certification.** Les numéros sont à recontrôler avec le référentiel officiel avant tout usage contractuel.

Statuts : **Conforme** (implémenté et testé) · **Vérifié manuellement** (implémenté, sans test automatisé dédié) · **Partiel** · **Non couvert**.

| ASVS | Exigence (résumé) | Mesure | Test / preuve | Statut |
|---|---|---|---|---|
| V1.1 | Modélisation des menaces | STRIDE avant et après | `threat-model-*.md` | Vérifié manuellement |
| 2.1.1-2 | Mot de passe ≥ 12, longueurs longues admises | 12 à 128 | `check_password_policy`, `test_invitation_flow` | Conforme |
| 2.1.5-6 | Changement avec ancien mot de passe | `/auth/password/change` | `test_password_change` | Conforme |
| 2.1.7 | Refus des mots de passe compromis | liste locale courte | code | **Partiel** |
| 2.2.1 | Anti-automatisation | verrouillage, limites API et nginx | `test_lockout_after_five_failures_then_expires`, `test_rate_limit` | Conforme |
| 2.2.3 | Alerte au changement d'authentifiant | e-mail | `test_password_change_notifies_the_owner` | Conforme |
| 2.4.1 | Stockage des mots de passe | Argon2id | `test_passwords_are_argon2id` | Conforme |
| 2.5 | Récupération sans question secrète, lien à usage unique | jeton haché, 30 min | `test_password_reset_is_single_use_expiring_and_revokes_sessions` | Conforme |
| 2.8 | OTP à durée limitée et à usage unique | TOTP + anti-rejeu | `test_totp_code_cannot_be_replayed` | Conforme |
| 2.9 | Authentificateur cryptographique | WebAuthn (option) | `test_webauthn_as_second_factor` | Conforme |
| 3.2 | Nouveau jeton à l'authentification, entropie | rotation, 256 bits | `test_mfa_is_mandatory_and_enrollment_rotates_session` | Conforme |
| 3.3.1-2 | Déconnexion et expiration | 30 min / 8 h | `test_idle_and_absolute_expiry_and_logout` | Conforme |
| 3.3.3-4 | Fermer les autres sessions, les lister | liste et révocation | `test_sessions_can_be_listed_and_revoked` | Conforme |
| 3.4 | Attributs du cookie | `__Host-`, Secure, HttpOnly, SameSite | `test_cookie_flags` | Conforme |
| 4.1.1 | Contrôle d'accès côté serveur | RBAC | `test_roles` | Conforme |
| 4.2.1 | Protection IDOR | filtre par organisation | `test_isolation.py` | Conforme |
| 4.2.2 | Anti-CSRF | jeton + Origin | `test_csrf_and_origin` | Conforme |
| 4.3.1 | MFA sur l'administration | MFA pour tous | `test_mfa_is_mandatory_and_enrollment_rotates_session` | Conforme |
| 5.1 | Validation des entrées, champs en liste autorisée | Pydantic `extra=forbid` | `test_input_validation`, `test_organisation_cannot_be_forced_in_payload` | Conforme |
| 5.3.3 | Échappement contre XSS | React + CSP | `test_injection_strings_are_stored_literally` | Conforme |
| 5.3.4 | Requêtes paramétrées | SQLAlchemy | idem | Conforme |
| 6.1 / 6.2 | Chiffrement des données sensibles, algorithme authentifié | AES-256-GCM | `test_sensitive_fields_are_encrypted_in_database` | Conforme |
| 6.4 | Gestion des secrets (coffre-fort) | variables d'environnement | `.env.example` | **Partiel** |
| 7.1 | Pas d'identifiants dans les journaux | jetons en fragment, corps non journalisés | revue de code | Vérifié manuellement |
| 7.2 | Journaliser authentifications et refus | audit + `refus <code>` | `test_refused_access_is_logged` | Conforme |
| 7.3 | Protection des journaux | chaîne HMAC, ajout seul | `test_audit_admin.py` | **Partiel** (voir `security.md`) ; les journaux techniques ne sont pas chaînés |
| 7.4.1 | Messages d'erreur génériques | gestionnaire global | code | Vérifié manuellement |
| 8.2.1 | Pas de mise en cache des réponses sensibles | `Cache-Control: no-store` | `test_security_headers` | Conforme |
| 8.2.2 | Pas de donnée sensible dans le stockage navigateur | seul le thème est en `localStorage` | revue de code | Vérifié manuellement |
| 8.3.4 | Politique de conservation et d'effacement | — | — | **Non couvert** |
| 9.1 | TLS côté client | TLS 1.2/1.3, HSTS | `curl` sur la pile | **Partiel** (certificat auto-signé) |
| 9.2 | TLS entre services | réseau Docker interne | — | **Non couvert** |
| 11.1 | Enchaînement métier imposé | machine à états | `test_review_workflow` | Conforme |
| 12.1 | Taille et nombre de fichiers | 10 Mo, 10 par incident | `test_size_limit` | **Partiel** (pas de quota global) |
| 12.2 / 12.3 | Type par le contenu, pas de traversée de chemin | signatures, noms aléatoires | `test_rejected_types`, `test_upload_is_encrypted_randomly_named_and_downloadable` | Conforme |
| 12.4 | Stockage hors racine web, antivirus | volume privé, ClamAV | `test_infected_file_is_blocked_by_clamav` | Conforme |
| 13.1 / 13.2 | API : authentification, méthodes, validation | FastAPI | `test_other_organisation_is_refused_on_every_incident_route` | Conforme |
| 14.2.1 | Composants sans vulnérabilité connue | versions verrouillées | `npm audit` et `pip-audit` : 0 le 2026-12-14 | Vérifié manuellement (non automatisé) |
| 14.3 | Pas de documentation ni débogage exposés | `DEBUG` désactivé | code | Vérifié manuellement |
| 14.4 | En-têtes de sécurité | nginx + API | `test_security_headers`, `curl` | Conforme |
