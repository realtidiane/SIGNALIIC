# Modèle de menaces STRIDE (après développement)

Identifiants repris de [threat-model-before.md](threat-model-before.md). « Traité » signifie : protection implémentée et démontrée par un test automatisé. Les tests sont dans `backend/tests/`.

| ID | Menace | État | Preuve | Risque restant |
|---|---|---|---|---|
| S1 | Vol / devinette de mot de passe | Traité | `test_lockout_after_five_failures_then_expires`, `test_mfa_is_mandatory_and_enrollment_rotates_session`, `test_passwords_are_argon2id` | M : pas de base de mots de passe compromis ; hameçonnage possible avec TOTP |
| S2 | Rejeu TOTP / jeton | Traité | `test_totp_code_cannot_be_replayed`, `test_cookie_flags`, `test_idle_and_absolute_expiry_and_logout` | F |
| S3 | Détournement invitation / réinitialisation | Traité | `test_password_reset_is_single_use_expiring_and_revokes_sessions`, `test_invitation_flow` | M : dépend de la sécurité de la messagerie |
| S4 | CSRF | Traité | `test_csrf_and_origin` | F |
| T1 | Modification d'une déclaration validée | Traité | `test_review_workflow`, `test_delete_only_while_draft` | F |
| T2 | Injection SQL / XSS | Traité | `test_injection_strings_are_stored_literally`, `test_security_headers`, parcours navigateur sans violation CSP | F |
| T3 | Altération de l'audit | Partiel | `test_tampering_is_detected`, `test_deletion_in_the_middle_is_detected`, `test_application_role_and_trigger_forbid_changes`, `test_signed_export_reveals_truncation_and_forgery` | M : troncature détectée seulement avec un export antérieur |
| T4 | Fichier malveillant ou déguisé | Traité | `test_rejected_types`, `test_infected_file_is_blocked_by_clamav`, `test_antivirus_unavailable_fails_closed` | M : un antivirus ne détecte pas tout |
| R1 | Répudiation | Traité | `test_chain_records_actions_and_verifies` | F : pas de signature électronique qualifiée |
| I1 | Accès à une autre organisation | Traité | `test_isolation.py` (toutes les routes `/incidents/{id}`, chaque rôle) | F pour les utilisateurs ; voir N4 pour l'administrateur |
| I2 | Vol de la base ou du volume | Traité | `test_sensitive_fields_are_encrypted_in_database`, `test_upload_is_encrypted_randomly_named_and_downloadable` | M : titres, dates et statuts restent en clair |
| I3 | Fuite de secrets | Partiel | erreurs génériques, valeurs saisies jamais renvoyées | M : secrets en variables d'environnement, lisibles par un administrateur Docker |
| I4 | Énumération de comptes | Traité | `test_no_account_enumeration` | F : un écart de temps de réponse n'a pas été mesuré |
| D1 | Inondation | Partiel | `test_rate_limit`, limites nginx | M : pas de protection anti-DDoS en amont |
| D2 | Verrouillage du compte d'autrui | Accepté | expiration testée | M : un attaquant peut bloquer un compte 15 min et retarder une déclaration |
| D3 | Saturation par fichiers | Partiel | `test_size_limit` | M : pas de quota par organisation |
| E1 | Changement de son propre rôle | Traité | `test_roles`, `test_organisation_and_user_management` | F |
| E2 | Session avant MFA | Traité | `test_mfa_is_mandatory_and_enrollment_rotates_session` | F |
| E3 | Auto-validation | Traité | `test_roles` | F : seuls les déclarants saisissent, mais un déclarant devenu RSSI pourrait valider sa propre déclaration (pas de contrôle sur l'auteur) |
| E4 | Administrateur base malveillant | Accepté | documenté dans [security.md](security.md) | É |

## Menaces découvertes pendant le développement

| ID | Menace | Constat | Correction | Test |
|---|---|---|---|---|
| N1 | Ajout d'une clé de sécurité depuis une session volée | La session suffisait ; après un premier correctif, le défi de connexion WebAuthn permettait encore de contourner le mot de passe | Mot de passe exigé ; options de connexion refusées à une session déjà vérifiée | `test_webauthn_as_second_factor`, `test_verified_session_cannot_get_a_challenge_without_password` |
| N2 | Fourche de la chaîne d'audit sous écritures simultanées | Risque de conception | Verrou consultatif PostgreSQL | `test_concurrent_writes_do_not_fork_the_chain` |
| N3 | `eval` interdit par la CSP (bibliothèque de validation) | Violations vues dans le navigateur | Compilation à la volée désactivée, CSP inchangée | parcours `e2e/parcours.py` |
| N4 | Administrateur applicatif créant un compte dans une autre organisation | Inhérent à la gestion centralisée des comptes | Aucune ; action journalisée | — (risque accepté, É) |
| N5 | Changement de compte à l'insu du titulaire | Aucune alerte | E-mail d'alerte | `test_password_change_notifies_the_owner` |
| N6 | Accès refusés invisibles | Non journalisés | Ligne `refus <code>` dans les journaux de l'API | `test_refused_access_is_logged` |
