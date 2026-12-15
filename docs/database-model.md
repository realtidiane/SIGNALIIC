# Modèle de données

Clés primaires UUID (sauf `roles` et `audit_logs`, séquentiels). (🔒) = chiffré AES-256-GCM.

```mermaid
erDiagram
  organizations ||--o{ users : emploie
  roles ||--o{ users : attribue
  organizations ||--o{ incidents : possede
  users ||--o{ incidents : declare
  incidents ||--o{ incident_systems : ""
  incidents ||--o| incident_impacts : ""
  incidents ||--o{ incident_actions : ""
  incidents ||--o{ incident_contacts : ""
  incidents ||--o{ attachments : ""
  incidents ||--o{ incident_validations : ""
  incidents ||--o{ notifications : ""
  users ||--o{ user_sessions : ""
  users ||--o{ mfa_credentials : ""
  users ||--o{ auth_tokens : ""
```

| Table | Colonnes principales | Contraintes / index |
|---|---|---|
| organizations | name, sector, contact_email, is_active, is_platform | name unique ; seule une organisation `is_platform` peut porter le rôle admin |
| roles | name | `declarant, rssi, lecteur, admin` |
| users | org_id, role_id, email, full_name, password_hash, is_active, failed_logins, locked_until | email unique, index org |
| incidents | org_id, created_by, reference, title, type, severity, status, detected_at, started_at, description🔒, deadline_at, submitted_at, validated_at, transmitted_at | CHECK severity/status, index (org_id, status), (deadline_at) |
| incident_systems | incident_id, name, system_type, ip_address🔒, applications, services | cascade |
| incident_impacts | incident_id, availability, confidentiality, integrity, users_affected, consequences🔒 | incident_id unique |
| incident_actions | incident_id, kind, description🔒 | unique (incident_id, kind) |
| incident_contacts | incident_id, kind, name, email🔒, phone🔒 | unique (incident_id, kind) |
| attachments | incident_id, uploaded_by, original_name, stored_name, mime, size, sha256 | stored_name unique |
| incident_validations | incident_id, user_id, decision, comment🔒 | ajout seul |
| audit_logs | id, at, user_id, org_id, action, target, ip, detail, prev_hash, hash | trigger interdisant UPDATE/DELETE/TRUNCATE |
| notifications | user_id, incident_id, kind, message, read_at, emailed_at, email_attempts, email_next_at, email_failed_at | unique (incident_id, user_id, kind) |
| user_sessions | user_id, token_hash, csrf_token, mfa_verified, expires_at, last_seen_at, revoked_at, ip, user_agent | token_hash unique |
| mfa_credentials | user_id, kind (`totp`/`webauthn`/`recovery`), secret🔒, credential_id, counter, confirmed_at | index user |
| auth_tokens | user_id, purpose (`invite`/`reset`), token_hash, expires_at, used_at | token_hash unique |

Migrations : `backend/alembic/versions/`.
