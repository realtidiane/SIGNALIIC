"""Rôles de référence, journal en ajout seul et droits du rôle applicatif."""
from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("INSERT INTO roles (name) VALUES ('declarant'), ('rssi'), ('lecteur'), ('admin')")
    op.execute("""
        CREATE FUNCTION forbid_change() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN RAISE EXCEPTION '% est en ajout seul', TG_TABLE_NAME; END $$""")
    op.execute("""CREATE TRIGGER audit_append_only BEFORE UPDATE OR DELETE OR TRUNCATE ON audit_logs
                  FOR EACH STATEMENT EXECUTE FUNCTION forbid_change()""")
    op.execute("""
        DO $$ BEGIN
          IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'signaliic_app') THEN
            GRANT USAGE ON SCHEMA public TO signaliic_app;
            GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO signaliic_app;
            GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO signaliic_app;
            REVOKE UPDATE, DELETE ON audit_logs, incident_validations FROM signaliic_app;
            REVOKE INSERT, UPDATE, DELETE ON roles, alembic_version FROM signaliic_app;
          END IF;
        END $$""")


def downgrade():
    op.execute("DROP TRIGGER audit_append_only ON audit_logs")
    op.execute("DROP FUNCTION forbid_change()")
    op.execute("DELETE FROM roles")
