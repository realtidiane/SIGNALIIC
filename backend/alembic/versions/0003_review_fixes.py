"""Correctifs de la revue du 15/12/2026 : organisation plateforme et nouvelles tentatives d'envoi d'e-mails."""
import sqlalchemy as sa
from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("organizations", sa.Column("is_platform", sa.Boolean(), nullable=False, server_default=sa.false()))
    # Les organisations qui ont déjà un administrateur sont celles qui exploitent la plateforme.
    op.execute("""UPDATE organizations SET is_platform = true WHERE id IN (
                      SELECT u.org_id FROM users u JOIN roles r ON r.id = u.role_id WHERE r.name = 'admin')""")
    op.alter_column("organizations", "is_platform", server_default=None)

    op.add_column("notifications", sa.Column("email_attempts", sa.Integer(), nullable=False,
                                             server_default="0"))
    op.alter_column("notifications", "email_attempts", server_default=None)
    op.add_column("notifications", sa.Column("email_next_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("notifications", sa.Column("email_failed_at", sa.DateTime(timezone=True), nullable=True))


def downgrade():
    op.drop_column("notifications", "email_failed_at")
    op.drop_column("notifications", "email_next_at")
    op.drop_column("notifications", "email_attempts")
    op.drop_column("organizations", "is_platform")
