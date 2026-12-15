import os

from alembic import context
from sqlalchemy import create_engine

from app.models import Base, Encrypted

# Les migrations utilisent le rôle propriétaire, l'application un rôle restreint.
url = os.environ.get("MIGRATION_DATABASE_URL") or os.environ["DATABASE_URL"]


def render_item(type_, obj, autogen_context):
    if type_ == "type" and isinstance(obj, Encrypted):
        return "sa.Text()"
    return False


with create_engine(url).connect() as connection:
    context.configure(connection=connection, target_metadata=Base.metadata, render_item=render_item)
    with context.begin_transaction():
        context.run_migrations()
