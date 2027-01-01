"""Run migrations on the application's explicitly configured connection."""

from alembic import context
from sqlalchemy import Connection

from netgear.persistence.models import Base

__all__: list[str] = []

connection = context.config.attributes["connection"]
if not isinstance(connection, Connection):
    raise RuntimeError("An application database connection is required.")
context.configure(connection=connection, target_metadata=Base.metadata, version_table="netgear_alembic_version")
with context.begin_transaction():
    context.run_migrations()
