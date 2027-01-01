"""Versioned Netgear catalog and ordered observations."""

import sqlalchemy as sa
from alembic import op

__all__ = ["downgrade", "upgrade"]

revision = "netgear_001"
down_revision = None


def upgrade() -> None:
    """Create the first relational discovery schema."""
    op.create_table(
        "netgear_routers",
        sa.Column("id", sa.String(length=80), nullable=False),
        sa.Column("manufacturer", sa.String(length=100), nullable=False),
        sa.Column("model", sa.String(length=100), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_table(
        "netgear_discovery_runs",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("router_id", sa.String(length=80), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("firmware", sa.String(length=100), nullable=False),
        sa.Column("imported_at", sa.DateTime(), nullable=False),
        sa.Column("digest", sa.String(length=64), nullable=False),
        sa.Column("manifest", sa.Text(), nullable=False),
        sa.ForeignKeyConstraint(["router_id"], ["netgear_routers.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("router_id", "revision"),
    )
    op.create_table(
        "netgear_discovered_endpoints",
        sa.Column("run_id", sa.Integer(), nullable=False),
        sa.Column("position", sa.Integer(), nullable=False),
        sa.Column("service", sa.String(length=100), nullable=False),
        sa.Column("action", sa.String(length=100), nullable=False),
        sa.Column("method", sa.String(length=8), nullable=False),
        sa.Column("path", sa.Text(), nullable=False),
        sa.Column("verified", sa.Boolean(), nullable=False),
        sa.ForeignKeyConstraint(["run_id"], ["netgear_discovery_runs.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("run_id", "position"),
        sa.UniqueConstraint("run_id", "service", "action"),
    )
    op.create_table(
        "netgear_discovered_pages",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("run_id", sa.Integer(), nullable=False),
        sa.Column("position", sa.Integer(), nullable=False),
        sa.Column("source", sa.String(length=32), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("definition", sa.Text(), nullable=False),
        sa.ForeignKeyConstraint(["run_id"], ["netgear_discovery_runs.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("run_id", "source", "position"),
    )
    op.create_table(
        "netgear_discovered_controls",
        sa.Column("section", sa.Text(), nullable=True),
        sa.Column("page_id", sa.Integer(), nullable=False),
        sa.Column("position", sa.Integer(), nullable=False),
        sa.Column("label", sa.Text(), nullable=False),
        sa.Column("kind", sa.String(length=32), nullable=False),
        sa.ForeignKeyConstraint(["page_id"], ["netgear_discovered_pages.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("page_id", "position"),
    )
    op.create_table(
        "netgear_discovered_fields",
        sa.Column("section", sa.Text(), nullable=True),
        sa.Column("key", sa.Text(), nullable=True),
        sa.Column("sensitive", sa.Boolean(), nullable=True),
        sa.Column("page_id", sa.Integer(), nullable=False),
        sa.Column("position", sa.Integer(), nullable=False),
        sa.Column("label", sa.Text(), nullable=False),
        sa.Column("kind", sa.String(length=32), nullable=False),
        sa.ForeignKeyConstraint(["page_id"], ["netgear_discovered_pages.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("page_id", "position"),
    )
    op.create_table(
        "netgear_discovery_evidence",
        sa.Column("page_id", sa.Integer(), nullable=False),
        sa.Column("position", sa.Integer(), nullable=False),
        sa.Column("kind", sa.String(length=32), nullable=False),
        sa.Column("reference", sa.Text(), nullable=False),
        sa.ForeignKeyConstraint(["page_id"], ["netgear_discovered_pages.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("page_id", "position"),
    )


def downgrade() -> None:
    """Remove only the Netgear discovery tables."""
    op.drop_table("netgear_discovery_evidence")
    op.drop_table("netgear_discovered_fields")
    op.drop_table("netgear_discovered_controls")
    op.drop_table("netgear_discovered_pages")
    op.drop_table("netgear_discovered_endpoints")
    op.drop_table("netgear_discovery_runs")
    op.drop_table("netgear_routers")
