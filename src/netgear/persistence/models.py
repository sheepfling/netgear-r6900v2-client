"""Relational discovery snapshots shared by both SQLAlchemy session types."""

from datetime import UTC, datetime

from sqlalchemy import DateTime, ForeignKey, String, Text, TypeDecorator, UniqueConstraint
from sqlalchemy.engine import Dialect
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

__all__ = ["Base", "Control", "Endpoint", "Evidence", "Field", "Page", "Router", "Run", "UtcTimestamp"]


class UtcTimestamp(TypeDecorator[datetime]):
    """Store naive UTC on every dialect and return aware UTC values."""

    impl = DateTime
    cache_ok = True

    def process_bind_param(self, value: datetime | None, dialect: Dialect) -> datetime | None:
        """Require an explicit offset and normalize it before storage."""
        if value is None:
            return None
        if value.utcoffset() is None:
            raise ValueError("Timestamp needs a UTC offset.")
        return value.astimezone(UTC).replace(tzinfo=None)

    def process_result_value(self, value: datetime | None, dialect: Dialect) -> datetime | None:
        """Restore UTC awareness without consulting the process time zone."""
        return value.replace(tzinfo=UTC) if value is not None else None


class Base(DeclarativeBase):
    """Netgear-owned tables only."""


class Router(Base):
    """Stable operator alias independent of network addresses."""

    __tablename__ = "netgear_routers"
    id: Mapped[str] = mapped_column(String(80), primary_key=True)
    manufacturer: Mapped[str] = mapped_column(String(100))
    model: Mapped[str] = mapped_column(String(100))


class Run(Base):
    """One version of an imported catalog with its source fingerprint."""

    __tablename__ = "netgear_discovery_runs"
    __table_args__ = (UniqueConstraint("router_id", "revision"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    router_id: Mapped[str] = mapped_column(ForeignKey(Router.id, ondelete="CASCADE"))
    revision: Mapped[int]
    firmware: Mapped[str] = mapped_column(String(100))
    imported_at: Mapped[datetime] = mapped_column(UtcTimestamp())
    digest: Mapped[str] = mapped_column(String(64))
    manifest: Mapped[str] = mapped_column(Text)


class Page(Base):
    """One ordered page observation. Multiple evidence sources can describe the same display."""

    __tablename__ = "netgear_discovered_pages"
    __table_args__ = (UniqueConstraint("run_id", "source", "position"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    run_id: Mapped[int] = mapped_column(ForeignKey(Run.id, ondelete="CASCADE"))
    position: Mapped[int]
    source: Mapped[str] = mapped_column(String(32))
    name: Mapped[str] = mapped_column(String(255))
    definition: Mapped[str] = mapped_column(Text)


class _Occurrence:
    """One ordered occurrence, preserving repeated labels."""

    page_id: Mapped[int] = mapped_column(ForeignKey(Page.id, ondelete="CASCADE"), primary_key=True)
    position: Mapped[int] = mapped_column(primary_key=True)
    label: Mapped[str] = mapped_column(Text)
    kind: Mapped[str] = mapped_column(String(32))


class Control(_Occurrence, Base):
    """Widget or action, without a submitted value."""

    __tablename__ = "netgear_discovered_controls"
    section: Mapped[str | None] = mapped_column(Text)


class Field(_Occurrence, Base):
    """Semantic field, possibly with no known widget or sensitivity classification."""

    __tablename__ = "netgear_discovered_fields"
    section: Mapped[str | None] = mapped_column(Text)
    key: Mapped[str | None] = mapped_column(Text)
    sensitive: Mapped[bool | None]


class Evidence(Base):
    """Ordered page provenance, including source IDs and printed page numbers."""

    __tablename__ = "netgear_discovery_evidence"
    page_id: Mapped[int] = mapped_column(ForeignKey(Page.id, ondelete="CASCADE"), primary_key=True)
    position: Mapped[int] = mapped_column(primary_key=True)
    kind: Mapped[str] = mapped_column(String(32))
    reference: Mapped[str] = mapped_column(Text)


class Endpoint(Base):
    """Reviewed SOAP identity with an explicit evidence state."""

    __tablename__ = "netgear_discovered_endpoints"
    __table_args__ = (UniqueConstraint("run_id", "service", "action"),)
    run_id: Mapped[int] = mapped_column(ForeignKey(Run.id, ondelete="CASCADE"), primary_key=True)
    position: Mapped[int] = mapped_column(primary_key=True)
    service: Mapped[str] = mapped_column(String(100))
    action: Mapped[str] = mapped_column(String(100))
    method: Mapped[str] = mapped_column(String(8))
    path: Mapped[str] = mapped_column(Text)
    verified: Mapped[bool]
