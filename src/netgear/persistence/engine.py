"""Optional database settings, engine lifecycle and packaged Alembic migrations."""

import os
from contextlib import suppress
from pathlib import Path
from typing import Final

from alembic import command
from alembic.config import Config
from alembic.migration import MigrationContext
from alembic.script import ScriptDirectory
from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import Connection, Engine, create_engine, event, inspect
from sqlalchemy.engine import URL, make_url
from sqlalchemy.engine.interfaces import DBAPIConnection
from sqlalchemy.exc import ArgumentError
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine
from sqlalchemy.pool import ConnectionPoolEntry

from .._model import Record

__all__ = ["DatabaseConfig", "DatabaseStatus", "async_engine", "status", "sync_engine", "upgrade"]

_MIGRATIONS: Final = Path(__file__).with_name("migrations")


class DatabaseConfig(BaseSettings):
    """Application settings independent of router credentials and working-directory dotenv files."""

    model_config = SettingsConfigDict(
        env_prefix="NETGEAR_DB_", hide_input_in_errors=True, extra="forbid", validate_default=True
    )
    url: SecretStr = Field(
        default=SecretStr("sqlite:///netgear.db"), repr=False, exclude=True, description="SQLAlchemy database URL."
    )
    echo: bool = Field(default=False, description="Log SQL statements with bound parameters hidden.")

    @field_validator("url")
    @classmethod
    def _url(cls, value: SecretStr) -> SecretStr:
        try:
            make_url(value.get_secret_value())
        except (ArgumentError, ValueError):
            raise ValueError("Invalid database URL.") from None
        return value

    def connection_url(self, *, asynchronous: bool = False) -> URL:
        """Choose the matching SQLite driver and preserve explicit non-SQLite drivers."""
        url = make_url(self.url.get_secret_value())
        if url.drivername in ("sqlite", "sqlite+pysqlite", "sqlite+aiosqlite"):
            return url.set(drivername="sqlite+aiosqlite" if asynchronous else "sqlite+pysqlite")
        return url


class DatabaseStatus(Record):
    """Public connection metadata without hosts, credentials or paths."""

    backend: str = Field(description="Connected SQLAlchemy backend.")
    current: str | None = Field(description="Installed Netgear migration or null before initialization.")
    head: str = Field(description="Packaged Netgear schema revision.")


def _foreign_keys(connection: DBAPIConnection, record: ConnectionPoolEntry) -> None:
    """Enable enforcement for every SQLite connection before the first transaction."""
    cursor = connection.cursor()
    try:
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute("PRAGMA foreign_keys")
        if cursor.fetchone() != (1,):
            raise RuntimeError("SQLite foreign keys unavailable.")
    finally:
        cursor.close()


def _configure(engine: Engine) -> None:
    if engine.dialect.name == "sqlite":
        event.listen(engine, "connect", _foreign_keys)


def _prepare(url: URL) -> URL:
    """Create new regular SQLite files with owner-only access, retaining existing permissions."""
    if (
        url.get_backend_name() == "sqlite"
        and url.database
        and url.database != ":memory:"
        and not url.database.startswith("file:")
    ):
        path = Path(url.database)
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with suppress(FileExistsError):
            os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    return url


def sync_engine(config: DatabaseConfig) -> Engine:
    """Create a blocking engine owned by the caller."""
    engine = create_engine(_prepare(config.connection_url()), echo=config.echo, hide_parameters=True)
    _configure(engine)
    return engine


def async_engine(config: DatabaseConfig) -> AsyncEngine:
    """Create an asynchronous engine owned by the caller."""
    engine = create_async_engine(
        _prepare(config.connection_url(asynchronous=True)), echo=config.echo, hide_parameters=True
    )
    _configure(engine.sync_engine)
    return engine


def _config() -> Config:
    config = Config()
    config.set_main_option("script_location", str(_MIGRATIONS).replace("%", "%%"))
    return config


def upgrade(connection: Connection) -> None:
    """Apply the packaged revisions on the supplied connection, including in-memory databases."""
    if status(connection).current is None:
        tables = set(inspect(connection).get_table_names())
        if any(name.startswith("netgear_") and name != "netgear_alembic_version" for name in tables):
            raise ValueError("Existing unversioned Netgear tables require review.")
    config = _config()
    config.attributes["connection"] = connection
    command.upgrade(config, "head")


def status(connection: Connection) -> DatabaseStatus:
    """Inspect migration state without creating tables."""
    current = MigrationContext.configure(
        connection, opts={"version_table": "netgear_alembic_version"}
    ).get_current_revision()
    head = ScriptDirectory.from_config(_config()).get_current_head()
    if head is None:
        raise RuntimeError("No packaged migration.")
    return DatabaseStatus(backend=connection.dialect.name, current=current, head=head)
