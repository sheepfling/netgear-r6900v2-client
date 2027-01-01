"""Offline boundary, migration and repository contracts for discovery storage."""

import asyncio
import json
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from pydantic import SecretStr, ValidationError
from sqlalchemy import delete, func, select
from sqlalchemy.dialects import postgresql
from sqlalchemy.exc import IntegrityError, StatementError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session
from sqlalchemy.schema import CreateTable
from typer.testing import CliRunner

from netgear.catalog import Catalog, update
from netgear.cli import app
from netgear.persistence import CatalogRepository, DatabaseConfig, async_engine, status, sync_engine, upgrade
from netgear.persistence import models as db


@pytest.fixture
def catalog(tmp_path: Path) -> Catalog:
    docs = Path(__file__).resolve().parents[1] / "docs"
    (tmp_path / "navigation.json").write_bytes((docs / "navigation-review.json").read_bytes())
    (tmp_path / "endpoints.json").write_bytes((docs / "verified-soap.json").read_bytes())
    return update(tmp_path, docs)


@pytest.fixture
def config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> DatabaseConfig:
    monkeypatch.setenv("NETGEAR_DB_URL", f"sqlite:///{tmp_path}/catalog.db")
    monkeypatch.delenv("NETGEAR_DB_ECHO", raising=False)
    return DatabaseConfig()


def test_revisions_and_foreign_keys(config: DatabaseConfig, catalog: Catalog) -> None:
    engine = sync_engine(config)
    try:
        with engine.begin() as conn:
            assert status(conn).current is None
            upgrade(conn)
            upgrade(conn)
            assert status(conn).current == status(conn).head
            assert not compare_metadata(
                MigrationContext.configure(conn, opts={"version_table": "netgear_alembic_version"}), db.Base.metadata
            )
        with Session(engine) as session, session.begin():
            repo = CatalogRepository(session)
            first = repo.import_catalog("main", catalog)
            assert repo.import_catalog("main", catalog) == first
            changed = catalog.model_copy(update={"wireless": None})
            assert repo.import_catalog("main", changed).revision == 2
            assert repo.import_catalog("other", catalog).revision == 1
            assert repo.export_catalog("main") == changed
            assert repo.export_catalog("main", 1) == catalog
            assert repo.export_catalog("other") == catalog
            assert [r.revision for r in repo.revisions("main")] == [1, 2]
            assert not repo.revisions("missing")
            assert first.imported_at.tzinfo is UTC
            assert repo.pages("main", page="basic.internet")
            assert repo.controls("main", page="basic.internet")
            assert repo.fields("main", page="basic.internet")
            assert repo.evidence("main", page="basic.internet")
            endpoints = repo.endpoints("main")
            assert len(endpoints) == len(catalog.verified_soap) + len(catalog.unavailable_soap) > 0
            assert sum(row.verified for row in endpoints) == len(catalog.verified_soap)
            with pytest.raises(ValueError):
                repo.export_catalog("main", 99)
            with pytest.raises(ValueError):
                repo.import_catalog("main", catalog.model_copy(update={"verified_soap": ("unknown",)}))
            session.execute(delete(db.Router).where(db.Router.id == "main"))
            assert not repo.revisions("main")
            assert repo.export_catalog("other") == catalog
        with pytest.raises(IntegrityError), Session(engine) as session, session.begin():
            session.add(db.Control(page_id=-1, position=1, label="invalid", kind="radio"))
        with pytest.raises(ValueError, match="fingerprint"), Session(engine) as session, session.begin():
            session.execute(delete(db.Endpoint))
            CatalogRepository(session).export_catalog("other")
        with Session(engine) as session:
            assert CatalogRepository(session).export_catalog("other") == catalog
    finally:
        engine.dispose()


def test_timestamp_and_rollback(catalog: Catalog) -> None:
    engine = sync_engine(DatabaseConfig(url=SecretStr("sqlite:///:memory:")))
    try:
        with engine.begin() as connection:
            upgrade(connection)
        with pytest.raises(RuntimeError), Session(engine) as session, session.begin():
            CatalogRepository(session).import_catalog("main", catalog)
            raise RuntimeError("cancel")
        with Session(engine) as session, session.begin():
            assert session.scalar(select(func.count()).select_from(db.Page)) == 0
            CatalogRepository(session).import_catalog("main", catalog)
            run = session.scalars(select(db.Run)).one()
            run.imported_at = datetime(2026, 1, 2, 3, tzinfo=timezone(timedelta(hours=5)))
        with pytest.raises(StatementError), Session(engine) as session, session.begin():
            run = session.scalars(select(db.Run)).one()
            assert run.imported_at == datetime(2026, 1, 1, 22, tzinfo=UTC)
            run.imported_at = datetime(2026, 1, 1)
    finally:
        engine.dispose()


def test_async_session_shares_schema(config: DatabaseConfig, catalog: Catalog) -> None:
    async def write() -> None:
        engine = async_engine(config)
        try:
            async with engine.begin() as conn:
                await conn.run_sync(upgrade)
                assert (await conn.exec_driver_sql("PRAGMA foreign_keys")).scalar_one() == 1
            async with AsyncSession(engine) as session, session.begin():
                await session.run_sync(lambda s: CatalogRepository(s).import_catalog("main", catalog))
        finally:
            await engine.dispose()

    asyncio.run(write())
    engine = sync_engine(config)
    try:
        with Session(engine) as session:
            assert CatalogRepository(session).export_catalog("main") == catalog
    finally:
        engine.dispose()


def test_database_commands(
    config: DatabaseConfig, catalog: Catalog, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = CliRunner()

    def invoke(*args: str) -> str:
        result = runner.invoke(app, list(args))
        assert result.exit_code == 0, result.output
        return result.stdout

    assert json.loads(invoke("db", "status"))["current"] is None
    invoke("db", "init")
    invoke("db", "upgrade")
    source = tmp_path / "catalog.json"
    assert json.loads(invoke("catalog", "import", str(source)))["revision"] == 1
    assert json.loads(invoke("db", "info"))["routers"] == 1
    assert json.loads(invoke("catalog", "update", "--output", str(tmp_path), "--db"))["revision"] == 1
    assert Catalog.model_validate_json(invoke("catalog", "export", "--revision", "1")) == catalog
    for operation in ("pages", "controls", "fields", "endpoints", "history", "evidence"):
        assert json.loads(invoke("catalog", operation, "--router", "netgear"))
    assert "controls" in invoke("catalog", "controls", "--output", str(tmp_path)).lower()
    source.write_text('{"password":"private-canary"}')
    bad = runner.invoke(app, ["catalog", "import", str(source)])
    assert bad.exit_code != 0 and "private-canary" not in bad.output
    assert json.loads(invoke("db", "info"))["revisions"] == 1
    monkeypatch.setenv("NETGEAR_DB_URL", "private-canary")
    with pytest.raises(ValidationError) as error:
        DatabaseConfig()
    assert "private-canary" not in str(error.value)
    bad = runner.invoke(app, ["db", "info"])
    assert bad.exit_code != 0 and "private-canary" not in bad.output
    postgres = DatabaseConfig(url=SecretStr("postgresql+psycopg://user:private-canary@localhost/db"))
    assert postgres.connection_url(asynchronous=True).drivername == "postgresql+psycopg"
    assert "private-canary" not in repr(postgres) + postgres.model_dump_json()


def test_postgres_ddl_compiles() -> None:
    dialect = postgresql.dialect()
    for table in db.Base.metadata.sorted_tables:
        assert table.name in str(CreateTable(table).compile(dialect=dialect))


def test_existing_tables_survive_initialization(config: DatabaseConfig) -> None:
    engine = sync_engine(config)
    try:
        with engine.begin() as connection:
            connection.exec_driver_sql("CREATE TABLE alembic_version (version_num VARCHAR(32) PRIMARY KEY)")
            connection.exec_driver_sql("INSERT INTO alembic_version VALUES ('other_project')")
            upgrade(connection)
            assert connection.exec_driver_sql("SELECT version_num FROM alembic_version").scalar_one() == "other_project"
            assert status(connection).current == "netgear_001"
    finally:
        engine.dispose()
