"""Offline database command implementation, loaded only for database operations."""

import json
from collections.abc import Sequence
from pathlib import Path

from alembic.util.exc import CommandError
from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from .._model import Record
from ..catalog import Catalog
from . import models
from .engine import DatabaseConfig, status, sync_engine, upgrade
from .store import CatalogRepository

__all__ = ["execute"]


def _rows(records: Sequence[Record]) -> str:
    return json.dumps([row.model_dump(mode="json") for row in records], indent=2)


def _query(repo: CatalogRepository, action: str, router: str, revision: int | None, page: str | None) -> str:
    if action == "export":
        return repo.export_catalog(router, revision).model_dump_json(indent=2)
    if action == "history":
        return _rows(repo.revisions(router))
    if action == "endpoints":
        return _rows(repo.endpoints(router, revision))
    if action == "pages":
        return _rows(repo.pages(router, revision, page=page))
    if action == "controls":
        return _rows(repo.controls(router, revision, page=page))
    if action == "fields":
        return _rows(repo.fields(router, revision, page=page))
    if action == "evidence":
        return _rows(repo.evidence(router, revision, page=page))
    raise ValueError("Unknown catalog query.")


def execute(
    action: str,
    *,
    source: Path | None = None,
    router: str = "netgear",
    revision: int | None = None,
    page: str | None = None,
) -> str:
    """Return JSON only after successful commit. Never return database errors or credentials."""
    try:
        incoming = (
            Catalog.model_validate_json(source.read_bytes()) if source is not None and action == "import" else None
        )
        engine = sync_engine(DatabaseConfig(echo=False))
        try:
            if action in ("init", "upgrade", "status", "info"):
                with engine.begin() as conn:
                    if action in ("init", "upgrade"):
                        upgrade(conn)
                    state = status(conn)
                    result = state.model_dump()
                    if action == "info" and state.current == state.head:
                        result["routers"] = conn.scalar(select(func.count()).select_from(models.Router))
                        result["revisions"] = conn.scalar(select(func.count()).select_from(models.Run))
                    return json.dumps(result)
            with Session(engine) as session, session.begin():
                state = status(session.connection())
                if state.current != state.head:
                    raise ValueError("Schema requires migration.")
                repo = CatalogRepository(session)
                if incoming is not None:
                    return repo.import_catalog(router, incoming).model_dump_json()
                return _query(repo, action, router, revision, page)
        finally:
            engine.dispose()
    except (OSError, ValueError, LookupError, SQLAlchemyError, CommandError, ImportError, RuntimeError):
        raise ValueError(
            "Catalog operation failed. Check the input, router alias, database driver and db status."
        ) from None
