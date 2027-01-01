# Discovery catalog database

The optional `database` extra installs SQLAlchemy 2, Alembic, aiosqlite and
Pydantic Settings. Router reads, the HTTP and MCP servers, and file reports
can run without the extra. Database commands consume reviewed local evidence.
They never contact a router.

## Start with saved evidence

Run from the checkout. Use a separate alias for each physical router. The
default alias is `netgear`. An alias is independent of the LAN IP and must
contain 1–80 ASCII letters, digits, underscores, dots or hyphens.

```sh
uv sync --locked --extra database
uv run netgear db init
uv run netgear db status
uv run netgear catalog import research/catalog.json --router netgear
uv run netgear db info
uv run netgear catalog history
uv run netgear catalog pages
uv run netgear catalog controls --db --page basic.wireless
uv run netgear catalog fields --page basic.internet
uv run netgear catalog evidence --page basic.internet
uv run netgear catalog endpoints
uv run netgear catalog export --revision 1 > research/revision-1.json
```

`db init` and `db upgrade` apply packaged Alembic migrations to the current
head. Back up existing databases before upgrades. Status and info inspect the
schema without applying migrations. Opening a SQLite URL can create an empty
file. A missing revision selects the latest revision for that alias.

`catalog update --db` rebuilds the existing local reports from saved inputs
and then imports their JSON. The files remain available if the database
transaction fails. Plain `catalog update` and `catalog controls` retain their
file-only behavior. Select the database controls with `--db`, `--router`,
`--revision`, or `--page`. Page filters match the exact source name.

## Storage and evidence

The default URL is `sqlite:///netgear.db`, relative to the working directory.
Set the process variable `NETGEAR_DB_URL` for another target. The SDK accepts
`NETGEAR_DB_ECHO` for SQL diagnostics with hidden parameters. The CLI always
disables SQL echo to keep JSON output clean. New regular SQLite files are
created with owner-only permissions on POSIX. Existing permissions are preserved.

Import accepts the full Netgear `Catalog` JSON schema. Use sanitized metadata
only. Never import raw HTML, HAR, settings dumps or credentials. Arbitrary text
inside an accepted label or note is retained verbatim. Catalog validation
cannot establish the provenance of user-supplied text or independently verify
a claimed operation.

Each revision stores the catalog manifest and ordered page definitions with
relational indexes for controls, fields, evidence and SOAP operations. Page
rows represent observations, so different sources can describe the same
physical screen. A manual control is evidence of documentation. Only SOAP
entries marked verified were reported successful by the source catalog.
Unavailable actions remain distinct. The database grants no permission to
call an endpoint.

An identical consecutive import reuses the current revision. A change adds
a complete revision, including unchanged observations. Revision numbers are
local to an alias. Serialize writes per alias. The uniqueness constraint
prevents concurrent writers from silently overwriting one another. Retry a
conflicting import in a new transaction. Export checks the reconstructed
document against its digest before emitting JSON.

## Application integration

Read and validate evidence before starting the database transaction. The
application owns the engine, sessions, commit and rollback. Use one session
per unit of work. Stored timestamps are UTC and returned with an explicit
offset. Both session types use the same repository and mapped classes.

```python
from pathlib import Path
from sqlalchemy.orm import Session
from netgear.catalog import Catalog
from netgear.persistence import CatalogRepository, DatabaseConfig, sync_engine, upgrade

catalog = Catalog.model_validate_json(Path("research/catalog.json").read_bytes())
engine = sync_engine(DatabaseConfig())
try:
    with engine.begin() as connection:
        upgrade(connection)
    with Session(engine) as session, session.begin():
        revision = CatalogRepository(session).import_catalog("netgear", catalog)
finally:
    engine.dispose()
```

In an async application, use SQLAlchemy's async connection and session bridge.
Only the database work belongs inside the callback.

```python
from sqlalchemy.ext.asyncio import AsyncSession
from netgear.persistence import CatalogRepository, DatabaseConfig, Revision, async_engine, upgrade


async def history() -> list[Revision]:
    engine = async_engine(DatabaseConfig())
    try:
        async with engine.begin() as connection:
            await connection.run_sync(upgrade)
        async with AsyncSession(engine) as session, session.begin():
            return await session.run_sync(lambda s: CatalogRepository(s).revisions("netgear"))
    finally:
        await engine.dispose()
```

## Portability

Both SQLite URL forms select the appropriate sync or async driver. An
in-memory database lives on its engine and cannot span CLI invocations.
For PostgreSQL, install both `database` and `postgres` extras and use a
`postgresql+psycopg://` URL. PostgreSQL DDL compilation is tested. Live
PostgreSQL migrations, locking and data transfer still need qualification.
Changing a URL does not copy data.

Netgear owns `netgear_*` tables and `netgear_alembic_version`. The Arris
project uses separate tables, migrations and catalog JSON. If sharing a new
SQLite database, initialize it with `arris db init` first, then run
`netgear db init` with both projects pointed at the same absolute file.
Arris guards against adopting nonempty, unversioned databases. Keep the
legacy Arris history archive separate. There is no shared router registry
or migration of legacy history in this milestone.
