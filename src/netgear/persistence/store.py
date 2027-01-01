"""Transactional discovery imports with a lossless, validated JSON boundary."""

from datetime import UTC, datetime
from hashlib import sha256
from typing import Annotated, Final

from pydantic import Field, TypeAdapter
from sqlalchemy import select
from sqlalchemy.orm import Session

from .._model import Record
from ..catalog import Catalog, ManualEntry, MonitoringView, SeedView
from ..controls import WirelessReview
from ..navigation import Capture
from ..soap import PATH, Action
from . import models as db

__all__ = ["CatalogRepository", "ControlInfo", "EndpointInfo", "EvidenceInfo", "FieldInfo", "PageInfo", "Revision"]

type _Alias = Annotated[str, Field(pattern=r"^[a-zA-Z0-9_.-]{1,80}$")]
_ALIAS: Final[TypeAdapter[_Alias]] = TypeAdapter(_Alias)


class Revision(Record):
    """Immutable revision scoped to one router alias."""

    router_id: _Alias = Field(description="Local router alias.")
    revision: int = Field(ge=1, description="One-based import revision.")
    firmware: str = Field(description="Full firmware build at import.")
    imported_at: datetime = Field(description="UTC time of the first import of this version.")


class PageInfo(Record):
    """One page observation with its evidence source."""

    page: str = Field(description="Source identifier or reviewed page title.")
    source: str = Field(description="Origin of this observation.")


class ControlInfo(PageInfo):
    """One observed widget or documented action."""

    position: int = Field(description="Zero-based position within this observation.")
    label: str = Field(description="Control label without the current value.")
    kind: str = Field(description="Widget type or action classification.")
    section: str | None = Field(description="Display section when available.")


class FieldInfo(ControlInfo):
    """Field metadata without current values."""

    key: str | None = Field(description="Source field identifier when available.")
    sensitive: bool | None = Field(description="Declared sensitivity or null if unclassified.")


class EvidenceInfo(PageInfo):
    """Provenance for one display."""

    kind: str = Field(description="Evidence category.")
    reference: str = Field(description="Source identifier, page number, or observation date.")


class EndpointInfo(Record):
    """SOAP observations, including unavailable reads."""

    service: str = Field(description="Versioned SOAP service.")
    action: str = Field(description="Reviewed SOAP operation.")
    method: str = Field(description="HTTP verb.")
    path: str = Field(description="Relative SOAP path.")
    verified: bool = Field(description="Whether this catalog reports the call as verified.")


def _digest(catalog: Catalog) -> str:
    return sha256(catalog.model_dump_json().encode()).hexdigest()


def _snapshot(catalog: Catalog) -> Catalog:
    """Retain shared metadata while detaching independently ordered definitions."""
    return catalog.model_copy(
        update={
            "seed": catalog.seed.model_copy(update={"views": ()}),
            "manual": (),
            "wireless": None,
            "verified_soap": (),
            "unavailable_soap": (),
        }
    )


def _validate(catalog: Catalog) -> None:
    seed = catalog.seed
    if (catalog.observed.model, catalog.observed.firmware) != (seed.model, seed.firmware):
        raise ValueError("Menu and seed firmware do not match.")
    if len({v.id for v in seed.views}) != len(seed.views):
        raise ValueError("Duplicate page ID.")
    operations = (*catalog.verified_soap, *catalog.unavailable_soap)
    reviewed = {f"{service}:1 / {action}" for service, action in (item.value for item in Action)}
    if len(set(operations)) != len(operations) or not reviewed.issuperset(operations):
        raise ValueError("Duplicate, conflicting or unrecognized SOAP observation.")


class CatalogRepository:
    """Use in Session.begin or AsyncSession.run_sync. The caller owns the transaction."""

    def __init__(self, session: Session) -> None:
        """Bind a session for offline operations."""
        self._session = session

    def _find(self, router_id: str, revision: int | None = None) -> db.Run | None:
        stmt = select(db.Run).where(db.Run.router_id == _ALIAS.validate_python(router_id))
        if revision is not None:
            stmt = stmt.where(db.Run.revision == revision)
        return self._session.scalar(stmt.order_by(db.Run.revision.desc()).limit(1))

    def _run(self, router_id: str, revision: int | None) -> db.Run:
        run = self._find(router_id, revision)
        if run is None:
            raise ValueError("Unknown catalog revision.")
        return run

    def revisions(self, router_id: str) -> list[Revision]:
        """Return versions oldest first, or an empty list for an unknown alias."""
        rows = self._session.scalars(
            select(db.Run).where(db.Run.router_id == _ALIAS.validate_python(router_id)).order_by(db.Run.revision)
        )
        return [Revision.model_validate(row, from_attributes=True) for row in rows]

    def import_catalog(self, router_id: str, catalog: Catalog) -> Revision:
        """Append one atomic revision, returning the existing revision for an unchanged import."""
        _validate(catalog)
        latest = self._find(router_id)
        digest = _digest(catalog)
        if latest and latest.digest == digest:
            return Revision.model_validate(latest, from_attributes=True)
        router = self._session.get(db.Router, router_id)
        if router is None:
            self._session.add(db.Router(id=router_id, manufacturer="NETGEAR", model=catalog.seed.model))
            self._session.flush()
        elif router.model != catalog.seed.model or router.manufacturer != "NETGEAR":
            raise ValueError("Router alias already bound to another model.")
        run = db.Run(
            router_id=router_id,
            revision=latest.revision + 1 if latest else 1,
            firmware=catalog.seed.firmware,
            imported_at=datetime.now(UTC),
            digest=digest,
            manifest=_snapshot(catalog).model_dump_json(),
        )
        self._session.add(run)
        self._session.flush()
        for i, label in enumerate((*catalog.verified_soap, *catalog.unavailable_soap)):
            service, action = label.split(" / ")
            self._session.add(
                db.Endpoint(
                    run_id=run.id,
                    position=i,
                    service=service,
                    action=action,
                    method="POST",
                    path=PATH,
                    verified=i < len(catalog.verified_soap),
                )
            )
        self._index(run.id, catalog)
        self._session.flush()
        return Revision.model_validate(run, from_attributes=True)

    def _page(self, run_id: int, position: int, source: str, name: str, record: Record) -> int:
        page = db.Page(run_id=run_id, position=position, source=source, name=name, definition=record.model_dump_json())
        self._session.add(page)
        self._session.flush([page])
        return page.id

    def _index(self, run_id: int, catalog: Catalog) -> None:
        """Index claims separately so a manual label cannot become a verified observation."""
        add = self._session.add
        for i, view in enumerate(catalog.seed.views):
            page = self._page(run_id, i, "seed", view.id, view)
            for pos, ref in enumerate(view.source_ids or (catalog.seed.source_sha256,)):
                add(db.Evidence(page_id=page, position=pos, kind=view.evidence, reference=ref))
            index = 0
            for section in view.sections:
                for field in section.fields:
                    add(
                        db.Field(
                            page_id=page,
                            position=index,
                            label=field.label,
                            key=field.key,
                            section=section.id,
                            kind=field.kind,
                            sensitive=field.sensitive,
                        )
                    )
                    index += 1
            for pos, action in enumerate(view.actions):
                add(db.Control(page_id=page, position=pos, label=action.label, kind=action.effect))
        for i, entry in enumerate(catalog.manual):
            page = self._page(run_id, i, "manual", entry.view, entry)
            for pos, number in enumerate(entry.pages):
                add(db.Evidence(page_id=page, position=pos, kind="printed_page", reference=str(number)))
            index = 0
            for kind, labels in (
                ("radio", entry.radio),
                ("checkbox", entry.checkbox),
                ("select", entry.select),
                ("entry", entry.entry),
                ("button", entry.button),
            ):
                for label in labels:
                    add(db.Control(page_id=page, position=index, label=label, kind=kind))
                    index += 1
        if wireless := catalog.wireless:
            page = self._page(run_id, 0, "wireless", "Advanced Setup / Advanced Wireless Settings", wireless)
            add(db.Evidence(page_id=page, position=0, kind="capture", reference=wireless.captured_at.isoformat()))
            for pos, widget in enumerate(wireless.controls):
                add(
                    db.Control(page_id=page, position=pos, label=widget.label, kind=widget.kind, section=widget.section)
                )
        if monitoring := catalog.monitoring:
            for i, display in enumerate(monitoring.displays):
                page = self._page(run_id, i, "monitoring", display.view, display)
                add(db.Evidence(page_id=page, position=0, kind="review", reference=monitoring.observed_utc.isoformat()))
                for pos, label in enumerate(display.controls):
                    add(db.Control(page_id=page, position=pos, label=label, kind="reviewed"))
                for pos, label in enumerate(display.fields):
                    add(db.Field(page_id=page, position=pos, label=label, kind="reviewed"))
        capture = catalog.captured
        page = self._page(run_id, 0, "navigation", "basic.home", capture)
        add(db.Evidence(page_id=page, position=0, kind="capture", reference=capture.captured_at.isoformat()))
        for pos, item in enumerate(capture.widgets or ()):
            add(db.Control(page_id=page, position=pos, label=item.kind, kind=item.kind))

    def export_catalog(self, router_id: str, revision: int | None = None) -> Catalog:
        """Reconstruct the selected version and reject incomplete or changed source definitions."""
        run = self._run(router_id, revision)
        base = Catalog.model_validate_json(run.manifest)
        views: list[SeedView] = []
        manual: list[ManualEntry] = []
        wireless = None
        capture = None
        displays: list[MonitoringView] = []
        for page in self._session.scalars(
            select(db.Page).where(db.Page.run_id == run.id).order_by(db.Page.source, db.Page.position)
        ):
            if page.source == "seed":
                views.append(SeedView.model_validate_json(page.definition))
            elif page.source == "manual":
                manual.append(ManualEntry.model_validate_json(page.definition))
            elif page.source == "wireless":
                wireless = WirelessReview.model_validate_json(page.definition)
            elif page.source == "navigation":
                capture = Capture.model_validate_json(page.definition)
            elif page.source == "monitoring":
                displays.append(MonitoringView.model_validate_json(page.definition))
            else:
                raise ValueError("Unknown catalog observation.")
        if capture != base.captured or tuple(displays) != (base.monitoring.displays if base.monitoring else ()):
            raise ValueError("Stored page observations do not match the revision.")
        endpoints = self.endpoints(router_id, run.revision)
        catalog = base.model_copy(
            update={
                "seed": base.seed.model_copy(update={"views": tuple(views)}),
                "manual": tuple(manual),
                "wireless": wireless,
                "verified_soap": tuple(f"{e.service} / {e.action}" for e in endpoints if e.verified),
                "unavailable_soap": tuple(f"{e.service} / {e.action}" for e in endpoints if not e.verified),
            }
        )
        if _digest(catalog) != run.digest:
            raise ValueError("Stored catalog does not match its fingerprint.")
        return Catalog.model_validate_json(catalog.model_dump_json())

    def endpoints(self, router_id: str, revision: int | None = None) -> list[EndpointInfo]:
        """Return verified actions followed by unavailable actions in source order."""
        run = self._run(router_id, revision)
        rows = self._session.scalars(
            select(db.Endpoint).where(db.Endpoint.run_id == run.id).order_by(db.Endpoint.position)
        )
        return [EndpointInfo.model_validate(row, from_attributes=True) for row in rows]

    def pages(self, router_id: str, revision: int | None = None, *, page: str | None = None) -> list[PageInfo]:
        """Return observations grouped by source in original order, retaining repeated displays."""
        run = self._run(router_id, revision)
        query = select(db.Page).where(db.Page.run_id == run.id)
        if page is not None:
            query = query.where(db.Page.name == page)
        rows = self._session.scalars(query.order_by(db.Page.source, db.Page.position))
        return [PageInfo(page=p.name, source=p.source) for p in rows]

    def controls(self, router_id: str, revision: int | None = None, *, page: str | None = None) -> list[ControlInfo]:
        """Return all occurrences in source and page order, preserving repeated labels."""
        run = self._run(router_id, revision)
        query = select(db.Page, db.Control).join(db.Control).where(db.Page.run_id == run.id)
        if page is not None:
            query = query.where(db.Page.name == page)
        rows = self._session.execute(query.order_by(db.Page.source, db.Page.position, db.Control.position))
        return [
            ControlInfo(
                page=p.name, source=p.source, position=c.position, label=c.label, kind=c.kind, section=c.section
            )
            for p, c in rows
        ]

    def fields(self, router_id: str, revision: int | None = None, *, page: str | None = None) -> list[FieldInfo]:
        """Return semantic fields in source and page order, without observed values."""
        run = self._run(router_id, revision)
        query = select(db.Page, db.Field).join(db.Field).where(db.Page.run_id == run.id)
        if page is not None:
            query = query.where(db.Page.name == page)
        rows = self._session.execute(query.order_by(db.Page.source, db.Page.position, db.Field.position))
        return [
            FieldInfo(
                page=p.name,
                source=p.source,
                position=f.position,
                label=f.label,
                kind=f.kind,
                section=f.section,
                key=f.key,
                sensitive=f.sensitive,
            )
            for p, f in rows
        ]

    def evidence(self, router_id: str, revision: int | None = None, *, page: str | None = None) -> list[EvidenceInfo]:
        """Return provenance references grouped by source and page in original order."""
        run = self._run(router_id, revision)
        query = select(db.Page, db.Evidence).join(db.Evidence).where(db.Page.run_id == run.id)
        if page is not None:
            query = query.where(db.Page.name == page)
        rows = self._session.execute(query.order_by(db.Page.source, db.Page.position, db.Evidence.position))
        return [EvidenceInfo(page=p.name, source=p.source, kind=e.kind, reference=e.reference) for p, e in rows]
