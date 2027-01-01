"""Exercise offline parsing and evidence merging with synthetic input."""

import asyncio
from datetime import UTC, datetime
from pathlib import Path

import pytest
import respx

from netgear import RouterError, navigation
from netgear.catalog import Catalog, Seed, update
from netgear.home import HomeMenu, parse_home
from netgear.navigation import Capture, inspect_document, observe_navigation
from netgear.pages import Topic

_HTML = b"""<title>NETGEAR Router R6900v2</title><span>Home</span>
<span>Parental Controls</span><span>NETGEAR Downloader</span><span>private</span>
<form><input value="private"></form><iframe src="https://example.invalid/"></iframe>
<script>document.body.innerHTML = ""</script>"""


def test_offline_chromium() -> None:
    """The inert document retains controls and never exports field values."""
    result = asyncio.run(inspect_document(_HTML, parse_home(_HTML)))
    assert result.frames == result.forms == 1
    assert "private" not in result.model_dump_json()
    assert "example.invalid" not in result.model_dump_json()


def test_other_host(tmp_path: Path) -> None:
    """Reject all other hosts before calling HTTPX."""
    with respx.mock() as mock, pytest.raises(RouterError):
        asyncio.run(observe_navigation("10.0.0.2", "admin", "credential-sentinel-8123", tmp_path))
    assert len(mock.calls) == 0


def test_incremental(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Identical HTML reuses local analysis and forced refresh recomputes it."""
    calls: list[bytes] = []

    async def inspect(document: bytes, menu: HomeMenu) -> Capture:
        calls.append(document)
        return Capture(captured_at=datetime.now(UTC), menu=menu, forms=1, frames=1)

    monkeypatch.setattr(navigation, "inspect_document", inspect)
    with respx.mock() as mock:
        route = mock.get("https://10.0.0.1/").respond(200, content=_HTML)
        for refresh in (False, False, True):
            asyncio.run(observe_navigation("10.0.0.1", "admin", "credential-sentinel-8123", tmp_path, refresh=refresh))
        assert route.call_count == 3
    assert len(calls) == 2
    first = update(tmp_path)
    assert first.matched == ("basic.home",)
    assert first.inferred == {Topic.DOWNLOADER: "basic.downloader"}
    assert first.new_labels == (Topic.PARENTAL,)
    assert first.verified_soap == ()
    assert first == update(tmp_path)
    assert first == Catalog.model_validate_json((tmp_path / "catalog.json").read_bytes())
    for path in tmp_path.rglob("*.json"):
        data = path.read_text()
        assert "private" not in data and "credential-sentinel-8123" not in data


def test_control_inventory(tmp_path: Path) -> None:
    """Preserve source counts and prevent manual evidence from changing them."""
    event = Capture(captured_at=datetime.now(UTC), menu=parse_home(_HTML), frames=1, forms=1)
    (tmp_path / "navigation.json").write_text(event.model_dump_json())
    catalog = update(tmp_path)
    fields = [f for view in catalog.seed.views for s in view.sections for f in s.fields]
    assert len(fields) == 141
    assert sum(f.editable == "conditional" for f in fields) == 12
    assert sum(len(v.actions) for v in catalog.seed.views) == 36
    assert all(f.sensitive and not f.options_visible for f in fields if f.kind == "secret")
    assert len(catalog.manual) == 34
    report = (tmp_path / "controls.md").read_text()
    assert "## Manual review checklist" in report
    assert "## Outstanding inspection" in report


def test_header_is_opt_in_and_fresh(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Reuse home parsing without reusing firmware evidence or exporting private choices."""

    async def inspect(document: bytes, menu: HomeMenu) -> Capture:
        return Capture(captured_at=datetime.now(UTC), menu=menu, frames=2, forms=1)

    monkeypatch.setattr(navigation, "inspect_document", inspect)
    header = b"""<div>R6900v2 BASIC ADVANCED<br>V1.2.1.92_1.0.1</div>
    <select><option>English</option><option selected>private-choice</option></select>"""
    with respx.mock() as mock:
        mock.get("https://10.0.0.1/").respond(200, content=_HTML)
        route = mock.get("https://10.0.0.1/top.html").respond(200, content=header)
        args = ("10.0.0.1", "admin", "credential-sentinel-8123", tmp_path)
        first = asyncio.run(observe_navigation(*args, header=True))
        assert first.header and first.header.language_options == 2
        assert first.header.firmware == "V1.2.1.92_1.0.1"
        prior = (tmp_path / "navigation.json").read_bytes()
        assert b"private-choice" not in prior
        route.respond(200, content=header.replace(b"V1.2.1.92", b"V1.2.1.93"))
        with pytest.raises(RouterError):
            asyncio.run(observe_navigation(*args, header=True))
        assert (tmp_path / "navigation.json").read_bytes() == prior
        assert asyncio.run(observe_navigation(*args)).header is None
        assert route.call_count == 2


def test_manual_evidence() -> None:
    """Keep control attribution separate from field types and manual gaps explicit."""

    seed = Seed.model_validate_json(Path("docs/seed.json").read_bytes())
    editable = [f for v in seed.views for s in v.sections for f in s.fields if f.editable in ("yes", "conditional")]
    assert len(editable) == 45
    assert sum(f.manual_control is not None for f in editable) == 34
    assert all(f.editable == "conditional" for f in editable if f.condition)
    assert all(f.manual_control is None for f in editable if f.key == "smart_connect")
