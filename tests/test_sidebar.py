"""Verify static navigation evidence without interacting with the physical router."""

import asyncio
from pathlib import Path

import pytest
import respx
from pydantic import ValidationError

from netgear.catalog import coverage, sidebar_evidence, update
from netgear.navigation import Capture, inspect_header, observe_navigation
from netgear.pages import Topic, VisibleMenu
from netgear.sidebar import inspect_sidebar

_HOME = "<title>NETGEAR Router R6900v2</title><span>Home</span>"
_HEADER = """<div>R6900v2 BASIC ADVANCED<br>V1.2.1.92_1.0.1</div>
<select><option>English</option><option selected>日本語</option><option>private</option></select>"""


def _example() -> bytes:
    """Build a synthetic menu with duplicate rows, unknown text and an inert script."""
    groups = {
        "Setup": ["LAN Setup", "LAN Setup"],
        "USB Storage": ["ReadySHARE Printer", "<script>private</script>"],
        "Security": ["Access Control", "private"],
        "NETGEAR Downloader": ["Download Manager"],
        "Administration": ["NTP Settings"],
        "Advanced Setup": ["VLAN/Bridge Settings", "Device Mode"],
    }
    parts: list[str] = []
    for heading, labels in groups.items():
        parts.append(f"<div><b><span>{heading}</span></b></div><dl>")
        for label in labels:
            parts.append(f'<dt><a href="/private"><b><span>{label}</span></b></a></dt>')
        parts.append("</dl>")
    return "".join(parts).encode()


def test_labels() -> None:
    """Discard arbitrary text, normalize VLAN and preserve option positions."""
    header = inspect_header(_HEADER.encode())
    assert header.choices == ("English", "日本語", None)
    sidebar = inspect_sidebar(_example())
    assert sidebar.advanced_setup() == (Topic.VLAN, Topic.DEVICE_MODE)
    assert sidebar.groups[0].labels == (Topic.LAN,)
    assert sidebar.groups[1].unresolved == sidebar.groups[2].unresolved == 1
    assert "private" not in sidebar.model_dump_json() + header.model_dump_json()


def test_advanced_capture(tmp_path: Path) -> None:
    """Only read the three fixed documents. Reject partial updates and stale results."""
    args = ("10.0.0.1", "admin", "credential-sentinel", tmp_path)
    with respx.mock() as mock:
        root = mock.get("https://10.0.0.1/").respond(200, text=_HOME)
        header = mock.get("https://10.0.0.1/top.html").respond(200, text=_HEADER)
        advanced = mock.get("https://10.0.0.1/adv_index.htm&todo=cfg_init").respond(200, content=_example())
        first = asyncio.run(observe_navigation(*args, advanced=True))
        assert first.header and first.sidebar
        saved = (tmp_path / "navigation.json").read_bytes()
        assert b"private" not in saved and b"credential-sentinel" not in saved
        report = coverage(update(tmp_path))
        assert "Additional labels in the static document — Device Mode." in report
        advanced.respond(200, text="<div>Incomplete</div>")
        with pytest.raises(ValidationError):
            asyncio.run(observe_navigation(*args, advanced=True))
        assert (tmp_path / "navigation.json").read_bytes() == saved
        last = asyncio.run(observe_navigation(*args))
        assert last.header is None and last.sidebar is None
        assert root.call_count == 3 and header.call_count == advanced.call_count == 2


def test_reviewed_baseline() -> None:
    """Check the retained evidence against the earlier interactive menu."""
    capture = Capture.model_validate_json(Path("docs/navigation-review.json").read_bytes())
    previous = VisibleMenu.model_validate_json(Path("docs/advanced-setup.json").read_bytes())
    assert capture.header and capture.header.firmware == previous.firmware
    assert capture.header.choices and len(capture.header.choices) == 25
    assert capture.sidebar
    assert sum(len(g.labels) for g in capture.sidebar.groups) == 41
    assert sum(g.unresolved for g in capture.sidebar.groups) == 1
    assert set(previous.items) <= set(capture.sidebar.advanced_setup())


@pytest.mark.parametrize(("level", "expected"), [(1, "Basic Settings"), (2, "ReadySHARE"), (None, None)])
def test_conditional_usb(level: int | None, expected: str | None) -> None:
    """Keep conditional names separate and never execute or reproduce script content."""
    block = b"""<script>if(readyShareSupportedLevel > 1)
    document.write("<span>ReadySHARE</span>");
    else
    document.write("<span>Basic Settings</span>");</script>"""
    source = _example().replace(b"<script>private</script>", block)
    if level is not None:
        source += f"<script>var readyShareSupportedLevel = {level};</script>".encode()
    storage = inspect_sidebar(source).groups[1]
    assert storage.labels == (Topic.PRINTER,)
    assert storage.inferred_usb == expected
    assert storage.unresolved == int(expected is None)
    changed = source.replace(b"Basic Settings", b"private")
    assert inspect_sidebar(changed).groups[1].inferred_usb is None
    assert "private" not in inspect_sidebar(changed).model_dump_json()


def test_review_rows(tmp_path: Path) -> None:
    """Related manual and screenshot evidence cannot mark a destination inspected."""
    capture = Capture.model_validate_json(Path("docs/navigation-review.json").read_bytes())
    (tmp_path / "navigation.json").write_text(capture.model_dump_json())
    catalog = update(tmp_path)
    rows = sidebar_evidence(catalog)
    assert len(rows) == 41
    assert sum(row.seen_in_safari for row in rows) == 13
    assert {str(row.label): row.reviewed_controls for row in rows if row.reviewed_controls} == {
        "QoS Setup": 18,
        "Traffic Meter": 18,
        "Internet Setup": 12,
        "Wireless Setup": 9,
        "Guest Network": 8,
        "Router / AP / Bridge Mode": 3,
        "Web Services Management": 6,
        "WAN Setup": 13,
        "LAN Setup": 25,
        "NTP Settings": 4,
        "Dynamic DNS": 2,
        "E-mail": 10,
        "VLAN / Bridge Settings": 3,
        "LED Control Settings": 3,
        "Access Control": 6,
        "Block Sites": 15,
        "Block Services": 8,
        "Schedule": 17,
        "Logs": 17,
        "Advanced Wireless Settings": 28,
        "Port Forwarding / Port Triggering": 32,
        "VPN Service": 10,
        "Static Routes": 3,
        "UPnP": 6,
        "IPv6": 1,
    }
    assert "get_statistics" in (tmp_path / "coverage.md").read_text()
    assert "get_log_categories" in (tmp_path / "controls.md").read_text()
    ap = next(row for row in rows if row.label == Topic.ACCESS_POINT)
    assert ap.manual_pages == (183, 184)
    assert not ap.seen_in_safari
    assert ap.reviewed_controls is None
    assert (tmp_path / "review.json").is_file()
    assert "Missing control evidence" in (tmp_path / "review.md").read_text()


@pytest.mark.parametrize(
    ("declaration", "expected"),
    [
        ("0", True),
        ('"0"', True),
        ("1", False),
        ("unknown", False),
        ("0; mode_router_flag = 1", False),
    ],
)
def test_conditional_device_mode(declaration: str, expected: bool) -> None:
    """A hidden row alone is insufficient evidence for a disabled menu condition."""
    body = _example().replace(
        b'<dt><a href="/private"><b><span>Device Mode',
        b'<dt id="mode" style="display:none"><a href="/private"><b><span>Device Mode',
    )
    script = f"""<script>
var mode_router_flag={declaration};
if(mode_router_flag==1)
document.getElementById("mode").style.display="";
</script>""".encode()
    group = inspect_sidebar(body + script).groups[-1]
    assert (Topic.DEVICE_MODE in group.hidden_by_flag) == expected
    assert not inspect_sidebar(body).groups[-1].hidden_by_flag
    assert not inspect_sidebar(body + script.replace(b"==1", b"==0")).groups[-1].hidden_by_flag


def test_separate_parental_evidence(tmp_path: Path) -> None:
    """Tie the local switch to independent SOAP evidence only."""
    (tmp_path / "navigation.json").write_bytes(Path("docs/navigation-review.json").read_bytes())

    def parental_read() -> str | None:
        return next(row.local_read for row in sidebar_evidence(update(tmp_path)) if row.label == Topic.PARENTAL)

    assert parental_read() is None
    (tmp_path / "endpoints.json").write_bytes(Path("docs/verified-soap.json").read_bytes())
    assert parental_read() == "get_parental_controls"
    assert "External menu with a local status read" in (tmp_path / "review.md").read_text()
