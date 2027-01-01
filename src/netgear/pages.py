"""Inventory local administration page exports without retaining page content."""

from enum import StrEnum
from pathlib import Path
from typing import Final, Literal, get_args

from lxml import etree
from pydantic import ConfigDict, Field, NonNegativeInt, PositiveInt

from ._model import Record

__all__ = [
    "FormSummary",
    "Page",
    "PageReport",
    "Topic",
    "VisibleMenu",
    "Widget",
    "WidgetKind",
    "crawl",
    "inspect_html",
    "summarize_forms",
]

_MAX_BYTES: Final[int] = 8 * 1024 * 1024


class Topic(StrEnum):
    """Recognized English headings, independent of firmware support."""

    PRINTER = "ReadySHARE Printer"
    VAULT = "Netgear ReadySHARE Vault"
    BLOCK_SITES = "Block Sites"
    BLOCK_SERVICES = "Block Services"
    SCHEDULE = "Schedule"
    EMAIL = "E-mail"
    BINDING = "ARP Protection/IP-MAC Binding"
    DOWNLOAD_SETTINGS = "Downloader Settings"
    DOWNLOAD_MANAGER = "Download Manager"
    BACKUP = "Backup Settings"
    PASSWORD = "Set Password"
    NTP = "NTP Settings"
    FIRMWARE = "Firmware Update"
    ACCESS_POINT = "Wireless Access Point"
    REPEATING = "Wireless Repeating Function"
    DEVICE_MODE = "Device Mode"
    FACEBOOK_WIFI = "Facebook Wi-Fi"
    HOME = "Home"
    BASIC_INTERNET = "Internet"
    BASIC_WIRELESS = "Wireless"
    PARENTAL = "Parental Controls"
    READYSHARE = "ReadySHARE"
    DOWNLOADER = "NETGEAR Downloader"
    ACCESS = "Access Control"
    ADVANCED_WIRELESS = "Advanced Wireless Settings"
    DYNAMIC_DNS = "Dynamic DNS"
    IPV6 = "IPv6"
    LED = "LED Control Settings"
    MODE = "Router / AP / Bridge Mode"
    PORT_RULES = "Port Forwarding / Port Triggering"
    ROUTES = "Static Routes"
    UPNP = "UPnP"
    USB = "USB Settings"
    VLAN = "VLAN / Bridge Settings"
    VPN = "VPN Service"
    WEB_SERVICES = "Web Services Management"
    ATTACHED = "Attached Devices"
    GUEST = "Guest Network"
    INTERNET = "Internet Setup"
    LAN = "LAN Setup"
    LOGS = "Logs"
    QOS = "QoS Setup"
    STATUS = "Router Status"
    TRAFFIC = "Traffic Meter"
    WAN = "WAN Setup"
    WIRELESS = "Wireless Setup"
    WIFI = "Wireless Settings"


class _Record(Record):
    """Immutable, closed report schema."""

    model_config = ConfigDict(strict=True)


class VisibleMenu(_Record):
    """A manually reviewed menu with separate evidence for displayed pages."""

    model: str = Field(description="Router model displayed in the header.")
    firmware: str = Field(description="Full firmware build displayed in the header.")
    section: str = Field(description="Expanded navigation group.")
    items: tuple[Topic, ...] = Field(description="Visible links in top-to-bottom order.")
    viewed: tuple[Topic, ...] = Field(description="Items whose page content was also visible.")


class FormSummary(_Record):
    """Aggregate controls across the entire document, including outside forms."""

    forms: NonNegativeInt = Field(description="Number of form elements.")
    non_hidden_inputs: NonNegativeInt = Field(description="Input elements excluding type hidden.")
    selects: NonNegativeInt = Field(description="Selection controls.")
    textareas: NonNegativeInt = Field(description="Multiline entry controls.")


type WidgetKind = Literal[
    "button",
    "submit",
    "reset",
    "image",
    "radio",
    "checkbox",
    "select",
    "textarea",
    "text",
    "number",
    "password",
    "file",
    "range",
    "other",
]


class Widget(_Record):
    """One static HTML control without identifiers, content or selected values."""

    kind: WidgetKind
    disabled: bool = Field(description="Explicit disabled attribute on the element.")
    required: bool = Field(description="Explicit required attribute on the element.")
    options: NonNegativeInt = Field(description="Nested option count for a select, otherwise zero.")


class Page(_Record):
    """One parsed document with a report-local identifier."""

    ordinal: PositiveInt = Field(description="One-based position among candidate files.")
    topics: tuple[Topic, ...] = Field(description="Unique recognized headings in lexical order.")
    controls: FormSummary = Field(description="Document-wide control counts.")
    widgets: tuple[Widget, ...] | None = Field(
        default=None, description="Controls in document order, absent for legacy captures."
    )
    tables: NonNegativeInt = Field(description="Table elements including layout tables.")


class PageReport(_Record):
    """Sanitized results for one directory tree."""

    schema_version: Literal[1] = Field(default=1, description="Page inventory format version.")
    pages: tuple[Page, ...] = Field(description="Parsed pages ordered by file position.")
    skipped: tuple[PositiveInt, ...] = Field(description="Positions of unreadable or invalid pages.")


def _inspect(page: Path, ordinal: int) -> Page:
    """Return recognized topics and structural counts from one bounded HTML file."""
    if page.is_symlink() or not page.is_file():
        raise ValueError("Expected a regular HTML file.")
    with page.open("rb") as stream:
        data = stream.read(_MAX_BYTES + 1)
    if len(data) > _MAX_BYTES or not data.strip():
        raise ValueError("Empty or oversized HTML file.")
    return inspect_html(data, ordinal)


def inspect_html(data: bytes, ordinal: int = 1) -> Page:
    """Return structural evidence from one static HTML document in memory."""
    root = etree.fromstring(data, parser=etree.HTMLParser(no_network=True))
    if root is None:
        raise ValueError("Missing HTML document.")
    controls = FormSummary(
        forms=len(root.findall(".//form")),
        non_hidden_inputs=sum(1 for field in root.findall(".//input") if (field.get("type") or "").lower() != "hidden"),
        selects=len(root.findall(".//select")),
        textareas=len(root.findall(".//textarea")),
    )
    widgets: list[Widget] = []
    for node in root.iter("button", "input", "select", "textarea"):
        tag = str(node.tag)
        kind = (node.get("type") or "text").lower() if tag == "input" else tag
        if kind == "hidden":
            continue
        if kind not in get_args(WidgetKind.__value__):
            kind = "other"
        widgets.append(
            Widget.model_validate(
                {
                    "kind": kind,
                    "disabled": "disabled" in node.attrib,
                    "required": "required" in node.attrib,
                    "options": len(node.findall(".//option")) if tag == "select" else 0,
                }
            )
        )
    headings = {
        " ".join("".join(text for text in node.itertext() if isinstance(text, str)).split()).casefold()
        for node in root.iter("title", "h1", "h2", "h3", "legend", "caption")
    }
    return Page(
        ordinal=ordinal,
        topics=tuple(sorted(topic for topic in Topic if topic.value.casefold() in headings)),
        controls=controls,
        widgets=tuple(widgets),
        tables=len(root.findall(".//table")),
    )


def summarize_forms(page: Path) -> FormSummary:
    """Return document-wide counts for a single saved page."""
    return _inspect(page, 1).controls


def crawl(directory: Path) -> PageReport:
    """Walk a local export tree without following links or executing scripts.

    Returns:
        Parsed pages and skipped positions in sorted relative path order.
        Each regular HTML file receives one position, including duplicate copies.

    Raises:
        ValueError: The directory is invalid or contains no candidate pages.
    """
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError("Expected a local export directory.")
    candidates = sorted(
        path
        for path in directory.rglob("*")
        if path.suffix.lower() in {".htm", ".html"} and not path.is_symlink() and path.is_file()
    )
    if not candidates:
        raise ValueError("No saved HTML pages found.")
    pages: list[Page] = []
    skipped: list[int] = []
    for index, path in enumerate(candidates, start=1):
        try:
            pages.append(_inspect(path, index))
        except (OSError, etree.LxmlError, ValueError):
            skipped.append(index)
    return PageReport(pages=tuple(pages), skipped=tuple(skipped))
