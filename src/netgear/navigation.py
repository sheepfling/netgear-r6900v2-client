"""Inspect the static home menu with two parsers and no browser network access."""

from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Literal, get_args

from lxml import etree
from playwright.async_api import async_playwright
from pydantic import (
    Field,
    NonNegativeInt,
    PositiveInt,
    ValidationError,
    model_validator,
)

from ._model import Record
from .home import HomeMenu, fetch_advanced, fetch_header, fetch_home, parse_home
from .pages import Topic, Widget, inspect_html
from .sidebar import Sidebar, inspect_sidebar
from .soap import RouterError

__all__ = [
    "Capture",
    "Header",
    "LanguageLabel",
    "inspect_document",
    "inspect_header",
    "observe_navigation",
    "write_atomic",
]


type LanguageLabel = Literal[
    "Auto",
    "English",
    "Deutsch",
    "简体中文",
    "繁體中文",
    "日本語",
    "한국어",
    "Русский",
    "Español",
    "Polski",
    "Français",
    "Italiano",
    "Svenska",
    "Dansk",
    "Nederlands",
    "Ελληνικά",
    "Norsk",
    "Čeština",
    "Slovenščina",
    "Português",
    "Magyar",
    "Română",
    "Suomi",
    "Türk",
    "Slovenčin",
]


class Header(Record):
    """Confirmed header identity and language option count, excluding selection."""

    model: Literal["R6900v2"]
    firmware: Literal["V1.2.1.92_1.0.1"]
    choices: tuple[LanguageLabel | None, ...] | None = Field(
        default=None,
        description="Reviewed labels in order. Null entries redact unknown choices. Older captures lack the list.",
    )
    language_options: NonNegativeInt = Field(description="Option elements including placeholders.")

    @model_validator(mode="after")
    def validate_choices(self) -> "Header":
        """Preserve option positions even when labels were redacted."""
        if self.choices is not None and len(self.choices) != self.language_options:
            raise ValueError("Language menu size mismatch.")
        return self


def inspect_header(document: bytes) -> Header:
    """Reject unexpected builds and ambiguous language menus."""
    root = etree.fromstring(document, parser=etree.HTMLParser(no_network=True, encoding="utf-8"))
    if root is None:
        raise RouterError("Empty header.")
    words = {
        word
        for el in root.iter()
        if el.tag not in ("script", "style") and isinstance(el.tag, str)
        for word in (el.text or "").split() + (el.tail or "").split()
    }
    menus = [
        node
        for node in root.iter("select")
        if any((opt.text or "").strip() == "English" for opt in node.iter("option"))
    ]
    if len(menus) != 1 or not {"R6900v2", "V1.2.1.92_1.0.1", "BASIC", "ADVANCED"} <= words:
        raise RouterError("Router header did not match the reviewed build.")
    known: dict[str, LanguageLabel] = {label: label for label in get_args(LanguageLabel.__value__)}
    options = [(option.text or "").strip() for option in menus[0].iter("option")]
    return Header(
        choices=tuple(known.get(name) for name in options),
        model="R6900v2",
        firmware="V1.2.1.92_1.0.1",
        language_options=len(options),
    )


class Capture(Record):
    """One static menu observation with no credential or device data."""

    captured_at: datetime = Field(description="UTC fetch time.")
    header: Header | None = Field(default=None, description="Optional separate HTTPS header observation.")
    sidebar: Sidebar | None = Field(default=None, description="Optional static Advanced menu observation.")
    menu: HomeMenu = Field(description="Labels confirmed by both parsers.")
    frames: NonNegativeInt = Field(description="Frame elements counted without loading them.")
    forms: NonNegativeInt = Field(description="Form elements, never submitted.")
    widgets: tuple[Widget, ...] | None = Field(
        default=None,
        description="Static home controls in document order, absent for legacy captures.",
    )
    visible_positions: tuple[PositiveInt, ...] | None = Field(
        default=None,
        description="One-based positions of controls visible in offline Chromium. None for legacy evidence.",
    )
    method: Literal["GET"] = "GET"
    path: Literal["/"] = "/"
    status: Literal[200] = 200

    @model_validator(mode="after")
    def validate_positions(self) -> "Capture":
        """Keep positions ordered and bounded by the static inventory."""
        indices = self.visible_positions
        if indices is not None and (
            self.widgets is None
            or tuple(sorted(set(indices))) != indices
            or any(i > len(self.widgets) for i in indices)
        ):
            raise ValueError("Invalid visibility positions.")
        return self


def write_atomic(target: Path, text: str) -> None:
    """Replace one generated file after its full contents are written."""
    target.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(mode="w", encoding="utf-8", dir=target.parent, delete=False) as stream:
        stream.write(text)
        stream.close()
        Path(stream.name).replace(target)


async def inspect_document(document: bytes, menu: HomeMenu) -> Capture:
    """Compare Chromium's static DOM with lxml labels from the same response."""
    async with async_playwright() as engine:
        browser = await engine.chromium.launch()
        try:
            context = await browser.new_context(java_script_enabled=False, offline=True, service_workers="block")
            await context.route("**/*", lambda route: route.abort())
            page = await context.new_page()
            await page.set_content(document.decode("utf-8", errors="replace"), wait_until="domcontentloaded")
            known = {topic.value: topic for topic in Topic}
            texts = await page.locator("span").all_text_contents()
            items = tuple(dict.fromkeys(known[label] for text in texts if (label := " ".join(text.split())) in known))
            if items != menu.items:
                raise RouterError("Home menu parsers disagree.")
            widgets = inspect_html(document).widgets
            native = await page.locator('input:not([type="hidden" i]),select,button,textarea').all()
            if widgets is None or len(native) != len(widgets):
                raise RouterError("Static control counts disagree.")
            visible = [i for i, node in enumerate(native, 1) if await node.is_visible()]
            return Capture(
                captured_at=datetime.now(UTC),
                menu=menu,
                widgets=widgets,
                visible_positions=tuple(visible),
                frames=await page.locator("frame,iframe").count(),
                forms=await page.locator("form").count(),
            )
        finally:
            await browser.close()


async def observe_navigation(
    host: str,
    username: str,
    password: str,
    output: Path,
    *,
    verify: bool = True,
    refresh: bool = False,
    header: bool = False,
    advanced: bool = False,
) -> Capture:
    """Fetch the authorized root once per run and reuse matching local DOM evidence."""
    if host != "10.0.0.1":
        raise RouterError("Navigation is limited to the approved router.")
    document = await fetch_home(host, username, password, verify=verify)
    menu = parse_home(document)
    key = sha256(b"static-menu-v3\0" + document).hexdigest()
    cache = output / ".cache" / f"{key}.json"
    capture = None
    if not refresh and cache.is_file():
        try:
            prior = Capture.model_validate_json(cache.read_bytes())
            if prior.menu == menu:
                capture = prior.model_copy(update={"captured_at": datetime.now(UTC)})
        except ValidationError:
            pass
    if capture is None:
        capture = await inspect_document(document, menu)
        write_atomic(cache, capture.model_dump_json())
    if header or advanced:
        detail = inspect_header(await fetch_header(host, username, password, verify=verify))
        capture = capture.model_copy(update={"header": detail})
    if advanced:
        sidebar = inspect_sidebar(await fetch_advanced(host, username, password, verify=verify))
        capture = capture.model_copy(update={"sidebar": sidebar})
    write_atomic(output / "navigation.json", capture.model_dump_json(indent=2) + "\n")
    return capture
