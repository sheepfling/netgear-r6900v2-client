"""Correlate reviewed navigation evidence without promoting labels to capabilities."""

from datetime import date
from pathlib import Path
from typing import Literal, Self

from pydantic import (
    Field,
    NonNegativeInt,
    PositiveInt,
    TypeAdapter,
    model_validator,
)

from ._model import Record
from .controls import WirelessReview
from .discovery import Registry
from .navigation import Capture, write_atomic
from .pages import Topic, VisibleMenu
from .sidebar import SectionName
from .soap import Action

__all__ = [
    "ActionLabel",
    "Catalog",
    "FieldLabel",
    "ManualControl",
    "ManualEntry",
    "Section",
    "Seed",
    "SeedView",
    "SidebarEvidence",
    "controls",
    "coverage",
    "review",
    "sidebar_evidence",
    "update",
]


class ManualControl(Record):
    """Widget type attributed to a printed page of the vendor manual."""

    kind: Literal["radio", "checkbox", "entry", "select"]
    page: PositiveInt = Field(description="Printed page in the February 2022 manual.")


class FieldLabel(Record):
    """Source field semantics, excluding current values and raw notes."""

    key: str
    label: str
    kind: Literal[
        "text",
        "boolean",
        "integer",
        "enum",
        "ipv4",
        "mac",
        "duration",
        "secret",
        "file",
        "url",
        "unknown",
    ]
    editable: Literal["yes", "no", "conditional", "unknown"]
    options_visible: tuple[str, ...] = Field(description="Choices visible in source order, possibly incomplete.")
    sensitive: bool
    manual_control: ManualControl | None = Field(default=None, description="Manual widget evidence, if available.")
    condition: str | None = Field(default=None, description="Documented condition, untested on the router.")


class Section(Record):
    """One page region and its ordered field labels."""

    id: str
    label: str
    kind: Literal["form", "summary", "table", "controls"]
    fields: tuple[FieldLabel, ...]


class ActionLabel(Record):
    """A navigation or operation label with its source effect classification."""

    id: str
    label: str
    effect: Literal["read", "write", "disruptive", "local", "unknown"]


class ManualEntry(Record):
    """Manual references for control groups awaiting firmware confirmation."""

    view: str
    pages: tuple[PositiveInt, ...] = Field(min_length=1, description="Printed manual page numbers.")
    radio: tuple[str, ...] = ()
    checkbox: tuple[str, ...] = ()
    select: tuple[str, ...] = ()
    entry: tuple[str, ...] = ()
    button: tuple[str, ...] = ()


class SeedView(Record):
    """Reviewed metadata only. Source observations and free text are excluded."""

    id: str = Field(pattern=r"^[a-z_.]+$", description="Stable source view ID.")
    navigation: tuple[str, ...] = Field(description="Root-to-leaf source navigation.")
    evidence: Literal["screenshot", "menu_only", "proposed"]
    source_ids: tuple[str, ...] = Field(description="References to supplied screenshots.")
    render_state: Literal["complete", "partial", "unopened"]
    presentation: Literal["page", "popup", "menu", "wizard"]
    fields: NonNegativeInt = Field(description="Source field count.")
    operations: NonNegativeInt = Field(description="Source operation count.")

    sections: tuple[Section, ...]
    actions: tuple[ActionLabel, ...]

    @model_validator(mode="after")
    def check_counts(self) -> Self:
        """Reject incomplete projections and ambiguous field identities."""
        if self.fields != sum(len(section.fields) for section in self.sections) or self.operations != len(self.actions):
            raise ValueError("Source counts disagree with projected items.")
        if len({s.id for s in self.sections}) != len(self.sections) or any(
            len({f.key for f in s.fields}) != len(s.fields) for s in self.sections
        ):
            raise ValueError("Duplicate section or field key.")
        return self


class Seed(Record):
    """Sanitized subset of the supplied v0.1.0 inventory."""

    source_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    model: Literal["R6900v2"]
    firmware: Literal["V1.2.1.92_1.0.1"]
    views: tuple[SeedView, ...]


class MonitoringView(Record):
    """Static field and control evidence from one reviewed display."""

    view: Literal[
        "Advanced Setup / Router / AP / Bridge Mode",
        "Advanced Setup / Web Services Management",
        "Administration / NTP Settings",
        "Advanced Setup / Dynamic DNS",
        "Security / E-mail",
        "Advanced Setup / VLAN / Bridge Settings",
        "Advanced Setup / LED Control Settings",
        "Security / Access Control",
        "Security / Block Sites",
        "Security / Block Services",
        "Security / Schedule",
        "Setup / QoS Setup",
        "Advanced Setup / Traffic Meter",
        "Setup / Internet Setup",
        "Setup / Wireless Setup",
        "Setup / Guest Network",
        "Setup / WAN Setup",
        "Advanced Setup / Advanced Wireless Settings",
        "Advanced Setup / VPN Service",
        "Advanced Setup / IPv6",
        "Setup / LAN Setup",
        "Advanced Setup / Static Routes",
        "Advanced Setup / Port Forwarding / Port Triggering",
        "Advanced Setup / UPnP",
        "advanced.statistics",
        "advanced.connection_status",
        "Administration / Logs",
    ]
    fields: tuple[str, ...]
    controls: tuple[str, ...]
    limits: str | None = None
    reads: tuple[
        Literal[
            "get_web_management",
            "get_operation_mode",
            "get_ntp_status",
            "get_ddns_status",
            "get_email_status",
            "get_vlan_status",
            "get_led_status",
            "get_access_control",
            "get_site_blocking",
            "get_service_blocking",
            "get_blocking_schedule",
            "get_qos_settings",
            "get_traffic_meter",
            "get_internet_settings",
            "get_dns_status",
            "get_primary_wireless",
            "get_guest_wireless",
            "get_advanced_wireless",
            "get_firewall_status",
            "get_wps_status",
            "get_vpn_status",
            "get_ipv6_status",
            "get_dhcp_settings",
            "list_dhcp_reservations",
            "list_static_routes",
            "list_forward_presets",
            "list_port_forwards",
            "get_port_triggering",
            "get_upnp_status",
            "get_statistics",
            "get_wan_lease",
            "list_logs",
            "get_dhcp_history",
            "list_dhcp_leases",
            "get_log_categories",
        ],
        ...,
    ]


class MonitoringReview(Record):
    """Prior HTTPS checks without stored field values or log content."""

    model: Literal["R6900v2"]
    firmware: Literal["V1.2.1.92_1.0.1"]
    observed_utc: date
    web_management: MonitoringView
    operation_mode: MonitoringView
    ntp: MonitoringView
    ddns: MonitoringView
    email: MonitoringView
    vlan: MonitoringView
    led: MonitoringView
    access_control: MonitoringView
    sites: MonitoringView
    services: MonitoringView
    schedule: MonitoringView
    qos: MonitoringView | None = None
    meter: MonitoringView | None = None
    internet: MonitoringView | None = None
    primary: MonitoringView | None = None
    guest: MonitoringView | None = None
    radio: MonitoringView
    firewall: MonitoringView
    wps: MonitoringView
    vpn: MonitoringView
    ipv6: MonitoringView
    lan: MonitoringView
    routes: MonitoringView
    ports: MonitoringView
    upnp: MonitoringView
    connection: MonitoringView
    statistics: MonitoringView
    logs: MonitoringView

    @property
    def displays(self) -> tuple[MonitoringView, ...]:
        """All reviewed displays in report order, also used for menu matching."""
        return (
            self.web_management,
            self.operation_mode,
            self.ntp,
            self.ddns,
            self.email,
            self.vlan,
            self.led,
            self.access_control,
            self.sites,
            self.services,
            self.schedule,
            *(v for v in (self.qos, self.meter, self.internet, self.primary, self.guest) if v is not None),
            self.radio,
            self.firewall,
            self.lan,
            self.routes,
            self.ports,
            self.upnp,
            self.wps,
            self.ipv6,
            self.vpn,
            self.statistics,
            self.connection,
            self.logs,
        )


class Catalog(Record):
    """Separate source evidence, label associations and SOAP checks."""

    manual: tuple[ManualEntry, ...]
    seed: Seed
    captured: Capture
    monitoring: MonitoringReview | None = None
    wireless: WirelessReview | None = Field(
        default=None,
        description="Separately reviewed Advanced Wireless page, independent of home capture time.",
    )
    observed: VisibleMenu
    matched: tuple[str, ...] = Field(description="Seed IDs with exact BASIC label matches.")
    inferred: dict[Topic, str] = Field(description="Captured labels mapped to tentative seed IDs.")
    new_labels: tuple[Topic, ...] = Field(description="Unmatched BASIC labels.")
    unavailable_soap: tuple[Literal["DeviceInfo:1 / GetAttachDevice2"], ...] = ()
    verified_soap: tuple[str, ...] = Field(description="Previously verified SDK operations only.")


def _sidebar_report(catalog: Catalog) -> list[str]:
    """Return Markdown lines in sidebar order, with static-only labels distinguished."""
    sidebar = catalog.captured.sidebar
    if sidebar is None:
        return []
    total = sum(len(group.labels) for group in sidebar.groups)
    unresolved = sum(group.unresolved for group in sidebar.groups)
    inferred = sum(group.inferred_usb is not None for group in sidebar.groups)
    lines = [
        "## Advanced sidebar",
        "",
        f"{total} recognized submenu labels across {len(sidebar.groups)} groups. Inferred rows — {inferred}. "
        f"Unresolved rows — {unresolved}.",
        "Static labels may be conditional. Menu destinations were not opened by this check.",
        "",
        "| Group | Recognized | Unresolved | Labels |",
        "|---|---:|---:|---|",
    ]
    for group in sidebar.groups:
        names = ", ".join(item.value for item in group.labels)
        lines.append(f"| {group.heading.value} | {len(group.labels)} | {group.unresolved} | {names} |")
    for group in sidebar.groups:
        if group.inferred_usb:
            lines.extend(
                [
                    "",
                    f"USB Storage — {group.inferred_usb} is inferred from the conditional display rule. The "
                    "active label has not been confirmed in a rendered session.",
                ]
            )
    lines.extend(["", "[Review control evidence for each submenu](review.md)"])
    current = sidebar.advanced_setup()
    earlier = catalog.observed.items
    extra = [label.value for label in current if label not in earlier]
    absent = [label.value for label in earlier if label not in current]
    lines.extend(
        [
            "",
            f"Advanced Setup matched {len(current) - len(extra)} of {len(earlier)} labels from the earlier "
            "Safari review.",
        ]
    )
    if extra:
        lines.append("Additional labels in the static document — " + ", ".join(extra) + ".")
    if absent:
        lines.append("Earlier labels missing from the static document — " + ", ".join(absent) + ".")
    return lines


def coverage(catalog: Catalog) -> str:
    """Render a review report with UI evidence separate from protocol support."""
    views = catalog.seed.views
    capture = catalog.captured
    lines = [
        "# R6900v2 discovery coverage",
        "",
        f"Seed firmware `{catalog.seed.firmware}`. The home capture verified the model only.",
        f"Captured {capture.captured_at.isoformat()} via HTTPS GET / ({capture.status}).",
        f"The static document contains {capture.frames} frame elements and {capture.forms} form(s).",
        (
            f"Separate header confirmed {capture.header.model} build {capture.header.firmware} and "
            f"{capture.header.language_options} language options."
            if capture.header
            else "Header not requested."
        ),
        "The home check skipped content frames. No forms were submitted.",
        (
            f"Separate Advanced Wireless review on {catalog.wireless.captured_at.date()} UTC recorded "
            f"{catalog.wireless.visible_count} controls visible in offline Chromium."
            if catalog.wireless
            else "No separate wireless review loaded."
        ),
        "",
        "[Review field and control inventory](controls.md)",
        "",
        f"## Supplied views ({len(views)})",
        "",
        "| View | Evidence | Render state | Fields | Operations | Exact BASIC label |",
        "|---|---|---|---:|---:|---|",
    ]
    for view in views:
        match = "yes" if view.id in catalog.matched else "—"
        lines.append(
            f"| {view.id} | {view.evidence} | {view.render_state} | {view.fields} | {view.operations} | {match} |"
        )
    lines.extend(["", "## Captured BASIC menu", ""])
    for topic in capture.menu.items:
        if topic in catalog.inferred:
            note = f"inferred match to {catalog.inferred[topic]}"
        elif topic in catalog.new_labels:
            note = "new label"
        else:
            note = "exact label match"
        lines.append(f"- {topic.value} ({note})")
    lines.append("")
    lines.extend(_sidebar_report(catalog))
    lines.extend(["", "## Previously observed Advanced Setup", ""])
    for topic in catalog.observed.items:
        note = "page viewed" if topic in catalog.observed.viewed else "menu only"
        lines.append(f"- {topic.value} ({note})")
    lines.extend(
        [
            "",
            "## Separate SOAP evidence",
            "",
            "Prior SDK checks covered the following actions. No UI destination is verified by these checks.",
            "",
        ]
    )
    lines.extend(f"- {name}" for name in catalog.verified_soap)
    if catalog.unavailable_soap:
        lines.extend(
            [
                "",
                "Unavailable in this sample due to malformed XML. The basic inventory supplied link data.",
                "",
            ]
        )
        lines.extend(f"- {name}" for name in catalog.unavailable_soap)
    lines.extend(_monitoring_report(catalog))
    return "\n".join(lines) + "\n"


def _monitoring_report(catalog: Catalog) -> list[str]:
    """Summarize separately verified reads without claiming interactive tests."""
    source = catalog.monitoring
    if source is None:
        return []
    lines = [
        "",
        "## Monitoring displays",
        "",
        f"HTTPS reads verified {source.observed_utc} UTC. Controls are from static markup. No buttons were pressed.",
    ]
    for view in source.displays:
        lines.extend(
            [
                "",
                f"### {view.view}",
                "",
                f"- Verified reads — {', '.join(view.reads)}",
                f"- Fields — {', '.join(view.fields)}",
                f"- Controls — {', '.join(view.controls)}",
                *([f"- Verification limits — {view.limits}"] if view.limits else []),
            ]
        )
    return lines


def update(output: Path, docs: Path = Path("docs")) -> Catalog:
    """Rebuild one catalog from saved inputs, keeping source view IDs unchanged."""
    seed = Seed.model_validate_json((docs / "seed.json").read_bytes())
    advanced = VisibleMenu.model_validate_json((docs / "advanced-setup.json").read_bytes())
    capture = Capture.model_validate_json((output / "navigation.json").read_bytes())
    if (advanced.model, advanced.firmware) != (seed.model, seed.firmware):
        raise ValueError("Inconsistent firmware evidence.")
    if len({v.id for v in seed.views}) != len(seed.views):
        raise ValueError("Duplicate source view.")
    basic = {v.navigation[1]: v.id for v in seed.views if len(v.navigation) == 2 and v.navigation[0] == "BASIC"}
    matched: list[str] = []
    inferred: dict[Topic, str] = {}
    extra: list[Topic] = []
    for topic in dict.fromkeys(capture.menu.items):
        if topic.value in basic:
            matched.append(basic[topic.value])
        elif topic == Topic.DOWNLOADER and "Downloader" in basic:
            inferred[topic] = basic["Downloader"]
        else:
            extra.append(topic)
    soap_path = output / "endpoints.json"
    verified: list[str] = []
    registry: Registry | None = None
    if soap_path.exists():
        registry = Registry.model_validate_json(soap_path.read_bytes())
        if registry.observed_on.model != seed.model or registry.observed_on.firmware != seed.firmware.split("_")[0]:
            raise ValueError("Incompatible SOAP registry.")
        for service, action in (item.value for item in Action):
            if any(op.action == action and op.service == f"{service}:1" for op in registry.operations):
                verified.append(f"{service}:1 / {action}")
    wireless = WirelessReview.model_validate_json((docs / "advanced-wireless.json").read_bytes())
    if (wireless.model, wireless.firmware) != (seed.model, seed.firmware):
        raise ValueError("Incompatible wireless evidence.")
    catalog = Catalog(
        monitoring=MonitoringReview.model_validate_json((docs / "monitoring.json").read_bytes()),
        wireless=wireless,
        manual=TypeAdapter(tuple[ManualEntry, ...]).validate_json((docs / "manual-controls.json").read_bytes()),
        seed=seed,
        observed=advanced,
        captured=capture,
        matched=tuple(matched),
        inferred=inferred,
        new_labels=tuple(extra),
        verified_soap=tuple(verified),
        unavailable_soap=registry.unavailable if registry else (),
    )
    write_atomic(output / "catalog.json", catalog.model_dump_json(indent=2) + "\n")
    write_atomic(output / "coverage.md", coverage(catalog))
    write_atomic(output / "controls.md", controls(catalog))
    write_atomic(output / "review.md", review(catalog))
    write_atomic(
        output / "review.json",
        TypeAdapter(tuple[SidebarEvidence, ...]).dump_json(sidebar_evidence(catalog), indent=2).decode() + "\n",
    )
    return catalog


def controls(catalog: Catalog) -> str:
    """Render source fields, gaps and separately attributed manual hints."""
    views = catalog.seed.views
    fields = [f for view in views for section in view.sections for f in section.fields]
    lines = [
        "# R6900v2 control inventory",
        "",
        f"{len(views)} supplied views, {len(fields)} fields, {sum(v.operations for v in views)} operations.",
        f"{sum(f.editable == 'yes' for f in fields)} editable, "
        f"{sum(f.editable == 'conditional' for f in fields)} conditional, "
        f"{sum(f.editable == 'no' for f in fields)} read-only.",
        "Field types describe data. Widget types require separate evidence. Actions include navigation.",
        "Choices are partial. No setting values or operation results are included.",
        "",
    ]
    url = "https://www.downloads.netgear.com/files/GDC/R6900v2/R6900v2_UM_EN.pdf"
    editable = [f for f in fields if f.editable in ("yes", "conditional")]
    unresolved = [f for f in editable if not f.manual_control]
    lines.extend(
        [
            "## Editable field evidence",
            "",
            f"The manual identifies a control type for {len(editable) - len(unresolved)} of {len(editable)} "
            "editable or conditional fields. These types still need live confirmation.",
            "",
            f"### Missing widget evidence ({len(unresolved)})",
            "",
        ]
    )
    for view in views:
        for section in view.sections:
            missing = [f.label for f in section.fields if f.editable in ("yes", "conditional") and not f.manual_control]
            if missing:
                lines.append(f"- {view.id} / {section.label} — {', '.join(missing)}")
    lines.append("")
    if header := catalog.captured.header:
        lines.extend(
            [
                "## HTTPS header",
                "",
                f"{header.model} · {header.firmware} · one language selector with {header.language_options} "
                "options. The selected value was excluded.",
                "",
            ]
        )
        if header.choices is not None:
            lines.extend([", ".join(label or "(unrecognized)" for label in header.choices), ""])
    if catalog.captured.sidebar:
        lines.extend(_sidebar_report(catalog))
        lines.append("")
    if catalog.captured.widgets is not None:
        lines.extend(
            [
                "## Static HTTPS home document",
                "",
                f"{len(catalog.captured.widgets)} native controls excluding hidden inputs. Other documents and "
                "dynamic controls are outside this count.",
                "",
            ]
        )
        positions = catalog.captured.visible_positions
        if positions is not None:
            lines.extend(
                [
                    f"{len(positions)} visible in offline Chromium. Scripts and external styles were disabled.",
                    "",
                ]
            )
        for index, widget in enumerate(catalog.captured.widgets, 1):
            visibility = "" if positions is None else (" · visible" if index in positions else " · not visible")
            lines.append(
                f"{index}. {widget.kind} (options {widget.options}, disabled {widget.disabled}, required "
                f"{widget.required}){visibility}"
            )
        lines.append("")
    lines.extend(
        [
            "## Outstanding inspection",
            "",
            "All views still need a complete control review. The following have specific gaps.",
            "",
        ]
    )
    for view in views:
        if view.render_state != "complete":
            lines.append(f"- {' / '.join(view.navigation)} ({view.render_state})")
    for topic in catalog.new_labels:
        lines.append(f"- BASIC / {topic.value} (new menu label)")
    for topic in catalog.observed.items:
        state = "partial review" if topic in catalog.observed.viewed else "menu only"
        lines.append(f"- Advanced Setup / {topic.value} ({state})")
    lines.extend(_monitoring_report(catalog))
    if review := catalog.wireless:
        lines.extend(
            [
                "",
                "## Advanced Wireless Settings",
                "",
                f"Separate HTTPS observation on {review.captured_at.isoformat()} for {review.model} build "
                f"{review.firmware}.",
                f"{review.visible_count} controls visible in offline Chromium. Scripts, external resources and "
                "interaction were disabled.",
                "Labels are normalized. Printed ranges and character limits do not establish router-side validation.",
                "No active selections, PINs, device details or field values were retained.",
                "",
                "| Section | Control | Type | Choices or limits |",
                "|---|---|---|---|",
            ]
        )
        for control in review.controls:
            lines.append(f"| {control.section} | {control.label} | {control.kind} | {control.description()} |")
        lines.append("")
    for view in views:
        if not view.actions and not view.sections:
            continue
        lines.extend(
            [
                f"## {' / '.join(view.navigation)}",
                "",
                f"Source {', '.join(view.source_ids)} · {view.render_state} · {view.presentation}",
                "",
            ]
        )
        for action in view.actions:
            lines.append(f"- {action.label} ({action.effect})")
        for section in view.sections:
            lines.extend(
                [
                    "",
                    f"### {section.label} ({section.kind})",
                    "",
                    "| Field | Data type | Editable | Manual control | Condition | Visible choices |",
                    "|---|---|---|---|---|---|",
                ]
            )
            for field in section.fields:
                ref = field.manual_control
                widget = f"[{ref.kind} p. {ref.page}]({url}#page={ref.page})" if ref else "—"
                label = field.label + (" (sensitive)" if field.sensitive else "")
                lines.append(
                    f"| {label} | {field.kind} | {field.editable} | {widget} | {field.condition or '—'} | "
                    f"{', '.join(field.options_visible) or '—'} |"
                )
        lines.append("")
    lines.extend(
        [
            "## Manual review checklist",
            "",
            f"[NETGEAR R6900v2 manual, February 2022]({url}). These are documented control groups, not live "
            "confirmations. Some require a different mode or a follow-up dialog.",
            "",
        ]
    )
    for item in catalog.manual:
        refs = ", ".join(f"[{p}]({url}#page={p})" for p in item.pages)
        lines.extend([f"### {item.view}", "", "Manual pages " + refs, ""])
        for name, labels in (
            ("Radio groups", item.radio),
            ("Checkboxes", item.checkbox),
            ("Menus", item.select),
            ("Inputs", item.entry),
            ("Buttons", item.button),
        ):
            if labels:
                lines.append(f"- **{name}** — {', '.join(labels)}")
        lines.append("")
    return "\n".join(lines) + "\n"


class SidebarEvidence(Record):
    """Evidence related to one submenu entry, without assuming destination equivalence."""

    group: SectionName
    label: Topic | Literal["Basic Settings"]
    source: Literal["static", "inferred"]
    hidden_by_flag: bool = Field(
        default=False,
        description="Initial hidden style and a disabled menu flag were both observed.",
    )
    local_read: Literal["get_parental_controls"] | None = Field(
        default=None, description="Separate verified SOAP read for an external menu destination."
    )
    seen_in_safari: bool
    manual_pages: tuple[PositiveInt, ...] = Field(description="Related manual pages, sorted and unique.")
    related_screenshot: str | None = Field(description="Related seed view ID, possibly from another tab.")
    reviewed_controls: NonNegativeInt | None = Field(
        description="Count on separately reviewed page, unknown if absent."
    )


def sidebar_evidence(catalog: Catalog) -> tuple[SidebarEvidence, ...]:
    """Return one record per recognized menu entry, with inferred entries last in their group."""
    sidebar = catalog.captured.sidebar
    if sidebar is None:
        return ()
    # Cross-tab matches are topical only. They are never evidence of an opened destination.
    related = {
        Topic.INTERNET: "basic.internet",
        Topic.WIRELESS: "basic.wireless",
        Topic.GUEST: "basic.guest_network",
        Topic.ATTACHED: "basic.attached_devices",
        Topic.ACCESS: "linked.access_control",
        Topic.READYSHARE: "basic.readyshare",
        Topic.DOWNLOAD_MANAGER: "basic.downloader",
        Topic.DOWNLOAD_SETTINGS: "basic.downloader",
        Topic.STATUS: "advanced.home",
    }
    aliases = {
        Topic.WAN: "Setup / WAN",
        Topic.LAN: "Setup / LAN",
        Topic.QOS: "Setup / QoS",
        Topic.BLOCK_SITES: "Security / Site blocking",
        Topic.BLOCK_SERVICES: "Security / Service blocking",
        Topic.EMAIL: "Security / Email",
        Topic.FIRMWARE: "Administration / Firmware",
        Topic.PASSWORD: "Administration / Password",
        Topic.BACKUP: "Administration / Backup",
    }
    screenshots = {v.id for v in catalog.seed.views if v.evidence == "screenshot" and v.sections}
    rows: list[SidebarEvidence] = []
    for group in sidebar.groups:
        labels: list[Topic | Literal["Basic Settings"]] = list(group.labels)
        if group.inferred_usb:
            labels.append(Topic.READYSHARE if group.inferred_usb == "ReadySHARE" else "Basic Settings")
        for index, label in enumerate(labels):
            view = related.get(label) if isinstance(label, Topic) else None
            titles = {f"{group.heading} / {label}", view}
            if isinstance(label, Topic) and label in aliases:
                titles.add(aliases[label])
            if label == Topic.READYSHARE:
                titles.update(("USB / Shared folders", "USB / Media"))
            pages = sorted({page for item in catalog.manual if item.view in titles for page in item.pages})
            advanced = group.heading == SectionName.ADVANCED
            reviewed = None
            if advanced and label == Topic.ADVANCED_WIRELESS and catalog.wireless:
                reviewed = catalog.wireless.visible_count
            elif catalog.monitoring:
                for display in catalog.monitoring.displays:
                    if display.view == f"{group.heading} / {label}":
                        reviewed = len(display.controls)
                        break
            rows.append(
                SidebarEvidence(
                    group=group.heading,
                    label=label,
                    source="static" if index < len(group.labels) else "inferred",
                    seen_in_safari=advanced and label in catalog.observed.items,
                    manual_pages=tuple(pages),
                    related_screenshot=view if view in screenshots else None,
                    reviewed_controls=reviewed,
                    hidden_by_flag=label in group.hidden_by_flag,
                    local_read="get_parental_controls"
                    if label == Topic.PARENTAL and "ParentalControl:1 / GetEnableStatus" in catalog.verified_soap
                    else None,
                )
            )
    return tuple(rows)


def review(catalog: Catalog) -> str:
    """Summarize related control evidence and identify menu entries without supporting material."""
    rows = sidebar_evidence(catalog)
    if not rows:
        return "# Advanced review\n\nNo Advanced sidebar in this capture. Use --advanced during navigation discovery.\n"
    hidden = [r for r in rows if r.hidden_by_flag]
    local = [r for r in rows if r.local_read]
    gaps = [
        r
        for r in rows
        if not (r.manual_pages or r.related_screenshot or r.reviewed_controls or r.hidden_by_flag or r.local_read)
    ]
    lines = [
        "# Advanced control review",
        "",
        f"Capture {catalog.captured.captured_at.isoformat()}",
        "",
        f"{len(rows)} labeled rows including {sum(r.source == 'inferred' for r in rows)} inferred. {len(gaps)} "
        "remain unclassified.",
        "Menu rows can share a destination. A related screenshot or manual page does not verify the "
        "destination or its controls.",
        "Safari confirmation refers to the earlier Advanced Setup menu only.",
        "",
        "## Missing control evidence",
        "",
    ]
    lines.extend(f"- {r.group} / {r.label}" for r in gaps)
    if hidden:
        lines.extend(
            [
                "",
                "## Hidden by current menu flags",
                "",
                "These rows start hidden and the recognized display conditions are false. This does not "
                "establish feature support.",
                "",
            ]
        )
        lines.extend(f"- {r.group} / {r.label}" for r in hidden)
    if local:
        lines.extend(["", "## External menu with a local status read", ""])
        lines.extend(
            f"- {r.group} / {r.label} — `{r.local_read}` reads the local switch only. The provider page was not opened."
            for r in local
        )
    lines.extend(
        [
            "",
            "## All recognized rows",
            "",
            "| Group | Label | Source | Safari menu | Related manual pages | Related screenshot view | "
            "Reviewed controls |",
            "|---|---|---|---|---|---|---:|",
        ]
    )
    for row in rows:
        pages = ", ".join(map(str, row.manual_pages)) or "—"
        lines.append(
            f"| {row.group} | {row.label} | {row.source} | {'yes' if row.seen_in_safari else '—'} | {pages} | "
            f"{row.related_screenshot or '—'} | "
            f"{row.reviewed_controls if row.reviewed_controls is not None else '—'} |"
        )
    return "\n".join(lines) + "\n"
