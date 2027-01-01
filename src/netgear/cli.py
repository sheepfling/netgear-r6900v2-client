"""Local commands for the configured router and offline evidence."""

import asyncio
import os
from collections.abc import Callable
from getpass import getpass
from pathlib import Path
from typing import Annotated, Final, Literal

import typer
import uvicorn
from lxml import etree
from playwright.async_api import Error as PlaywrightError
from pydantic import BaseModel, SecretStr, TypeAdapter

from . import AsyncNetgearClient, Device, RouterError, RouterService, catalog
from ._network import parse_channel
from ._sync import SyncRouterService, read_home
from .api import create_api
from .audit import audit
from .client import NetgearClient
from .config import API_TOKEN, RouterConfig
from .dhcp import DhcpReservation
from .discovery import discover as observe
from .firewall import ForwardPreset, PortForward
from .jobs import JobDispatcher
from .mcp import create_mcp
from .navigation import observe_navigation, write_atomic
from .network_plan import NetworkRequest
from .pages import crawl, summarize_forms
from .routing import StaticRoute
from .wifi_plan import WifiRequest

__all__ = ["app"]

app: Final[typer.Typer] = typer.Typer(pretty_exceptions_enable=False, no_args_is_help=True)
# Typer reads the Annotated metadata directly to build a boolean flag.
Insecure = Annotated[bool, typer.Option("--insecure", help="Skip TLS verification on a trusted LAN.")]


def _credentials(host: str | None = None, username: str | None = None) -> RouterConfig:
    """Resolve one validated configuration without exposing invalid input."""
    try:
        return RouterConfig.load(host=host, username=username)
    except ValueError:
        raise RouterError("Set a private LAN ADDRESS, USERNAME and PASSWORD in .env or the environment.") from None


def _client(insecure: bool, host: str | None = None, username: str | None = None) -> AsyncNetgearClient:
    return AsyncNetgearClient(_credentials(host, username), verify=not insecure)


def _service(insecure: bool) -> SyncRouterService:
    """Create a blocking service for one CLI command."""
    config = _credentials()
    return SyncRouterService(lambda: NetgearClient(config, verify=not insecure))


def _async_service(insecure: bool) -> RouterService:
    """Resolve the configured target once for the lifetime of the interface."""
    config = _credentials()
    return RouterService(lambda: AsyncNetgearClient(config, verify=not insecure))


async def _run(insecure: bool, *, management: bool, output: Path, host: str | None, username: str | None) -> None:
    try:
        async with _client(insecure, host, username) as router:
            report = await observe(router, management=management)
            output.mkdir(parents=True, exist_ok=True)
            target = output / "endpoints.json"
            write_atomic(target, report.model_dump_json(indent=2) + "\n")
            if report.unavailable:
                typer.echo(
                    "GetAttachDevice2 returned invalid XML. Using basic link data without band details.",
                    err=True,
                )
            typer.echo(f"Verified {len(report.operations)} operations. Saved {target}")
    except (RouterError, OSError) as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(1) from None


def _fail(error: RouterError | ValueError) -> None:
    typer.echo(str(error) if isinstance(error, RouterError) else "Invalid router address.", err=True)
    raise typer.Exit(1) from None


@app.command()
def status(insecure: Insecure = False, json_output: Annotated[bool, typer.Option("--json")] = False) -> None:
    """Print model, firmware and attached device count."""
    try:
        result = _service(insecure).get_status()
        if json_output:
            typer.echo(result.model_dump_json())
        else:
            typer.echo(f"Model: {result.router.model}\nFirmware: {result.router.firmware}")
            typer.echo(f"Attached devices: {result.attached_devices}")
    except (RouterError, ValueError) as error:
        _fail(error)


@app.command()
def info(insecure: Insecure = False, json_output: Annotated[bool, typer.Option("--json")] = False) -> None:
    """Print router model and firmware."""
    try:
        result = _service(insecure).get_system_info()
        typer.echo(result.model_dump_json() if json_output else f"Model: {result.model}\nFirmware: {result.firmware}")
    except (RouterError, ValueError) as error:
        _fail(error)


@app.command()
def network_plan(
    source: Annotated[Path, typer.Argument(exists=True, dir_okay=False)], insecure: Insecure = False
) -> None:
    """Preview a JSON DHCP reservation or static NAT rule without applying changes."""
    _network(source, insecure, verify=False)


@app.command()
def network_verify(
    source: Annotated[Path, typer.Argument(exists=True, dir_okay=False)], insecure: Insecure = False
) -> None:
    """Compare a network request to current DHCP and forwarding summaries without applying changes."""
    _network(source, insecure, verify=True)


def _network(source: Path, insecure: bool, *, verify: bool) -> None:
    """Validate the request before contacting the configured router."""
    try:
        request = NetworkRequest.model_validate_json(source.read_bytes())
    except (ValueError, OSError):
        raise typer.BadParameter(
            "Invalid network plan. Check the operation, expected rows, address, MAC, protocol and port ranges."
        ) from None
    try:
        service = _service(insecure)
        result = service.verify_network(request) if verify else service.plan_network(request)
        typer.echo(result.model_dump_json(indent=2))
    except (RouterError, ValueError) as error:
        _fail(error)


@app.command("wifi-verify", help="Compare both radio switches with Advanced Wireless and check requested preferences.")
@app.command("wifi-plan", help="Preview radio, channel and password rotation preferences without applying changes.")
def wifi_preferences(
    ctx: typer.Context,
    radio_2_4: Annotated[Literal["on", "off"] | None, typer.Option("--radio-2-4")] = None,
    radio_5: Annotated[Literal["on", "off"] | None, typer.Option("--radio-5")] = None,
    channel_2_4: Annotated[str | None, typer.Option("--channel-2-4")] = None,
    channel_5: Annotated[str | None, typer.Option("--channel-5")] = None,
    smart_connect: Literal["on", "off"] | None = None,
    rotate_password: Literal["2.4", "5", "both"] | None = None,
    insecure: Insecure = False,
) -> None:
    """Preview radio and primary password changes. No password input or router writes."""

    def switch(value: str | None) -> bool | None:
        """Preserve omitted switches and decode explicit on/off selections."""
        return None if value is None else value == "on"

    try:
        request = WifiRequest(
            radio_2_4=switch(radio_2_4),
            radio_5=switch(radio_5),
            channel_2_4=parse_channel(channel_2_4) if channel_2_4 is not None else None,
            channel_5=parse_channel(channel_5) if channel_5 is not None else None,
            smart_connect=switch(smart_connect),
            rotate_password=rotate_password,
        )
    except ValueError:
        raise typer.BadParameter("Use Auto or a channel number for the selected band.") from None
    try:
        service = _service(insecure)
        result = service.verify_wifi(request) if ctx.info_name == "wifi-verify" else service.plan_wifi(request)
        typer.echo(result.model_dump_json(indent=2))
    except (RouterError, ValueError) as error:
        _fail(error)


@app.command()
def devices(
    action: Annotated[Literal["list", "inventory"], typer.Argument()] = "list",
    insecure: Insecure = False,
    json_output: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Print the local device inventory."""
    try:
        if action == "inventory":
            inventory = _service(insecure).get_device_inventory()
            typer.echo(inventory.model_dump_json(indent=None if json_output else 2))
            return
        attached = _service(insecure).list_devices()
        if json_output:
            typer.echo(TypeAdapter(list[Device]).dump_json(attached).decode())
            return
        typer.echo(f"Attached devices: {len(attached)}")
        typer.echo("IP\tMAC\tName")
        for device in attached:
            typer.echo(f"{device.ip}\t{device.mac}\t{device.name!r}")
    except (RouterError, ValueError) as error:
        _fail(error)


@app.command()
def api(insecure: Insecure = False, port: Annotated[int, typer.Option(ge=1, le=65535)] = 8000) -> None:
    """Serve the authenticated API on IPv4 loopback only."""
    try:
        token = SecretStr(os.getenv(API_TOKEN, ""))
        server = create_api(_async_service(insecure), token)
    except (RouterError, ValueError) as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(1) from None
    uvicorn.run(server, host="127.0.0.1", port=port, access_log=False, proxy_headers=False)


@app.command()
def mcp(
    insecure: Insecure = False,
    target_only: Annotated[
        bool, typer.Option("--target-only", help="Expose only the focused network management tools.")
    ] = False,
    job_policy: Annotated[
        Path | None, typer.Option("--job-policy", help="Enable protected jobs with an operator-owned Semaphore policy.")
    ] = None,
    backup_file: Annotated[
        Path | None,
        typer.Option(
            "--backup-file", help="Preauthorize one backup to a new absolute .cfg file in a private directory."
        ),
    ] = None,
) -> None:
    """Start the local stdio MCP server."""
    try:
        jobs = (
            JobDispatcher(job_policy, SecretStr(os.getenv("NETGEAR_SEMAPHORE_TOKEN", "")))
            if job_policy is not None
            else None
        )
        create_mcp(_async_service(insecure), target_only=target_only, backup_file=backup_file, jobs=jobs).run(
            transport="stdio"
        )
    except RouterError as error:
        _fail(error)


@app.command()
def discover(
    mode: Annotated[Literal["navigation", "soap", "audit"] | None, typer.Argument()] = None,
    interactive: bool = False,
    refresh: bool = False,
    header: bool = False,
    advanced: Annotated[
        bool,
        typer.Option("--advanced", help="Also verify the header and read static Advanced menu labels."),
    ] = False,
    read_only: Annotated[bool, typer.Option("--read-only")] = False,
    output: Path = Path("research"),
    host: str | None = None,
    username: str | None = None,
    insecure: Insecure = False,
) -> None:
    """Validate known read operations and write a sanitized registry."""
    if not read_only:
        raise typer.BadParameter("Specify --read-only for discovery.")
    if mode == "navigation":
        try:
            if interactive:
                config = RouterConfig.model_validate(
                    {
                        "address": host or "10.0.0.1",
                        "username": username or "admin",
                        "password": getpass("Router password: "),
                    }
                )
            else:
                config = _credentials(host, username)
            result = asyncio.run(
                observe_navigation(
                    str(config.address),
                    config.username,
                    config.password.get_secret_value(),
                    output,
                    verify=not insecure,
                    refresh=refresh,
                    header=header,
                    advanced=advanced,
                )
            )
        except (RouterError, PlaywrightError, OSError, ValueError, etree.LxmlError):
            typer.echo(
                "Navigation failed. Check router, credentials, TLS and Playwright installation.",
                err=True,
            )
            raise typer.Exit(1) from None
        if result.sidebar:
            count = sum(len(group.labels) for group in result.sidebar.groups)
            typer.echo(f"Recognized {count} static Advanced submenu labels.")
        typer.echo(f"Captured {len(result.menu.items)} BASIC labels in {output / 'navigation.json'}")
        return
    if interactive or refresh or header or advanced:
        raise typer.BadParameter("Interactive, refresh, header and advanced options require navigation.")
    if mode == "audit":
        if host or username:
            raise typer.BadParameter("Audit uses only the configured router.")
        try:
            report = asyncio.run(audit(_async_service(insecure)))
            write_atomic(output / "read-audit.json", report.model_dump_json(indent=2) + "\n")
            write_atomic(output / "read-audit.md", report.markdown())
        except (RouterError, OSError, ValueError):
            typer.echo("Audit failed. Check router access and output directory.", err=True)
            raise typer.Exit(1) from None
        typer.echo(report.summary())
        for name, row in report.reads.items():
            if row.state != "ok":
                typer.echo(f"{name} — {row.state}")
        typer.echo(f"Saved {output / 'read-audit.md'} and {output / 'read-audit.json'}")
        if not report.ok:
            raise typer.Exit(1)
        return
    asyncio.run(_run(insecure, management=mode == "soap", output=output, host=host, username=username))


@app.command()
def forms(page: Annotated[Path, typer.Argument(exists=True, dir_okay=False)]) -> None:
    """Summarize controls in an offline HTML file."""
    try:
        typer.echo(summarize_forms(page).model_dump_json(indent=2))
    except (OSError, etree.LxmlError, ValueError):
        typer.echo("Unable to parse HTML file.", err=True)
        raise typer.Exit(1) from None


@app.command("crawl")
def crawl_pages(
    directory: Annotated[Path, typer.Argument(exists=True, file_okay=False)],
    output: Path = Path("research/pages.json"),
) -> None:
    """Inventory a directory of saved HTML pages offline."""
    try:
        report = crawl(directory)
        if not report.pages:
            raise ValueError("No readable HTML pages found.")
        if output.suffix.lower() != ".json" or output.is_symlink():
            raise ValueError("Choose a regular JSON output path.")
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(report.model_dump_json(indent=2) + "\n", encoding="utf-8")
    except ValueError as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(1) from None
    except OSError:
        typer.echo("Unable to read the directory or write the report.", err=True)
        raise typer.Exit(1) from None
    typer.echo(f"Parsed {len(report.pages)} pages, skipped {len(report.skipped)}.")


@app.command()
def home(insecure: Insecure = False) -> None:
    """Read the HTTPS home menu and print recognized labels as JSON."""
    try:
        config = _credentials()
        menu = read_home(str(config.address), config.username, config.password.get_secret_value(), verify=not insecure)
    except (RouterError, ValueError, etree.LxmlError):
        typer.echo("Cannot read router home. Check .env, HTTPS and router model.", err=True)
        raise typer.Exit(1) from None
    typer.echo(menu.model_dump_json(indent=2))


def _database(
    action: str,
    *,
    source: Path | None = None,
    router: str = "netgear",
    revision: int | None = None,
    page: str | None = None,
) -> None:
    """Keep database dependencies outside the base SDK and offline file workflow."""
    try:
        from .persistence.cli import execute  # noqa: PLC0415 - optional database extra
    except ImportError:
        typer.echo("Install nighthawk-sdk[database] to use database commands.", err=True)
        raise typer.Exit(1) from None
    try:
        typer.echo(execute(action, source=source, router=router, revision=revision, page=page))
    except ValueError as error:
        typer.echo(str(error), err=True)
        raise typer.Exit(1) from None


@app.command("db")
def database(action: Annotated[Literal["init", "upgrade", "status", "info"], typer.Argument()]) -> None:
    """Initialize, upgrade or inspect the offline discovery database."""
    _database(action)


@app.command("catalog")
def catalog_command(
    mode: Annotated[
        Literal[
            "update",
            "coverage",
            "controls",
            "review",
            "import",
            "export",
            "history",
            "pages",
            "endpoints",
            "fields",
            "evidence",
        ],
        typer.Argument(),
    ],
    source: Annotated[Path | None, typer.Argument()] = None,
    output: Path = Path("research"),
    router: str | None = None,
    revision: Annotated[int | None, typer.Option(ge=1)] = None,
    page: str | None = None,
    db: Annotated[bool, typer.Option("--db", help="Store an update or query stored controls.")] = False,
) -> None:
    """Manage saved evidence or import and query offline database revisions."""
    query = db or router is not None or revision is not None or page is not None
    if (source is not None) != (mode == "import"):
        raise typer.BadParameter("Only import requires a catalog JSON path.")
    if mode in ("coverage", "review") and query:
        raise typer.BadParameter("Use file options for this report.")
    if page is not None and mode not in ("pages", "controls", "fields", "evidence"):
        raise typer.BadParameter("This operation does not accept a page.")
    if revision is not None and mode in ("history", "import", "update"):
        raise typer.BadParameter("This operation does not accept a revision.")
    if mode not in ("update", "coverage", "controls", "review") or (query and mode == "controls"):
        _database(mode, source=source, router=router if router is not None else "netgear", revision=revision, page=page)
        return
    try:
        if mode == "update":
            catalog.update(output)
            if query:
                _database("import", source=output / "catalog.json", router=router if router is not None else "netgear")
            else:
                typer.echo(f"Updated {output / 'catalog.json'} and reports in {output}")
        else:
            saved = catalog.Catalog.model_validate_json((output / "catalog.json").read_bytes())
            typer.echo(
                {
                    "controls": catalog.controls,
                    "coverage": catalog.coverage,
                    "review": catalog.review,
                }[mode](saved),
                nl=False,
            )
    except (ValueError, OSError):
        typer.echo("Missing or invalid catalog evidence. Check docs and navigation.json.", err=True)
        raise typer.Exit(1) from None


@app.command()
def readyshare(json_output: Annotated[bool, typer.Option("--json")] = False) -> None:
    """Check guest HTTP availability without opening a USB file."""
    try:
        result = _service(False).get_readyshare_status()
        if json_output:
            typer.echo(result.model_dump_json())
        else:
            typer.echo(f"ReadySHARE guest HTTP: {result.state} (status {result.http_status or 'unavailable'})")
    except (RouterError, ValueError) as error:
        _fail(error)


def _register_read(name: str, read: Callable[[SyncRouterService], BaseModel]) -> None:
    """Register a JSON command using the corresponding public service method."""

    @app.command(name, help=read.__doc__)
    def run(
        insecure: Insecure = False,
        json_output: Annotated[bool, typer.Option("--json", help="Emit compact JSON.")] = False,
    ) -> None:
        try:
            result = read(_service(insecure))
            typer.echo(result.model_dump_json(indent=None if json_output else 2))
        except (RouterError, ValueError) as error:
            _fail(error)


_register_read("upnp", SyncRouterService.get_upnp_status)
_register_read("port-triggering", SyncRouterService.get_port_triggering)
_register_read("wan-lease", SyncRouterService.get_wan_lease)
_register_read("firewall", SyncRouterService.get_firewall_status)
_register_read("wps", SyncRouterService.get_wps_status)
_register_read("ipv6", SyncRouterService.get_ipv6_status)
_register_read("vpn", SyncRouterService.get_vpn_status)
_register_read("site-blocking", SyncRouterService.get_site_blocking)
_register_read("service-blocking", SyncRouterService.get_service_blocking)
_register_read("blocking-schedule", SyncRouterService.get_blocking_schedule)
_register_read("wireless-guest", SyncRouterService.get_guest_wireless)
_register_read("qos-settings", SyncRouterService.get_qos_settings)
_register_read("traffic-meter", SyncRouterService.get_traffic_meter)
_register_read("topology", SyncRouterService.network_topology)
_register_read("double-nat", SyncRouterService.detect_double_nat)
_register_read("wan-health", SyncRouterService.check_wan_health)
_register_read("firewall-rules", SyncRouterService.get_firewall_rules)
_register_read("dhcp-leases", SyncRouterService.list_dhcp_leases)
_register_read("dhcp-history", SyncRouterService.get_dhcp_history)
_register_read("internet", SyncRouterService.get_internet_settings)
_register_read("wireless-primary", SyncRouterService.get_primary_wireless)
_register_read("wireless-advanced", SyncRouterService.get_advanced_wireless)
_register_read("ntp", SyncRouterService.get_ntp_status)
_register_read("dns", SyncRouterService.get_dns_status)
_register_read("ddns", SyncRouterService.get_ddns_status)
_register_read("email", SyncRouterService.get_email_status)
_register_read("vlan", SyncRouterService.get_vlan_status)
_register_read("led", SyncRouterService.get_led_status)
_register_read("access-control", SyncRouterService.get_access_control)
_register_read("operation-mode", SyncRouterService.get_operation_mode)
_register_read("web-management", SyncRouterService.get_web_management)
_register_read("parental-controls", SyncRouterService.get_parental_controls)
_register_read("wan", SyncRouterService.get_wan_status)
_register_read("lan", SyncRouterService.get_lan_status)
_register_read("wireless", SyncRouterService.get_wireless_status)
_register_read("access", SyncRouterService.get_access_status)
_register_read("resources", SyncRouterService.get_resources)
_register_read("qos", SyncRouterService.get_qos_status)
_register_read("traffic", SyncRouterService.get_traffic_status)
_register_read("links", SyncRouterService.get_links_status)
_register_read("filter", SyncRouterService.get_filter_status)
_register_read("limit", SyncRouterService.get_limit_status)


@app.command()
def stats(
    group: Annotated[
        Literal["system", "interfaces", "ethernet", "wireless", "traffic"], typer.Argument()
    ] = "interfaces",
    insecure: Insecure = False,
    json_output: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Read a single statistics sample or the SOAP traffic history."""
    try:
        service = _service(insecure)
        result = service.get_traffic_status() if group == "traffic" else service.get_statistics().select(group)
        typer.echo(result.model_dump_json(indent=None if json_output else 2))
    except (RouterError, ValueError) as error:
        _fail(error)


@app.command()
def logs(
    action: Annotated[Literal["list", "categories", "export"], typer.Argument()] = "list",
    insecure: Insecure = False,
    json_output: Annotated[bool, typer.Option("--json")] = False,
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="New JSON file for export. Defaults to stdout."),
    ] = None,
) -> None:
    """Show sanitized log events or category settings. Export never includes raw messages."""
    if output is not None and action != "export":
        raise typer.BadParameter("--output requires logs export")
    try:
        service = _service(insecure)
        result = service.get_log_categories() if action == "categories" else service.list_logs()
        data = result.model_dump_json(indent=None if json_output else 2)
        if output is None:
            typer.echo(data)
        else:
            with os.fdopen(
                os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8"
            ) as stream:
                stream.write(data + "\n")
    except OSError:
        typer.echo("Cannot create export. Choose a new file in a writable directory.", err=True)
        raise typer.Exit(1) from None
    except (RouterError, ValueError) as error:
        _fail(error)


@app.command()
def dhcp(
    action: Annotated[Literal["settings", "reservations"], typer.Argument()],
    insecure: Insecure = False,
    json_output: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Read LAN DHCP settings or configured reservations."""
    try:
        service = _service(insecure)
        indent = None if json_output else 2
        if action == "settings":
            typer.echo(service.get_dhcp_settings().model_dump_json(indent=indent))
        else:
            reservations = service.list_dhcp_reservations()
            typer.echo(TypeAdapter(list[DhcpReservation]).dump_json(reservations, indent=indent).decode())
    except (RouterError, ValueError) as error:
        _fail(error)


@app.command()
def routes(insecure: Insecure = False, json_output: Annotated[bool, typer.Option("--json")] = False) -> None:
    """Read the current static route list."""
    try:
        records = _service(insecure).list_static_routes()
        typer.echo(TypeAdapter(list[StaticRoute]).dump_json(records, indent=None if json_output else 2).decode())
    except (RouterError, ValueError) as error:
        _fail(error)


@app.command("forward-presets")
def forward_presets(insecure: Insecure = False, json_output: Annotated[bool, typer.Option("--json")] = False) -> None:
    """Read the firmware's built-in forwarding templates without activating them."""
    try:
        records = _service(insecure).list_forward_presets()
        typer.echo(TypeAdapter(list[ForwardPreset]).dump_json(records, indent=None if json_output else 2).decode())
    except (RouterError, ValueError) as error:
        _fail(error)


@app.command("port-forwards")
def port_forwards(insecure: Insecure = False, json_output: Annotated[bool, typer.Option("--json")] = False) -> None:
    """Read configured port forwarding rules."""
    try:
        records = _service(insecure).list_port_forwards()
        typer.echo(TypeAdapter(list[PortForward]).dump_json(records, indent=None if json_output else 2).decode())
    except (RouterError, ValueError) as error:
        _fail(error)
