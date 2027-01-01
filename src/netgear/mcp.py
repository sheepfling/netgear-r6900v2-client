"""Local diagnostics, optional backup and approved Semaphore tasks over MCP stdio."""

import os
from pathlib import Path

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

from .backup import BackupReceipt
from .jobs import JobDispatcher
from .services import RouterService, read_operations
from .soap import RouterError

__all__ = ["create_mcp"]


def _check_destination(path: Path) -> None:
    """Require a new file in an existing owner-only directory without symlink traversal."""
    try:
        parent = path.parent.stat()
        if (
            path.is_absolute()
            and path.suffix.lower() == ".cfg"
            and path.parent.is_dir()
            and path.parent.resolve(strict=True) == path.parent
            and parent.st_uid == os.getuid()
            and not parent.st_mode & 0o077
            and not path.exists()
            and not path.is_symlink()
        ):
            return
    except (OSError, RuntimeError):
        pass
    raise RouterError("Choose a new absolute .cfg path in a private, owner-only directory.")


def create_mcp(
    service: RouterService,
    *,
    target_only: bool = False,
    backup_file: Path | None = None,
    jobs: JobDispatcher | None = None,
) -> FastMCP:
    """Bind tools to one router. Only the server operator may supply a backup destination."""
    server = FastMCP("Nighthawk", log_level="WARNING")
    reads = ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=False)
    targets = (
        ("network_topology", service.network_topology),
        ("router_info", service.get_system_info),
        ("detect_double_nat", service.detect_double_nat),
        ("list_connected_clients", service.list_devices),
        ("list_dhcp_leases", service.list_dhcp_leases),
        ("list_dhcp_reservations", service.list_dhcp_reservations),
        ("get_dns_settings", service.get_dns_status),
        ("get_wifi_status", service.get_wireless_status),
        ("get_firewall_rules", service.get_firewall_rules),
        ("check_wan_health", service.check_wan_health),
        ("plan_network_changes", service.plan_network),
    )
    for name, operation in targets:
        server.add_tool(operation, name=name, annotations=reads, structured_output=True)
    if not target_only:
        registered = {name for name, _ in targets}
        for operation in (
            *read_operations(service),
            service.plan_network,
            service.verify_network,
            service.plan_wifi,
            service.verify_wifi,
        ):
            if operation.__name__ not in registered:
                server.add_tool(operation, annotations=reads, structured_output=True)

    if backup_file is not None:
        used = False
        destination = backup_file
        _check_destination(destination)

        async def backup_router_config() -> BackupReceipt:
            """Save one sensitive native archive to the operator's fixed file. Return size and digest only."""
            nonlocal used
            if used:
                raise RouterError("Backup authorization has already been used.")
            _check_destination(destination)
            used = True
            return await service.backup_router_config(destination)

        server.add_tool(
            backup_router_config,
            annotations=ToolAnnotations(
                readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False
            ),
            structured_output=True,
        )
    if jobs is not None:
        for job in (
            jobs.apply_dhcp_reservation,
            jobs.configure_ip_passthrough,
            jobs.change_firewall_rules,
            jobs.restore_router_config,
        ):
            server.add_tool(
                job,
                annotations=ToolAnnotations(
                    readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=True
                ),
                structured_output=True,
            )
    return server
