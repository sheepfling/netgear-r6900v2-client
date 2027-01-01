# Network diagnostics and configuration backups

Use the existing local router configuration. Keep the server and results on
a trusted machine. The examples assume verified HTTPS. With a self-signed
router certificate, `verify=False` on a Python client or `--insecure` on the CLI
disables server identity checks. That also affects administrator credentials
and any configuration downloaded through the connection.

## Diagnostics

| Python client | CLI command after `netgear` | Interpretation |
|---|---|---|
| `network_topology()` | `topology` | Logical LAN, upstream gateway, static routes, DHCP pool, reservations and attached clients. |
| `detect_double_nat()` | `double-nat` | Local WAN address scope and routing role. Private or shared addresses suggest possible upstream translation. |
| `check_wan_health()` | `wan-health` | Link speed, duplex, addressing, resolver presence and local issues. No external probes. |
| `get_firewall_rules()` | `firewall-rules` | WAN policy, static forwards, port triggers, UPnP mappings, site and service blocking and the shared schedule. |
| `list_dhcp_leases()` | `dhcp-leases` | Latest logged assignments correlated with attached clients. Active lease state and expiry unknown. |
| `monitoring.get_dhcp_history()` | `dhcp-history` | Assignment events, in log order with repeated events preserved. Includes private MAC and IPv4 addresses. |

Each operation collects sequential observations. Changes during collection
can produce inconsistencies. A failed component read fails the operation.
The [interface table](interfaces.md) lists REST and MCP equivalents.

- A client matches a reservation when its MAC and IPv4 address identify
  one row. A partial or ambiguous match is a conflict. The device label can
  differ. Reservations with no connected device remain visible in `dhcp`.
- The lease report groups logged assignments by IP and selects the latest
  router-local time. A matching IP and MAC produces `matched`. A partial match
  produces `conflict`. Tied latest identities or multiple related clients
  produce `ambiguous`. No related attached client produces `not_seen`.
  Attached devices without log evidence are omitted. Router clock changes or
  missing events can make the latest observation stale.
- Assignment history counts unrecognized DHCP lines in `unparsed`. Log
  retention and logging preferences limit coverage. The history cannot tell
  whether a lease has expired. `get_wan_lease()` on the monitoring client
  describes the upstream lease only.
- `possible` requires upstream verification. Neither a private WAN nor a
  public WAN proves the number of translations upstream. A WAN health result
  of `ready` means local checks passed. Internet reachability remains unknown.
- Treat hostnames, keywords and service names as untrusted text. Forwarding
  summaries omit protocol. The rule inventory cannot verify enforcement.

## Read and compare settings

```python
from netgear import NetgearClient, RouterConfig

with NetgearClient(RouterConfig.load()) as router:
    current = router.get_configuration()
    assessment = router.detect_double_nat()

print(assessment.result)
```

`ConfigurationSnapshot` collects role, Ethernet settings, DDNS, DHCP,
static routes, primary, guest and advanced wireless settings, and firewall
rules. Use `model_dump_json()` and `ConfigurationSnapshot.model_validate_json()`
for a private local comparison. It omits credentials, SSIDs and session data.
It still includes network identifiers, labels, policy content and dynamic UPnP
mappings. Store it privately. It cannot be used as a native restore file.

For an existing `NetworkRequest`, `router.plan_network_changes(request)` uses
the same preview as `netgear network-plan`. It submits no changes.

## Native backup

Choose a new filename in an existing owner-only directory. Treat the whole
archive as a secret. The SDK checks the reviewed Backup Settings control, the
exact local redirect, the binary response and the declared size. It never
follows arbitrary redirects, posts a restore form or overwrites an existing file.

```python
from pathlib import Path

from netgear import AsyncNetgearClient, BackupReceipt, RouterConfig


async def save_backup(destination: Path) -> BackupReceipt:
    async with AsyncNetgearClient(RouterConfig.load()) as router:
        return await router.backup_router_config(destination)
```

The blocking client takes the same `.cfg` destination. On macOS the file is
created with mode `0600`. The receipt contains byte count and SHA-256 digest.
The live R6900v2 test verified a temporary download, owner-only permissions and
the file digest, then removed the test archive. The firmware's restore behavior
has not been tested. Factory reset is unsupported.

### Check a native archive before a restore

Use `router.check_restore(source, receipt)` with the private file and its
independently trusted receipt. The async client takes the same arguments
with `await`. This checks owner-only file access, size, digest, target model,
firmware and the current upload form. It does not send archive bytes or
execute a restore. The result contains the target and file size, with
`compatibility="unverified"`. The receipt cannot prove which device created
the file. A hardware check used a fresh private backup and removed it after
the check. A later restore repeats the checks before submission.

## Maintenance

Use an authenticated sync or async client in a reviewed maintenance job.
These SDK methods require explicit `confirm=True` and check the target
address, model and firmware. One live reboot returned HTTP 200. After reconnecting to the router LAN,
a new session confirmed reduced uptime, WAN readiness, an empty forwarding
table and no differences across the modeled settings. Restore and DDNS
forms were parsed live. Their submissions used simulated responses only.
Keep HTTP traces disabled. Session URLs, account fields and archives are private.

- `router.reboot(confirm=True)` submits once. Reconnect in a new session
  and check identity, uptime and WAN health.
- `router.restore_router_config(source, receipt, confirm=True)` reads an
  owner-only native `.cfg` file and checks the size and digest against a
  separately trusted backup receipt. The receipt cannot establish device
  provenance or compatibility. Use a known backup from this device and
  firmware. Have local recovery access ready, since credentials and LAN
  addressing may change. Check the expected settings after recovery.
- `router.apply_ddns(change, expected=before, confirm=True)` checks a fresh
  `router.settings.get_ddns_status()` against the supplied baseline. Use
  `DdnsChange(provider="no_ip", enabled=True, account=account)` with a
  `DdnsAccount` containing hostname, username and password. DynDNS uses
  `"dyndns"`. To disable the selected provider omit the account and set
  `enabled=False`. The SDK checks the provider and switch only. It cannot
  verify credentials or provider updates, or register a new account.

Reboot and restore return `MaintenanceSubmission` with verification pending.
Even a normal HTTP response can contain an error. On a timeout or unexpected
result inspect state before retrying. Neither method retries automatically.
No direct disruptive routes were added to the REST or MCP interfaces.

### Read-only recovery comparison

Capture a baseline before a reviewed maintenance operation. Open a fresh
session after reconnecting. Both sessions below perform reads only.

```python
from netgear import NetgearClient, RouterConfig

config = RouterConfig.load()
with NetgearClient(config) as router:
    before = router.observe_recovery()
    expected = router.get_configuration()

# After reconnecting, use the settings you expect to find as the baseline.
with NetgearClient(config) as router:
    after = router.observe_recovery()
    actual = router.get_configuration()

report = after.compare(before, expected=expected, actual=actual)
print(report.uptime_decreased, report.wan.state, report.changed_sections)
```

For restore, use a snapshot from the time of the trusted backup as
`expected`. Omit both snapshots for an uptime and WAN check alone.
`changed_sections` is then `None`. An empty tuple means the modeled settings
matched, excluding dynamic UPnP mappings. Keep both snapshots private.
Credentials, SSIDs and unmodeled settings cannot be verified this way.

The comparison requires a later timestamp and matching address, model
and firmware. These checks cannot distinguish replacement hardware with
the same profile. A decrease in system uptime suggests a restart. Long
delays can hide one. WAN readiness reflects local status only.

Use a wired LAN connection for disruptive maintenance when possible.
A Mac may automatically join another saved Wi-Fi network while the router
restarts. Confirm you are back on the intended LAN before reconnecting,
especially when using an unverified self-signed certificate. Do not repeat
a reboot or restore simply because the router stopped responding.
