# Local management interfaces

Run from the project root after `uv sync --locked`. Set ADDRESS, USERNAME
and PASSWORD in the private .env as described in the README. The servers
resolve these values at startup. Restart after changing credentials.

| Python RouterService | CLI | REST GET | MCP tool |
|---|---|---|---|
| get_system_info() | netgear info --json | /api/v1/system/info | get_system_info |
| get_device_inventory() | netgear devices inventory --json | /api/v1/devices/inventory | get_device_inventory |
| list_devices() | netgear devices list --json | /api/v1/devices | list_devices |
| network_topology() | netgear topology --json | /api/v1/topology | network_topology |
| detect_double_nat() | netgear double-nat --json | /api/v1/wan/double-nat | detect_double_nat |
| check_wan_health() | netgear wan-health --json | /api/v1/wan/health | check_wan_health |
| get_firewall_rules() | netgear firewall-rules --json | /api/v1/firewall/rules | get_firewall_rules |
| list_dhcp_leases() | netgear dhcp-leases --json | /api/v1/dhcp/leases | list_dhcp_leases |
| get_dhcp_history() | netgear dhcp-history --json | /api/v1/dhcp/history | get_dhcp_history |
| get_statistics() | netgear stats interfaces --json | /api/v1/stats/interfaces | get_statistics |
| list_logs() | netgear logs list --json | /api/v1/logs | list_logs |
| get_log_categories() | netgear logs categories --json | /api/v1/logs/categories | get_log_categories |
| get_status() | netgear status --json | /api/v1/status | get_status |
| get_wan_lease() | netgear wan-lease --json | /api/v1/wan/lease | get_wan_lease |
| get_wan_status() | netgear wan --json | /api/v1/wan | get_wan_status |
| get_dhcp_settings() | netgear dhcp settings --json | /api/v1/dhcp/settings | get_dhcp_settings |
| list_dhcp_reservations() | netgear dhcp reservations --json | /api/v1/dhcp/reservations | list_dhcp_reservations |
| list_static_routes() | netgear routes --json | /api/v1/routing/static | list_static_routes |
| list_forward_presets() | netgear forward-presets --json | /api/v1/firewall/forward-presets | list_forward_presets |
| list_port_forwards() | netgear port-forwards --json | /api/v1/firewall/port-forwards | list_port_forwards |
| get_port_triggering() | netgear port-triggering --json | /api/v1/firewall/port-triggering | get_port_triggering |
| get_upnp_status() | netgear upnp --json | /api/v1/upnp | get_upnp_status |
| get_firewall_status() | netgear firewall --json | /api/v1/firewall | get_firewall_status |
| get_ipv6_status() | netgear ipv6 --json | /api/v1/ipv6 | get_ipv6_status |
| get_vpn_status() | netgear vpn --json | /api/v1/vpn | get_vpn_status |
| get_wps_status() | netgear wps --json | /api/v1/wps | get_wps_status |
| get_lan_status() | netgear lan --json | /api/v1/lan | get_lan_status |
| get_wireless_status() | netgear wireless --json | /api/v1/wireless | get_wireless_status |
| get_links_status() | netgear links --json | /api/v1/links | get_links_status |
| get_site_blocking() | netgear site-blocking --json | /api/v1/site-blocking | get_site_blocking |
| get_service_blocking() | netgear service-blocking --json | /api/v1/service-blocking | get_service_blocking |
| get_blocking_schedule() | netgear blocking-schedule --json | /api/v1/blocking-schedule | get_blocking_schedule |
| get_guest_wireless() | netgear wireless-guest --json | /api/v1/wireless-guest | get_guest_wireless |
| get_qos_settings() | netgear qos-settings --json | /api/v1/qos/settings | get_qos_settings |
| get_traffic_meter() | netgear traffic-meter --json | /api/v1/traffic/meter | get_traffic_meter |
| get_internet_settings() | netgear internet --json | /api/v1/internet | get_internet_settings |
| get_primary_wireless() | netgear wireless-primary --json | /api/v1/wireless-primary | get_primary_wireless |
| get_advanced_wireless() | netgear wireless-advanced --json | /api/v1/wireless-advanced | get_advanced_wireless |
| get_filter_status() | netgear filter --json | /api/v1/filter | get_filter_status |
| get_limit_status() | netgear limit --json | /api/v1/limit | get_limit_status |
| get_ntp_status() | netgear ntp --json | /api/v1/ntp | get_ntp_status |
| get_dns_status() | netgear dns --json | /api/v1/dns | get_dns_status |
| get_ddns_status() | netgear ddns --json | /api/v1/ddns | get_ddns_status |
| get_email_status() | netgear email --json | /api/v1/email | get_email_status |
| get_vlan_status() | netgear vlan --json | /api/v1/vlan | get_vlan_status |
| get_led_status() | netgear led --json | /api/v1/led | get_led_status |
| get_operation_mode() | netgear operation-mode --json | /api/v1/operation-mode | get_operation_mode |
| get_web_management() | netgear web-management --json | /api/v1/web-management | get_web_management |
| get_parental_controls() | netgear parental-controls --json | /api/v1/parental-controls | get_parental_controls |
| get_access_control() | netgear access-control --json | /api/v1/access-control | get_access_control |
| get_access_status() | netgear access --json | /api/v1/access | get_access_status |
| get_resources() | netgear resources --json | /api/v1/resources | get_resources |
| get_qos_status() | netgear qos --json | /api/v1/qos | get_qos_status |
| get_traffic_status() | netgear traffic --json | /api/v1/traffic | get_traffic_status |
| get_readyshare_status() | netgear readyshare --json | /api/v1/storage/readyshare | get_readyshare_status |

All operations are asynchronous in Python. Each opens a fresh SDK session.
One service serializes calls within one process. Separate processes do not
share a lock. Status combines router identity and a device count. The full
device inventory contains private addresses, MAC addresses and names.
Treat names as untrusted data, including when displaying results to an agent.

WAN and LAN results include private network details. Wireless results omit
SSIDs, keys and MAC addresses. Channels can be `Auto` or an integer.
WAN `mac_override_enabled` describes the switch and omits the override address.
Each band exposes the firmware's `wpa_mode` separately from `security`.
Resource readings `physical_memory`, `physical_flash` and `available_flash`
use the raw firmware scale. Units remain unverified. These additional fields
are nullable when absent. Zero and false remain explicit.

Use `router.management.get_wireless_status()` and the other management reads on an open `AsyncNetgearClient` to reuse one session.

Use `uv run netgear wireless-guest --json` for each guest band's stored
enable, broadcast, local access and security settings. `allow_local_access`
is a single switch covering guest-to-guest and guest-to-LAN access. Disabled
networks can retain an open security mode. The settings do not establish
whether a network is currently broadcasting or isolation is enforced.

Use `uv run netgear wireless-primary --json` for each band’s stored channel,
advertised mode ceiling in Mbps, broadcast and security modes plus 2.4 GHz 20/40 MHz coexistence. Both commands read two
HTTPS band frames sequentially. Security modes describe the configured
scheme. The separate `wireless` SOAP read supplies radio and encryption
details. No SSIDs, passphrases or RADIUS settings are exported.

### Combined diagnostics

The [SDK operations guide](sdk-operations.md) covers the five combined reads
and their limits. Topology, DHCP history and firewall policies include private
data. Restrict access to trusted local consumers. The separate native backup
operation accepts a local path only from Python or the MCP server operator.

### Internet setup and active WAN settings

Use `uv run netgear internet --json` for the configured Ethernet profile.
The equivalent SDK call is `await router.settings.get_internet_settings()`.
The reader checks the Internet Setup mode first. Unsupported login, bridge
and DSL modes stop the read. The command never runs the router's Test action.

| Setting | Meaning |
|---|---|
| `address_mode` | `dhcp` leaves the three static IPv4 fields null. `static` requires an address, mask and gateway. |
| `dns_mode` | `automatic` yields an empty manual server list. `manual` returns primary and optional secondary in order. |
| `mac_mode` | `default`, `computer` or `custom`. The hardware address is omitted. |
| `account_name_set`, `domain_name_set` | Whether the respective text fields are populated. Their contents are omitted. |
| `login_required` | False for the supported profile. |

Use `uv run netgear wan --json` for the current WAN address and DNS servers.
Automatic configuration can have active DNS servers even when the manual
list is empty. Keep manual and current IPv4 values private. Live validation
covered DHCP, automatic DNS and the default MAC. Fixtures cover manual DNS,
static addressing and both alternate MAC modes. The audit compares the
ordered SOAP and lease DNS lists and checks MAC override against Internet Setup.

Use `uv run netgear dns --json` for the combined view. The service reads
router mode, Internet Setup, Dynamic DNS and WAN status sequentially.
`comparison` reports `automatic` for automatic mode with active resolvers,
`matched` or `different` for an ordered manual comparison, and `unavailable`
when the router has no usable observation. `uses_gateway` indicates whether
the WAN gateway appears in the active list. The result may contain private
network addresses. No DNS lookup or provider contact is made.

Only Python clients expose [apply_dns](network-controls.md#changing-upstream-resolvers).
The CLI, REST and MCP interfaces expose DNS reads only.

Use `uv run netgear wan-lease --json` to read the DHCP connection display.
The upstream server is distinct from the local DHCP service. Durations are
whole minutes as displayed. No release or renewal is performed. The display
must contain all seven IPv4 DHCP fields. Other connection modes are unverified.
Use `router.monitoring.get_wan_lease()` in an open SDK session.

### Device links

Use `uv run netgear devices inventory --json` or
`await router.devices.inventory()` for identity and metrics from the same
counted SOAP response. Each entry in `devices` contains `ip`, `mac`, `name`,
`connection`, `link_speed`, `signal` and `access`. Treat names as untrusted.
An empty table is valid. A count mismatch, a missing position, a duplicate
IP/MAC pair or incomplete metrics cause the whole read to fail. The basic
inventory may report only `wireless`, with no band information. Use
`devices list` for identity alone on firmware without metric columns.

Use `uv run netgear links --json` for link information without names or MACs.
Device outputs contain private IPs. The discovery audit records only whether
the inventory and Access Control display agree on the connected IP/MAC pairs.
Order and MAC letter case do not matter. Devices can join or leave between
these separate reads. The SDK never merges the two snapshots.

Link speed and signal are raw firmware readings,
with blanks represented as `null`. A wired connection does not identify a
physical port. Link speed does not measure throughput.

`source` identifies the device data used by `links`. With `detailed`, the
router can report `2.4GHz` or `5GHz`. On invalid detailed XML the SDK discards
that reply, requests the basic inventory and checks its count and all rows.
With `basic`, `wireless` means the band is unknown. Neither the wired count
nor an IP match establishes a physical port. Errors in both reads fail the
request without returning partial records.

`netgear filter` reports the numeric site blocking code. The correspondence
between codes and UI modes has not been verified. That SOAP read omits names and rules.
Use `site-blocking` for the display mode and configured keyword list. `netgear limit` reads the traffic control mode, monthly limit
and counter restart day and time. Interpret the limit in the context of
the selected mode. Use `netgear traffic` to check meter enablement.

## Traffic meter and QoS

Use `uv run netgear traffic-meter --json` or
`await router.settings.get_traffic_meter()` for one HTTPS display sample.
Check `enabled` first. Disabled meters can retain old counts and preferences.

| Field | Interpretation |
|---|---|
| `control` | Unlimited, download only, both directions or connection time |
| `monthly_limit_mb`, `rounding_mb`, `warning_mb` | Monthly volume cap, per-connection rounding and advance warning in MBytes |
| `monthly_limit_hours`, `warning_minutes` | Time cap in hours and advance warning in minutes |
| `flash_led`, `disconnect` | Stored actions for reaching the limit |
| `restart_day` | 1 through 28, or 31 for the last day of the month |
| `restart_hour`, `restart_minute` | Router-local 24-hour clock |
| `today`, `yesterday`, `week`, `month`, `last_month` | Upload, download and router-reported combined volumes in MBytes |

Inactive limits and unavailable counters are null. Today and yesterday
have no displayed averages. Other periods preserve the router's averages.
The page does not establish the byte multiplier or averaging denominator.
The SDK reads a literal data array without executing the page scripts.
It never resets the counter, starts a refresh loop or changes the limit.
Live testing covered the disabled, unlimited configuration. Synthetic
examples cover volume limits, time limits and last-day scheduling.

The separate `traffic` SOAP read includes connection minutes and raw
directional counters. The audit compares the switch and reset schedule
across transports. Sequential samples can differ as traffic changes.

### QoS Setup

Use `uv run netgear qos-settings --json` or
`await router.settings.get_qos_settings()` to read the stored settings display.
It includes separate Wi-Fi Multimedia (WMM) switches for 2.4 and 5 GHz.
The uplink input and its selected Kbps or Mbps unit describe a stored setting.
They can remain populated while QoS is disabled. They do not measure link speed.
The [R6900v2 manual, pages 49–56](https://www.downloads.netgear.com/files/GDC/R6900v2/R6900v2_UM_EN.pdf#page=49)
describes the control and the separate speed test.

- `service_rules` lists application and game labels and priorities in router order.
- `device_rules` lists explicit MAC-based rules in the configured rule list.
- `device_table` lists MACs and priorities from the separate device display.
  A device can appear here with no explicit rule. No per-device bandwidth
  allocation or enforcement is inferred.

Treat labels as untrusted and keep MACs private. The audit omits these values.
The firmware stores priority indices in highest, high, normal, low order
even though the dropdown option values run in reverse. The parser checks
the display mapping and rejects unfamiliar layouts. Live validation covered
the disabled state with populated service rules and device table. Explicit
device rules have synthetic coverage only.

The separate `uv run netgear qos --json` SOAP read returns the switch,
raw uplink and downlink values and the firmware method code. The display
does not establish SOAP units or method-code semantics. The audit compares
the switch across both reads. Neither command starts a speed test.

## LAN Setup and static routes

```sh
uv run netgear dhcp settings
uv run netgear dhcp reservations
uv run netgear routes
```

These reads use the local router's verified HTTPS display pages. Append
`--insecure` only when using a trusted LAN with an unverified certificate.
A service call fetches one display without a SOAP login. On an open
`AsyncNetgearClient`, use `await router.dhcp.get_settings()`,
`await router.dhcp.list_reservations()` and
`await router.routing.list_static_routes()`.

The DHCP pool is the configured range, even when DHCP is disabled. The
reservation list describes configured assignments independently of the
current device inventory. Treat names as untrusted and keep IPs, MAC
addresses and route names private. The discovery reports omit those values.

Live DHCP reads verified two temporary assignments by IP, MAC and name.
Deleting the second preserved the first. Cleanup restored the original empty
table. A separate blocking SDK rename preserved the IP and MAC.
Populated static routes have synthetic coverage only.
The parser rejects unrecognized formats. A recognized empty table returns
`[]`. No prefix, metric or private flag is inferred from the route summary.

## Router role, web administration and parental controls

Use the three corresponding methods on `RouterService`. For a session
opened with `AsyncNetgearClient`, the first two reads are on `router.settings`
and the parental control switch is on `router.management`.

- `operation-mode` reads the role from Router / AP / Bridge Mode. It returns
  `router`, `access_point` or `bridge`. Only router mode has live evidence.
  The firmware also contains a separate Device Mode menu label.
- `web-management` returns `require_https`, `remote_enabled`, `remote_scope`
  and `remote_port`. The latter two are stored preferences even when remote
  administration is off. Always check `remote_enabled` before interpreting
  scope. A false `require_https` means HTTPS is optional in the UI. The SDK
  continues to use HTTPS for this read. No address or range is returned
  and no external connection is attempted.
- `parental-controls` reads only the local SOAP switch. The router menu links
  to a provider website. The SDK does not follow the link or check account
  settings, filtering rules or enforcement.

## Administration and access control

Use the methods in the table on `RouterService` or `router.settings`. Each
reads one HTTPS display. The results describe saved preferences, including
preferences for disabled services.

- `ntp` identifies NETGEAR or custom time service, the time zone label and
  daylight saving preference. It omits the server name and does not measure
  clock synchronization.
- `ddns` reports the switch, selected provider and available provider choices. It omits hostnames and account
  data and never requests a DNS update.
- `email` reports enablement, SMTP SSL and authentication switches, alerts,
  download notifications and log delivery preferences. The local hour is
  0–23 for daily and weekly delivery. Only weekly delivery includes a weekday.
  The result omits addresses, SMTP server and credentials. No message is sent.
- `vlan` reports the global switch, selected bridge or tagged mode and
  displayed VLAN IDs and priorities. Displayed groups may be inactive.
  Group names, interface memberships and per-group activation are excluded.
- `led` reports `blink_on_activity`, `no_blink` or `power_only`. It cannot
  determine whether a physical LED is lit.
- `access-control` reports the policy for new devices, connected devices
  and separate offline allow and block lists. Check `enabled` before
  interpreting the policy. The display can take longer to load and has a
  30-second read timeout. Device names and SSIDs are omitted. The local
  result contains IP and MAC addresses, so keep it confidential. Both
  offline lists were empty on the live router. Populated offline rows have
  synthetic tests only. Use `access` for just the two SOAP switches.

## Blocking policies and advanced wireless

Use the corresponding methods on `RouterService` or `router.settings`.
Each call reads one page. A policy's mode can be `never`, `scheduled` or
`always`. Only `scheduled` depends on the shared schedule.

- `site-blocking` returns keywords and the trusted IP exception. The address
  is null when the exception is off. Treat keyword text as untrusted input.
- `service-blocking` returns service type, port and IP scope as display text.
  Preserving the text lets a rule represent a range or all devices.
- `blocking-schedule` returns selected days, the router time zone label and
  daylight saving preference. Start and end are minutes from local midnight.
  All day spans 0 to 1440. Overnight windows preserve the original order.
- `wireless-advanced` returns per-band thresholds, preamble, power,
  scheduled radio-off periods, and shared beamforming, MU-MIMO and
  airtime fairness preferences. An unset preamble returns `null`.
  Radio schedules are independent of the two blocking policies.

Keep local results confidential. Keywords, address exceptions, rule contents
and time zone labels are excluded from discovery reports. The live lists
and period tables were empty. Populated rows and custom blocking times have
synthetic test coverage only.

## WAN protection, IPv6, OpenVPN and WPS

Call the four status methods on `RouterService` or on `router.settings`
inside an `AsyncNetgearClient` session. Each operation reads one display. No
buttons, wizards or profile downloads are used. The SDK projects selected
settings and excludes credentials, PINs, keys and session identifiers.

- `firewall` reports WAN preferences. A true protection, SIP ALG or IGMP
  proxy field means that feature is configured on. The corresponding
  firmware checkbox is labeled Disable. The DMZ result is a switch only.
  VPN passthrough is independent of the OpenVPN server.
- `ipv6` returns the selected mode and ordered choices. Auto Detect and
  Auto Config are distinct. The live check covered the disabled mode.
  These values do not establish IPv6 connectivity.
- `vpn` reports the OpenVPN switch, TUN and TAP protocols and ports,
  and client access scope. Stored preferences can exist while disabled.
  No active tunnel or client was verified.
- `wps` reports router PIN enablement, the automatic lockout policy, the
  failure threshold and whether existing settings are kept for each band.
  It cannot determine pairing activity or temporary PIN lockout.

Missing controls, unknown modes and contradictory radio selections fail the
read. CLI errors and REST 502 responses omit raw HTML and field values.

## Forwarding, triggering and UPnP

Each operation reads a single display. For direct SDK access, call the
methods in the table on `router.firewall`. Keep service names and internal
addresses local. Treat labels supplied by network devices as untrusted.

- `forward-presets` returns built-in templates in dropdown order. Each includes
  `service`, `protocol`, `external` and `internal`. A template has no assigned host.
  The tested firmware listed ten presets while its static rule table was empty.
- `port-forwards` returns forwarding summaries. Each range has inclusive
  `start` and `end` ports. No protocol is inferred from a service name.
- `port-triggering` returns `enabled`, `timeout_minutes` and `rules`. The SDK
  inverts the Disable Port Triggering checkbox. A global switch and a
  rule's enabled flag are independent.
- `upnp` returns `enabled`, `advertisement_minutes`, `ttl_hops` and `mappings`.
  An empty table is valid with UPnP enabled.

Separate browser and async SDK tests verified creation, rename and removal
of a single TCP forward. Blocking SDK reads confirmed the async transitions.
Blocking SDK tests also verified UDP and combined TCP/UDP creation and cleanup.
Populated trigger and UPnP tables have synthetic coverage only. Unknown
rows fail the read. The [experimental Python write method](network-controls.md#explicit-forwarding-changes)
is separate from these read-only operations.

## Statistics and logs

Run these from the project root. Append `--insecure` only on a trusted LAN
when the router certificate cannot be verified.

```sh
uv run netgear stats system
uv run netgear stats interfaces
uv run netgear stats ethernet
uv run netgear stats wireless
uv run netgear stats traffic
uv run netgear logs list
uv run netgear logs categories
uv run netgear logs export --output research/events.json
```

The first four commands read one sample from the reviewed HTTPS statistics
frames. `interfaces` includes WAN, four LAN ports and two radios. The other
views filter that sample locally. `stats traffic` uses the existing SOAP meter.
Uptime is in seconds. The polling interval is the value displayed by the
router. These commands never start a polling loop or set the interval.

The firmware displays one set of counters spanning LAN1 through LAN4.
Read `lan_total` once. Individual LAN counters are null. A down port has
null speed, duplex and uptime. Radio rates are advertised speeds.
Tx and Rx rates are bytes per second.

Log output preserves display order and duplicates. The router-local timestamps
have no UTC offset. Unknown event families appear as `other` and unreadable
times as null. The firmware's alert labels do not independently establish
an incident. Reading the router can itself create admin login events.
Category flags reflect the stored settings in the display document.
Raw messages, addresses, hostnames and URLs are excluded. Export writes a
new private JSON file or prints JSON to stdout. Retention and rollover
are unverified. No history daemon runs and no logs are cleared or mailed.

Use the three RouterService methods above for standalone reads. They use the
reviewed web pages on 10.0.0.1 without SOAP login. Within an existing SDK
session, the same reads are available under `router.monitoring`.

## Python

```python
import asyncio
from getpass import getpass

from netgear import AsyncNetgearClient, RouterService


async def main() -> None:
    password = getpass("Admin password: ")
    router = RouterService(lambda: AsyncNetgearClient("10.0.0.1", "admin", password))
    print(await router.get_status())


asyncio.run(main())
```

For multiple reads in one SOAP session, use `with NetgearClient(config)`
or `async with AsyncNetgearClient(config)`. Existing async callers must
update the client name, including factories passed to `RouterService`.
The blocking service accepts `SyncRouterService(lambda: NetgearClient(config))`.
Both services serialize operations per instance. Each service call opens a
fresh client. Display-only operations skip SOAP login and use isolated HTTP
requests. Never share a direct session between concurrent operations.

## ReadySHARE guest HTTP status

Run `uv run netgear readyshare --json` from the configured checkout.
This operation reads only the [documented local share index](https://www.downloads.netgear.com/files/GDC/R6900v2/R6900v2_UM_EN.pdf#page=104).
The SDK connects to ADDRESS over HTTP using the default ReadySHARE host
name. It skips SOAP login, sends no credentials, follows no redirects and
omits file names and response bodies from results. The local REST client
still needs its bearer token. A customized share name may give a different result.

| State | Evidence |
|---|---|
| `no_shares` | HTTP 503 with the router's explicit no-shares heading |
| `share_unavailable` | HTTP 503 with the specific heading “The Share Is Not Available” |
| `index_available` | HTTP 200 with a recognized share index heading |
| `access_restricted` | HTTP 401 or 403 |
| `unexpected` | Unrecognized, redirected, encoded or oversized response |
| `unreachable` | HTTP transport failed |

These states concern guest HTTP only. They cannot establish USB hardware
detection, filesystem compatibility, SMB availability, write access or the
presence of a particular file. No files or folders are opened.

## Wi-Fi preview and verification

The Python services accept a `WifiRequest`. The CLI uses the same options
for both commands. The authenticated REST endpoints accept the request as
JSON. MCP takes it under `request`.

| Service | CLI | Local REST POST | MCP |
|---|---|---|---|
| plan_wifi(request) | netgear wifi-plan | /api/v1/wifi/plan | plan_wifi |
| verify_wifi(request) | netgear wifi-verify | /api/v1/wifi/verify | verify_wifi |

For example, `{"radio_2_4": true, "radio_5": false}` describes a desired
state. Planning uses SOAP. Verification also reads Advanced Wireless to
check both radio switches and scheduling preferences. Requesting a channel
adds two primary frame reads. Compare `soap_channel` and `stored_channel`
when a requested channel is marked `inconsistent`. With no channel request
`stored_channel` is null. Both operations are
read-only and reject passwords. See [verification results](network-controls.md#verify-both-bands).

Only the Python clients expose [apply_radio](network-controls.md#explicit-radio-changes)
and [get_primary_snapshot and apply_primary](network-controls.md#primary-wi-fi-changes).
The CLI, REST API and MCP tools cannot submit wireless changes.

## Reservation and forwarding preview and verification

| Service | CLI | Local REST POST | MCP |
|---|---|---|---|
| plan_network(request) | netgear network-plan request.json | /api/v1/network/plan | plan_network |
| verify_network(request) | netgear network-verify request.json | /api/v1/network/verify | verify_network |

`RouterService.plan_network(request)` and `SyncRouterService.plan_network(request)`
accept a validated `NetworkRequest` and return a `NetworkPlan`. Use the same
interfaces for create, edit and delete previews. Edits and deletions require
the full expected rows from the corresponding list calls. Use
`plan_network(lan, forwards, request)` with a saved `DhcpSnapshot` and
forwarding summaries to work entirely offline. The direct clients expose
`router.dhcp.snapshot()` for a single combined settings and reservation read.

The CLI command `netgear network-plan request.json` accepts the same JSON as
the authenticated local REST endpoint `POST /api/v1/network/plan`.
The MCP tool `plan_network` takes that object under `request`. The POST goes
to the local application only. All router requests are display reads.
A `ForwardRequest` can carry multiple mappings for one destination. Keep
the first pair in `external` and `internal`, then supply further `PortMapping`
records in `additional`. The `mappings` property returns every pair in order.
See [custom forwarding services](network-controls.md#custom-forwarding-services).
See the [example and result meanings](network-controls.md#dhcp-reservations-and-nat-port-forwarding).

For a fresh readback, pass the same request to `verify_network(request)`
on either service, `netgear network-verify request.json`, authenticated
`POST /api/v1/network/verify`, or the MCP tool `verify_network` under
`request`. Each returns a `NetworkVerification`. Use the standalone
`verify_network(lan, forwards, request)` with complete saved tables offline.

## Local REST

Use a separate random API token. The command reads NETGEAR_API_TOKEN from
the process environment only. The following example generates an ephemeral
token for the server process.

```sh
export NETGEAR_API_TOKEN="$(uv run python -c 'import secrets; print(secrets.token_urlsafe(32))')"
uv run netgear api
```

The server binds to 127.0.0.1 on port 8000 by default. Use --port to change
the port. Clients send the token in the Authorization header using the Bearer
scheme. All data routes require authentication. The OpenAPI schema at
/openapi.json is public on loopback. Interactive documentation is disabled.
Stop with Ctrl+C. Do not forward the port.

## MCP

Configure the client to run the following command in this repository.
Use an absolute path to uv if your desktop application has a limited PATH.

```sh
uv run --locked netgear mcp
```

The MCP server uses stdio. The default tool list includes the network
names below and the original service names. Both call the same services.
FastMCP wraps the device array in the result property of structuredContent.
Only connect trusted clients. A client may pass returned inventory to a model
provider. No admin credentials are required in the MCP client configuration.

### Focused MCP tools

For a smaller tool list, set the MCP client's working directory to this checkout
and configure it to start `uv run --locked netgear mcp --target-only`. The
server reads the local environment once. With the self-signed LAN router,
append `--insecure` only if you accept the [TLS limitation](#router-certificate).
The MCP client controls whether it prompts for tool authorization.

| Target tool | Service | Scope |
|---|---|---|
| `network_topology` | `network_topology` | Attached inventory, reservations and routing |
| `router_info` | `get_system_info` | Router model and firmware |
| `detect_double_nat` | `detect_double_nat` | Local evidence of possible upstream NAT |
| `list_connected_clients` | `list_devices` | Attached client identities |
| `list_dhcp_leases` | `list_dhcp_leases` | Latest logged assignment per IP and observed client match. Active state and expiry unknown. |
| `list_dhcp_reservations` | `list_dhcp_reservations` | Configured assignments |
| `get_dns_settings` | `get_dns_status` | Configured and active resolvers and DDNS provider |
| `get_wifi_status` | `get_wireless_status` | Both radios, guest switches and Smart Connect |
| `get_firewall_rules` | `get_firewall_rules` | WAN policy, mappings and blocking rules |
| `check_wan_health` | `check_wan_health` | Local interface, addressing and DNS checks |
| `plan_network_changes` | `plan_network` | Preview DHCP and static forwarding changes |

Only the planner takes arguments. Pass a [network request](#reservation-and-forwarding-preview-and-verification)
under `request`. All eleven tools are read-only. The router has no verified
active LAN lease inventory. `list_dhcp_leases` reports `authoritative=false`
and `lease_state="unknown"` even when an attached IP and MAC match. See
[DHCP evidence](sdk-operations.md#diagnostics) for correlation details.

### Preauthorized MCP backup

Only an operator who supplies `--backup-file` at startup enables
`backup_router_config`. The value must be an absolute path to a new `.cfg`
file in an existing owner-only directory without symlinks. For example,
with an existing private directory under your home folder, run

```sh
uv run --locked netgear mcp --target-only --backup-file "$HOME/router-backups/new.cfg"
```

The tool takes no arguments, writes a sensitive local file and returns only
the byte count and SHA-256 digest. Authorization covers one attempt per server
process, including a failed download. Remove the flag or choose a fresh
destination before restarting the server. The server rejects existing files.
Keep the [archive private](sdk-operations.md#native-backup).

### Protected MCP operations

An operator may separately enable [four approved Semaphore tasks](mcp-jobs.md)
using `--job-policy`. They dispatch fixed templates for DHCP reservations,
upstream passthrough, firewall changes and restore. These operations can
disrupt connectivity. Without a policy they are absent from the tool list.
No live Semaphore templates have been connected or tested.

## Router certificate

TLS verification defaults to enabled. Live testing used --insecure on the
trusted LAN because of the router certificate. Append it to the CLI command
or server invocation only if accepting that the router identity will not be
verified. Python callers can pass `verify=False` to either client. This option
affects the router connection only.

## Boundaries

FastAPI and FastMCP use `RouterService` with `AsyncNetgearClient`.
CLI management reads use `SyncRouterService` with `NetgearClient`.
Both implementations share the SOAP codec, firmware parsers and models. Discovery remains a separate operator workflow.
The evidence catalog distinguishes observed UI labels from verified reads.

Future adapters should establish read-back support before enabling any
write. Configuration plans, execution authorization, durable audit records,
SQLite history and deployment as an always-on service are future work.
