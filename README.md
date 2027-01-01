# Nighthawk SDK

Python 3.12+ blocking and asynchronous clients for a local NETGEAR R6900v2.
Both clients use HTTPX for SOAP and reviewed HTTPS display pages. It requires
neither a browser nor pynetgear. See [coverage](docs/coverage.md).

See [Python, CLI, REST and MCP](docs/interfaces.md) for the shared read-only management operations.

Python also supports [explicit single-reservation DHCP changes](docs/network-controls.md#explicit-dhcp-changes).
On hardware, the blocking SDK added two temporary reservations, deleted the
second while preserving the first, then restored the original empty table.
Separate hardware tests verified a rename and an IP/MAC reassignment with
a second row preserved. Both tests verified cleanup.
Async DHCP writes have offline coverage only. REST, CLI reads and default MCP tools cannot apply router changes.

Use `uv run netgear forward-presets --json` for built-in NAT templates and
`uv run netgear port-forwards --json` for configured rules. Both are read-only.
Use [custom forwarding services](docs/network-controls.md#custom-forwarding-services)
to preview multiple port pairs for a single host without submitting a rule.
See [forwarding previews and comparisons](docs/network-controls.md#forwarding-presets-and-table-comparisons).

The experimental Python [forwarding method](docs/network-controls.md#explicit-forwarding-changes)
changes one TCP, UDP or combined TCP/UDP rule at a time with matching internal
and external ranges. Hardware checks covered a single TCP port with rename
and separate UDP and combined TCP/UDP single-port rules. Each test
verified cleanup. A separate hardware check verified creation and removal
of one contiguous two-port TCP range. A two-rule test changed the second
rule's port and destination, preserved the first rule and verified cleanup.

The [LAN and Wi-Fi methods](docs/network-controls.md#lan-and-wi-fi-changes)
cover pool boundaries, connected-device access, primary SSIDs and guest
profiles. These experimental writes have synthetic coverage only.

Both clients expose [maintenance methods](docs/sdk-operations.md#maintenance)
for reboot, native restore and existing DDNS accounts. One live reboot
was verified by lower uptime, a ready WAN and matching settings after
reconnection. Restore and DDNS submissions have synthetic coverage only.

Both Python clients have an experimental [single-band radio switch](docs/network-controls.md#explicit-radio-changes).
The save workflow has offline coverage only. Disabling requires confirmed wired access.

## Quick start

Run from the project directory with uv installed.

```sh
uv sync --locked
cp -n .env.example .env
chmod 600 .env
```

Edit `.env` locally. Use the router LAN IPv4 address for `ADDRESS`, the
administrator account for `USERNAME` and its admin password for `PASSWORD`.
Single-quote passwords containing spaces or #. Interpolation is disabled.
CLI options override file settings. The file overrides environment variables.
Changing `--host` sends the configured credentials to that host.

```sh
uv run netgear status
uv run netgear devices
uv run netgear discover --read-only --output ./research
```

TLS certificate verification is enabled by default. The live test on this LAN
used the following command with verification disabled. Use this option only
on a trusted LAN because another host could impersonate the router.

```sh
uv run netgear discover --host 10.0.0.1 --username admin \
    --read-only --output ./research --insecure
```

The original `python nighthawk.py status` and `devices` shortcuts preserve
their previous unverified TLS behavior. Device output includes names, IP
addresses and MAC addresses. Keep it private.

Use `uv run netgear devices inventory --json` to get identity, access and
link readings together from a single device response. Use `uv run netgear links`
when you need band information where available. See [device links](docs/interfaces.md#device-links)
for fallback behavior and privacy limits.

## Router role and local administration

```sh
uv run netgear operation-mode
uv run netgear web-management
uv run netgear parental-controls
```

These commands inspect the router locally. See the [interface guide](docs/interfaces.md#router-role-web-administration-and-parental-controls)
for the distinction between stored preferences, active settings and external services.

## Administration and device access

Use `uv run netgear access-control` for the local access lists and new-device
policy. Keep the output confidential because it contains network identifiers.
The `ntp`, `ddns`, `email`, `vlan` and `led` commands read stored preferences.
See [administration and access control](docs/interfaces.md#administration-and-access-control)
for the settings exposed by each command.

## Network diagnostics and backups

Use `uv run netgear topology --json` for attached clients, reservation matches,
static routes and the upstream gateway. `double-nat`, `wan-health`,
`firewall-rules` and `dhcp-history` are also available as read-only commands.
Keep device identifiers, addresses and policy labels private.

Both Python clients can [download a native backup and read a typed configuration snapshot](docs/sdk-operations.md).
Backup is disabled by default in MCP. The operator can authorize one local file.

## Focused MCP server

Run `uv run --locked netgear mcp --target-only` from the checkout for the
[eleven network reads and previews](docs/interfaces.md#focused-mcp-tools).
An optional backup and four [approved Semaphore tasks](docs/mcp-jobs.md)
bring the focused tool set to 16. Jobs are disabled by default.
The default server retains all previous tool names. Both modes use the same
local router configuration. No tool accepts a caller-selected router.

## Priority network controls

Use the [network control guide](docs/network-controls.md) to check the WAN
role, DNS configuration, wireless settings, DHCP reservations and static NAT
port forwarding. Run `uv run netgear network-plan request.json` for a
[linked reservation and forwarding preview](docs/network-controls.md#dhcp-reservations-and-nat-port-forwarding).
Preview a radio change with `uv run netgear wifi-plan --radio-5 off`.
Check both switches with `uv run netgear wifi-verify --radio-2-4 on --radio-5 on`.
Both commands are [read-only](docs/network-controls.md#wi-fi-preview).

## Primary and guest wireless settings

Run `uv run netgear wireless-primary --json` for stored channels, advertised mode
ceilings, broadcast, security modes and 2.4 GHz coexistence. Use `uv run netgear wireless-guest --json` for guest
enablement, broadcast, local access and security on each band. Both read
stored preferences and omit SSIDs and credentials. Use `uv run netgear wireless`
for the complementary SOAP radio status.
Use `uv run netgear wifi-verify --channel-2-4 auto --channel-5 153` to check
requested channels against both sources. Python callers can also
[validate a proposed Wi-Fi password locally](docs/network-controls.md#local-password-check).

Both Python clients support experimental [single-band channel and password changes](docs/network-controls.md#primary-wi-fi-changes).
Live reads and offline browser comparisons passed for the observed US profile.
No Wi-Fi changes have been applied on hardware.

## Blocking and advanced wireless settings

Read the two blocking modes with `uv run netgear site-blocking` and
`uv run netgear service-blocking`. Use `uv run netgear blocking-schedule`
for their shared schedule. Radio-off periods are separate and available
through `uv run netgear wireless-advanced`. See the [interface guide](docs/interfaces.md#blocking-policies-and-advanced-wireless)
for field meanings and live verification limits.

## WAN protection and connection settings

Use `uv run netgear dns --json` to compare saved and active IPv4 resolvers,
view the WAN address classification and check dynamic DNS provider choices.
Python also supports [experimental resolver changes](docs/network-controls.md#changing-upstream-resolvers).
Live checks switched to manual DNS using the current resolver, verified the
saved setting independently and restored automatic DNS. WAN status can be
temporarily unavailable after a save. The SDK retries reads only.

Use `uv run netgear internet --json` for the configured IPv4, DNS and MAC
selection modes. Use `uv run netgear wan --json` for active addresses and
`uv run netgear wan-lease --json` for DHCP lease details. See the
[Internet Setup guide](docs/interfaces.md#internet-setup-and-active-wan-settings)
for supported modes and privacy limits.

Use `uv run netgear firewall`, `uv run netgear ipv6`, `uv run netgear vpn`
or `uv run netgear wps` to read a single settings display. The
[interface guide](docs/interfaces.md#wan-protection-ipv6-openvpn-and-wps)
describes what each result establishes.

## LAN and DHCP

Use `uv run netgear dhcp settings` for LAN pool bounds,
`uv run netgear dhcp reservations` for configured assignments and
`uv run netgear routes` for static routes. See the
[read contracts and verification limits](docs/interfaces.md#lan-setup-and-static-routes).

## QoS

Use `uv run netgear qos-settings --json` to read WMM switches, the stored
uplink setting and priority lists. The device table includes MAC addresses.
Keep the output private. See [QoS Setup](docs/interfaces.md#qos-setup) for
the distinction between configured rules and listed devices.

## Monitoring

Use `uv run netgear traffic-meter --json` for the configured limits, warnings,
restart schedule and five periods of upload, download and combined traffic.
Check `enabled` before interpreting counters. See [traffic meter and QoS](docs/interfaces.md#traffic-meter-and-qos)
for units and validation limits.

Use `uv run netgear stats interfaces` for a single sample of system uptime,
link state and counters. Use `uv run netgear logs list` for sanitized events
and `uv run netgear logs categories` for the configured categories.
See [statistics and logs](docs/interfaces.md#statistics-and-logs) for export,
TLS options, shared LAN counters and known limits.

## Auditing the public reads

Run `uv run netgear discover audit --read-only` with the configured router.
Append `--insecure` only on a trusted LAN when TLS verification cannot be used.
The audit calls the reviewed service methods sequentially, including the
guest ReadySHARE index. It opens multiple sessions and can take a minute or more.

The [sample audit](docs/read-audit.md) shows the Markdown format.
The command replaces `research/read-audit.json` and `research/read-audit.md`
without saving router field values, headers, log entries or exception text.
Use `--output DIR` to keep runs separate. A failed first read stops the audit
before replacing previous reports. Later router errors appear as failed reads.
A nonzero exit also flags mismatched or unavailable comparisons.

Compare the paths against [reviewed displays](docs/monitoring.json) and
[SOAP outputs](docs/verified-soap.json). The audit covers declared SDK fields.
It cannot identify every unmodeled control or verify a row parser against
an empty table. Basic link fallback counts as a successful read with reduced detail.

## Discovery

The quick check (`discover --read-only`) authenticates, validates router identity and parses the attached
device list. A successful run replaces [research/endpoints.json](research/endpoints.json)
with the observed model, firmware and three reviewed operation definitions.
Use `uv run netgear discover soap --read-only` for the full
[20-operation registry](docs/verified-soap.json), then run
`uv run netgear catalog update`. Both checks replace the same file by
default. Use a separate `--output` directory to keep both.
When detailed device XML is malformed, a validated basic inventory can supply
link metrics. The report lists the unavailable detailed action separately.
A failed router check leaves any previous report in place. Check the exit
status before using the file. Login creates a session. No router settings change.

For a locally saved HTML page, run `uv run netgear forms research/page.html`.
This counts forms, non-hidden inputs, selects and text areas. It does not
execute JavaScript, follow links, submit forms or retain field values.
Form inspection does not crawl the router, capture a HAR or export settings.

## Optional discovery database

Use `uv sync --locked --extra database` and `uv run netgear db init`.
Import a saved catalog with `uv run netgear catalog import research/catalog.json`
or rebuild and store the latest evidence with `uv run netgear catalog update --db`.
See [catalog storage](docs/catalog-database.md) for queries, JSON export,
migrations and async usage.

## Python

Use the blocking client in a script. Each context logs in once and reuses the
SOAP session. Keep requests sequential within a session.

```python
from netgear import NetgearClient, RouterConfig

with NetgearClient(RouterConfig.load()) as router:
    info = router.system.get_info()
    devices = router.devices.list()
    print(info.model, info.firmware, len(devices))
```

**Migration for async callers** — change the import and constructor from
`NetgearClient` to `AsyncNetgearClient`. Keep `async with` and `await`.

```python
import asyncio

from netgear import AsyncNetgearClient, RouterConfig


async def main() -> None:
    config = RouterConfig.load()
    async with AsyncNetgearClient(config) as router:
        info = await router.system.get_info()
        devices = await router.devices.list()
        print(info.model, info.firmware, len(devices))


asyncio.run(main())
```

`RouterConfig.load()` reads `ADDRESS`, `USERNAME` and `PASSWORD` from the local
`.env`, falling back to process variables for missing keys. Explicit host and
username arguments to `load()` take precedence. Credentials are excluded from
the config's representation and serialized output.

Pass `verify=False` only under the trusted LAN conditions above. Open a new
context for each session. Catch `netgear.RouterError` for router failures.

## Checks

```sh
uv sync --locked
uv run --locked playwright install chromium --only-shell
uv run --locked python -m scripts.ci
uv build --no-sources
```

See [Python standards](docs/python-standards.md) for model boundaries and checks.
Run `uv run --locked pre-commit install` to enable the optional local quality hook.

The default suite uses synthetic responses and offline Chromium. To check the configured R6900v2
and its expected firmware, run `NETGEAR_LIVE=1 uv run pytest tests/test_live.py`.
Set `NETGEAR_INSECURE=1` alongside that flag only when accepting unverified
TLS for the live test.

### Offline page inventory

Try the [saved-page crawler](research/README.md) with synthetic examples, then
point it at a directory of local exports. No router credentials are needed.

```sh
uv run netgear crawl tests/fixtures/pages --output research/example.json
uv run netgear crawl research/pages
```

The first command uses synthetic pages. The second writes `research/pages.json`
once saved pages are available. This report is independent of the live SOAP registry.

### Live HTTPS home menu

Run `uv run netgear home` to print recognized navigation labels from the
R6900v2 landing page. For the trusted LAN setup described above, the tested
command was `uv run netgear home --insecure`. It reads the same credentials
from .env, answers a Basic challenge once and never follows redirects or
opens menu destinations. The [observed menu](docs/home.json) records labels
only. Menu presence does not verify settings access or SDK support.

## Navigation observation and catalog

Run from the checkout root. Chromium is needed for the offline DOM check
and its integration test. Install it once after syncing dependencies.

```sh
uv sync --locked
uv run playwright install chromium --only-shell
uv run netgear discover navigation --read-only
uv run netgear catalog update
uv run netgear catalog coverage
```

The local run used `--insecure` on the navigation command to accept the
router's unverified certificate. Use only on a trusted LAN. Add `--interactive`
to prompt for the admin password without reading or writing .env. This mode
defaults to admin at 10.0.0.1. Navigation rejects any other host.

HTTPX reads the reviewed HTTPS home URL by default. Add `--header`
to include the previously observed header document, verify the full build
and count language options. This reads the header anew on every requested
run, even when the home DOM analysis is cached. An unrecognized header
stops the update before navigation.json is replaced. Each document may
require one Basic challenge at the same URL. Redirects are disabled. Playwright parses
the response in an offline Chromium context with JavaScript, service workers
and network loads blocked. It checks known menu labels against lxml and
counts frame and form elements. Counts describe the static document.
Playwright does not open frames, popup windows or menu destinations. No requests
are made to the router by the catalog commands.

Each observation fetches the home document again. A local content hash
selects a cached DOM summary under research/.cache. Use `--refresh` to
repeat the browser parse. A completed navigation.json can be used to resume
at catalog update. A failed run can leave the previous capture in place.
Check exit status and the capture timestamp. Raw HTML, request headers,
cookies, input values and screenshots are excluded from the artifacts.

[Source metadata](docs/seed.json) is a reviewed projection of the supplied
0.1.0 catalog. Its hash identifies the original JSON. It retains view IDs,
navigation, source references, evidence classifications and counts. Original
field values and notes stay outside this repository. The supplied ZIP's
catalog matched the standalone JSON. No code from the archive was run.

The update command rebuilds research/catalog.json and research/coverage.md
from the seed, prior Advanced Setup observations and latest navigation capture.
It also reads research/endpoints.json if present. Run
`uv run netgear discover soap --read-only` separately to refresh the existing
SOAP registry. Full SOAP checks include the [management reads](docs/coverage.md). They do not prove that an administration page uses SOAP.

For a separate run directory pass the same `--output` directory to each command.
Only the latest capture is included in that directory's report. Archive prior
reports separately if historical comparisons are needed.

## Control inventory

Run `uv run netgear catalog update` and then `uv run netgear catalog controls`
to review the current inventory in the terminal or open
[research/controls.md](research/controls.md). The report includes a queue of
unopened and partially observed views. Rebuild older reports before reading
them with the expanded schema.

The supplied catalog projection keeps section and field labels, data types,
editability, visible choices, action labels and source classifications.
It omits current values and free-form notes. The separate
[manual checklist](docs/manual-controls.json) summarizes control groups in the
[February 2022 R6900v2 manual](https://www.downloads.netgear.com/files/GDC/R6900v2/R6900v2_UM_EN.pdf).
The manual can describe a different firmware revision or conditional mode.

The HTTPS home capture and offline HTML crawler record native controls in
document order, including radio inputs, checkboxes, buttons and select option
counts. Only explicit disabled and required attributes are recorded. CSS
visibility, dynamic state and frame contents cannot be inferred from those
records. No field names, values or selected states are exported by the HTML parser.

### Review control evidence with the header

```sh
uv run netgear discover navigation --read-only --header
uv run netgear catalog update
uv run netgear catalog controls
```

The report identifies editable fields lacking a documented widget type.
Manual links refer to individual printed pages. A manual control or condition
does not prove that a particular firmware displays or enables it. The language
selector count includes every option element. No selected language is saved.

### Interpreting static visibility

The navigation report uses one-based positions to pair the native home
controls with their visibility in offline Chromium. A missing visibility
list means an older capture did not measure it. An empty list means no
controls were visible. Scripts and external resources are disabled, so this
cannot establish which controls appear in each interactive state.

[Advanced Wireless Settings](docs/advanced-wireless.json) is a separate,
dated review of the previously displayed administration page on this build.
The catalog validates and renders the saved review. Refreshing navigation
does not revisit the wireless page. The two band sections retain their own
menus and printed constraints. The review excludes current values and PINs.

### Compare the Advanced sidebar with the earlier Safari review

```sh
uv run netgear discover navigation --read-only --advanced
uv run netgear catalog update
uv run netgear catalog coverage
```

The optional `--advanced` check fetches the home document, verifies the
header build and reads the previously viewed Advanced navigation document.
Use `--insecure` only under the trusted LAN conditions described above.
It does not visit menu destinations, execute page scripts or submit forms.
Recognized labels are grouped in document order. Unknown or script-only rows
are counted without retaining their text. The comparison normalizes spacing
around the slash in VLAN / Bridge Settings.

A label in the static document may be absent from the interactive menu.
Neither a label nor a match verifies that a configuration operation works.
Header choices preserve their order, with null for unrecognized labels.
Current selection and option values are excluded. The header and sidebar
are refreshed on request. A subsequent home-only run omits both from the
latest capture. See the [dated reference](docs/navigation-review.json)
for the reviewed baseline.

### Find Advanced menu entries that still need review

After capturing with `--advanced`, run `uv run netgear catalog update`
and `uv run netgear catalog review`. Open [the review table](research/review.md)
or consume [the JSON rows](research/review.json). A blank control count means
the destination has no separate control review. Related screenshots can be
from BASIC and are not proof that an ADVANCED page has the same controls.

The review marks `hidden_by_flag` only when an initially hidden row has
a recognized disabled display condition. The marker describes menu
presentation only. The report also identifies the separate local parental
control read when the SOAP registry confirms it. Neither case requires
opening a hidden destination or contacting an external provider.

For the USB Storage menu, a single reviewed conditional label can be inferred
from the static document without executing JavaScript. Its two alternatives
are ReadySHARE and Basic Settings. Unrecognized conditions remain unresolved.
Inferred labels do not count toward direct observations. The earlier dated
reference remains unchanged.
