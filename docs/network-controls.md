# Network controls

These commands read the configured Nighthawk. They never change router or
upstream gateway settings. Append `--insecure` only when accepting an unverified
certificate on a trusted LAN.

## DHCP reservations and NAT port forwarding

DHCP reservations and static NAT port forwarding are top priorities alongside
public IP passthrough, DNS registration and Wi-Fi controls. Live DHCP checks
covered creation, renaming and deletion. Separate browser and async SDK tests
each covered one temporary TCP forward, including renaming and cleanup. The preview commands never apply changes.

Read the configured assignments with `netgear dhcp reservations --json`
and the static rules with `netgear port-forwards --json`. Keep these results
private. An assignment can exist even when the client is offline.

Save a request like this in `research/request.json`. These are example values.
Use a real unicast MAC and a usable host address for the intended LAN. The
preview never submits the proposed values to the router.

```json
{
  "reservation": {
    "ip": "10.0.0.50",
    "mac": "02:00:00:00:00:50",
    "name": "example"
  },
  "forward": {
    "service": "Example",
    "protocol": "TCP",
    "server_ip": "10.0.0.50",
    "external": {"start": 8443, "end": 8443},
    "internal": {"start": 443, "end": 443}
  }
}
```

```sh
uv run netgear network-plan research/request.json
```

Omit either section for an independent preview. A linked request must use
the same host for both. Supply TCP, UDP or TCP/UDP and equal-sized inclusive
ranges. A single port has identical start and end numbers. LAN Setup is read
once. Only a reservation-only create skips the forwarding display. Edits and
deletions check existing forwards before releasing or reassigning an address.

- `create` means no conflicting summary entry was found. Check warnings before
  deciding whether to proceed. This preview does not prove that a target is
  unused, reachable, or accepted by the firmware.
- `edit` or `delete` means the expected row matched exactly once and the
  planner found no blocking dependency. The protocol still needs review.
- `unchanged` means the existing reservation matches the IP, MAC and name.
- `conflict` means the target is unsuitable or an assignment disagrees. A
  reservation conflict also blocks the linked forwarding proposal.
- `review` signals a duplicate service label or an external port overlap.
  The forwarding summary omits the protocol, so the preview cannot determine
  whether an existing rule is equivalent. A missing section returns null.

DHCP reservations do not create DNS records. Forwarding can expose a service
to incoming traffic. The preview checks static rules only. It does not
inspect active UPnP mappings, verify upstream passthrough or test external
reachability. Live forwarding reads covered empty, one-rule and two-rule tables.

### Custom forwarding services

The R6900v2 custom editor accepts one destination and protocol for a list
of port pairs. The first pair uses the existing `external` and `internal`
fields. Put subsequent pairs in `additional` in display order. Omit that
field for a single pair. This example previews two mappings in one rule.

```json
{
  "forward": {
    "service": "Example",
    "protocol": "TCP",
    "server_ip": "192.0.2.25",
    "external": {"start": 8000, "end": 8002},
    "internal": {"start": 9000, "end": 9002},
    "additional": [
      {
        "external": {"start": 8080, "end": 8080},
        "internal": {"start": 9080, "end": 9080}
      }
    ]
  }
}
```

Use an address in the configured LAN for a real preview. The editor checks
the final address octet against 1–254 even on a larger subnet.

- Service names use up to 30 printable ASCII characters. The SDK converts
  nonbreaking spaces to regular spaces and rejects blank names.
- The editor offers TCP/UDP, TCP and UDP. Its same-range checkbox copies
  the external list into the internal list. Supply both lists explicitly
  through the paired request fields.
- The editor checks each port against 1–65534. The general `PortRange`
  reader still accepts 65535. Each pair must cover equal numbers of ports.
  The SDK requires ascending endpoints and rejects overlapping incoming
  ranges within a service to keep the proposed mapping unambiguous.
- Each comma-separated list has a 256-character input limit. The SDK
  measures each side separately, using a single number for a single port
  and a hyphen for a range, without spaces.
- A replacement includes every desired pair. The planner checks all pairs
  against other static rules. Verification compares ranges in order.

These limits come from the displayed form and its browser-side validation.
A live browser test on the R6900v2 created a single temporary high TCP
port mapping to an apparently unused LAN address. The editor confirmed
the protocol and destination before the rename. The browser verified the
new name, deleted the rule and checked the empty table. Independent SDK
reads confirmed the original forwarding table and DHCP snapshot. There
was no upstream configuration change or external connectivity test.

A separate blocking SDK hardware check created one temporary high UDP rule.
The summary matched, the editor confirmed UDP during removal and another
read confirmed the original empty table. A subsequent single-port TCP/UDP test
confirmed the combined protocol in the editor before deletion. Independent
reads verified an empty table and unchanged DHCP settings. Another SDK test
created a contiguous two-port TCP range with matching internal and external
ports, checked the summary and editor, removed the rule and confirmed both
the empty table and unchanged DHCP state. These checks did not test external
reachability, range renames, UDP ranges or combined protocol ranges.

### Explicit forwarding changes

The Python clients expose an experimental
`router.apply_forward(request, expected=before, confirm=True)` method.
Use `await` with the async client. This operation can expose a LAN service
to incoming traffic. Verify the destination and intended exposure before
confirming. Keep request logging disabled because form URLs contain
private session IDs. Avoid concurrent changes. Firmware form submissions
cannot atomically compare and update the table.

1. Read `before = router.firewall.list_port_forwards()`. Use a forwarding-only
   `NetworkRequest`. Review it with `plan_network` and check for conflicting
   UPnP mappings and upstream rules separately.
2. Supply the entire current table, including unrelated rows. Use TCP, UDP or TCP/UDP with one
   identical internal and external port or contiguous range. Use a service name of 1–30 ASCII letters, digits,
   underscores or hyphens. The destination must be a usable LAN address.
3. For an edit or deletion, supply the exact original row as
   `expected_forward`. Pass `remap=True` to `apply_forward` to change a destination
   or port range. Without that flag an edit can change only the service label. The
   SDK checks `expected_protocol` (default `"TCP"`) in the editor and verifies the original
   destination and ports. Before deletion it also refreshes the list and
   checks the selector again.
4. Explicit confirmation returns the independently read list on a visible
   match. A timeout never triggers an automatic resubmission. If the result
   is uncertain, inspect the router before retrying. No rollback is automatic.

The browser used selector 1 for the first forwarding rule. The last hidden
table column contained the destination's final octet for sorting. The SDK
parser was checked against the populated responses in memory. Offline replay
matched the browser's submitted fields for creation, editor selection,
rename and deletion.

In a separate authorized hardware test, the async SDK created one high TCP
port mapping, renamed it without changing the destination or ports, then
checked the protocol in the editor and refreshed the selector before
deletion. A separate blocking client verified the full rule list after
each change. Final reads confirmed an empty forwarding table and the
original DHCP snapshot. No upstream settings were changed and external
reachability was not tested.

The test checked a candidate destination against attached devices,
reservations, UPnP mappings, the local neighbor cache and the editor.
These checks cannot exclude an offline host. They are specific to the
hardware test. The SDK does not establish that an address is unused.
A blocking SDK test created two distinct high TCP mappings. It changed the
second mapping's port and LAN destination and verified the entire table.
The first mapping remained intact. Removing both mappings restored the
original empty table and DHCP settings. Each save changes one rule.
The editor must agree with the service index and protocol. Overlapping
external ports and ambiguous service labels stop the operation.
The CLI, REST and automatic MCP tools expose previews and reads only.

### Forwarding presets and table comparisons

Use `netgear forward-presets --json` to inspect built-in services. The reader
matches the service dropdown with the protocol and port arrays by position.
It reads numeric literals without running JavaScript. The R6900v2 display
identified ten presets, including FTP (TCP 20–21) and Real-Audio (TCP/UDP
6970–7170). A preset does not establish that any corresponding port is open.

This example uses an existing blocking client to preview a preset for a LAN
host. Replace the example address with the intended destination. No changes
are submitted.

```python
from ipaddress import IPv4Address
from netgear import ForwardRequest, NetworkRequest, plan_network

presets = router.firewall.list_forward_presets()
(preset,) = (item for item in presets if item.service == "HTTP")
proposal = ForwardRequest.from_preset(preset, IPv4Address("192.0.2.25"))
request = NetworkRequest(forward=proposal)
before = router.firewall.list_port_forwards()
preview = plan_network(router.dhcp.snapshot(), before, request)
```

For an independent comparison, take another forwarding list after a manual
change and call `netgear.verify_forward_change(before, after, request)` with
a forwarding-only request. The check compares all displayed fields, ignoring
row order and preserving duplicate counts and the order of ranges within a row.

- `summary_match` means the visible change and all other rows matched.
- `invalid_baseline` means the original row was missing or duplicated, or a
  proposed rule collided with a remaining service label or external range.
- `no_visible_change` means an edit would leave the summary unchanged, as
  with a protocol-only edit, and the observed table stayed the same.
- `rules_differ` means the table differs from the expected result.

Configured summaries omit protocol. A comparison cannot confirm the active
protocol, UPnP mappings, or external connectivity. Only the explicit Python method above writes forwarding rules.

### DHCP hardware check

On the R6900v2, LAN Setup initially showed no reservations. A one-time
authorized browser test used a synthetic device name and locally administered
MAC. The address was in the pool and absent from the editor's device list
and local neighbor cache. These checks cannot exclude an offline static host.

The Add editor submitted the four address octets, combined IP, MAC and name
with the save action. A fresh LAN Setup read matched all three identifiers.
Delete used the selected first row (index zero) after checking its identity.
A fresh display and an independent SDK read confirmed the empty table and
original DHCP switch, router address, mask and pool bounds. No forwarding
rule was submitted. This did not test lease issuance or persistence across
reboots.

A separate authorized test on firmware `V1.2.1.92_1.0.1` exercised the
blocking SDK over HTTPS. The first LAN request returned a Basic challenge.
The client now starts with an unauthenticated LAN read and answers that
challenge once. It never retries a form submission. The test checked the
candidate against the attached-device inventory, neighbor cache and Add
editor before sending the save request.

A separate read matched the temporary address, MAC and name. The blocking
client then deleted the sole reservation. Independent blocking and async
reads confirmed the original DHCP snapshot. The async client also verified
the static forwarding table was still empty.

A subsequent two-reservation test used a different synthetic MAC and name
for each address. The blocking SDK added both rows and deleted the second
using zero-based index 1. The first assignment remained unchanged at index 0.
Deleting that row restored the empty table. An independent async client checked
the full DHCP snapshot after each write. Final reads confirmed the original
DHCP settings and unchanged empty static forwarding table.

A separate blocking SDK test renamed one temporary reservation. The Edit
form returned the selected row index, address, MAC and original name.
The SDK checked all four before saving the new name. An independent read
confirmed that only the name changed. Deletion restored the initial DHCP
snapshot and the static forwarding table remained empty.

For offline comparison, pass two `router.dhcp.snapshot()` results and a
DHCP-only `NetworkRequest` to `netgear.verify_dhcp_change(before, after, request)`.
It returns `matched` only for the requested transition with all other rows
and settings preserved. Row order and MAC letter case are ignored.
`invalid_baseline` means the original state did not support the requested
change, including an already completed change. `settings_changed` flags LAN
or pool drift and `reservations_differ` flags unexpected rows or values.
This check does not inspect forwarding dependencies or submit any forms.

### Explicit DHCP changes

The experimental Python method `router.apply_reservation(request, expected=before, confirm=True)`
can write to the router. Use `await` with the async client. The blocking client
completed the hardware checks above. Renames in multi-row tables, larger tables,
async submissions and simulated failures have offline test coverage only.

Start with `before = router.dhcp.snapshot()` and review the settings and
reservations. For creation, supply a DHCP-only `NetworkRequest` using the
create shape above without `forward`. For deletion, select the intended
assignment by identity. This example prepares a request without submitting it.

```python
from ipaddress import IPv4Address
from netgear import NetworkRequest

before = router.dhcp.snapshot()
(target,) = (
    row
    for row in before.reservations
    if row.ip == IPv4Address("192.0.2.10") and row.mac.casefold() == "02:00:00:00:00:ab"
)
request = NetworkRequest(operation="delete", expected_reservation=target)
```

Replace the example identifiers with those of the intended device and check
the selected name. Tuple unpacking rejects missing or duplicate matches.
Omitted confirmation raises `RouterError`. Avoid concurrent configuration
operations. The firmware provides no atomic comparison between the final read
and submission.

- All three operations require enabled DHCP and unique IP and MAC addresses.
  A change in row order or contents before submission requires a fresh snapshot.
- Creation requires an in-pool address and a 1–20 character label using ASCII
  letters, digits, underscores or hyphens. Check address availability separately.
  The client does not inspect leases.
- Deletion checks static forwarding dependencies and matches the IP, MAC and
  name together. The client derives the selection from the fresh LAN display.
  Duplicate names are allowed.
- For a rename, use the edit request below with the original IP and MAC.
  The same pool and label constraints as creation apply. To change the IP,
  MAC or both, pass `reassign=True` to `apply_reservation` along with
  `expected=before` and `confirm=True`. The SDK checks static forwards at both
  addresses and rejects stale, conflicting or unchanged proposals. A live
  two-row test reassigned the second IP and MAC, verified the first row,
  then removed both temporary rows and confirmed the original snapshot.
  Reassignment does not force a client to give up its current lease.
  A mismatched editor stops the operation before the save request.
- Readback accepts reordered rows only when every other assignment is preserved.
- The method is limited to the reviewed router at `10.0.0.1`. Keep HTTP
  request logging disabled because form URLs include private session IDs.
- Success returns a fresh `DhcpSnapshot` after comparing all assignments and
  DHCP settings. A lost response triggers readback without a second write.
  If verification fails, inspect LAN Setup before considering a retry.
  There is no automatic rollback.

### Preview edits and deletions

Omitting `operation` preserves the original create preview. For an edit, copy
one complete result from `dhcp reservations --json` to `expected_reservation`
and specify its replacement under `reservation`. For a forward, use
`expected_forward` and `forward`. A linked edit must provide both pairs.
The expected rows must share the old address and the proposals must share
the new one. A reservation rename looks like this.

```json
{
  "operation": "edit",
  "expected_reservation": {
    "ip": "10.0.0.50",
    "mac": "02:00:00:00:00:50",
    "name": "example"
  },
  "reservation": {
    "ip": "10.0.0.50",
    "mac": "02:00:00:00:00:50",
    "name": "renamed"
  }
}
```

For a deletion, provide only the expected rows. This example uses the
forwarding summary shape returned by `port-forwards --json`. Preserve every
range in order. The protocol is absent from the summary.

```json
{
  "operation": "delete",
  "expected_forward": {
    "service": "Example",
    "server_ip": "10.0.0.50",
    "external_ports": [{"start": 8443, "end": 8443}],
    "internal_ports": [{"start": 443, "end": 443}]
  }
}
```

Use the same `network-plan` command for each file. Missing, stale or ambiguous
rows return `conflict`. Reservation matching ignores MAC letter case. The
planner excludes the matched row from collision checks and retains other
rules. If another static rule still points at an address being released or
assigned to a different MAC, the linked preview conflicts. Renaming a device
alone leaves that dependency intact. A protocol-only change cannot be
detected from a forwarding summary. Reads are sequential and the preview
does not lock router state.

### Check the current state

Reuse the exact request after a manual change. Keep the original expected
rows for edits and deletions. Neither command submits a form.

```sh
uv run netgear network-verify research/request.json --insecure
```

Check each requested result and the warnings. A successful command means
the comparison ran. The JSON carries its findings.

| Result | Meaning |
|---|---|
| `matched` | A single reservation matches the requested IP, MAC and device name. |
| `summary_match` | One forwarding summary matches the requested service, destination and ordered ranges. Protocol and reachability remain unverified. |
| `absent` | No related row was found for a deletion. The row could already have been absent. |
| `still_present` | The row requested for deletion is still visible. |
| `missing` | No candidate was found for a create or edit. |
| `different` | A related row exists but its visible fields differ. |
| `ambiguous` | Multiple candidates remain, possibly including the previous and new entries. |
| `null` | The request omitted this type of entry. |

The comparison checks the old and new IP or MAC for reservations, and the
old and new service label or overlapping external ports for forwarding.
Review a warning about a forward still targeting a released address even if
the reservation is absent. Read errors fail the command. An unavailable
table cannot establish absence.

## Public IP and routing

Use `netgear operation-mode` and `netgear wan --json` to check the Nighthawk's
role and WAN address. If an upstream gateway assigns a private WAN address,
check that gateway's model and WAN service before planning public IPv4
passthrough. The SDK has no verified public-IP passthrough control.
The VPN passthrough flags, DMZ setting, and router/AP/bridge selector each
have different effects. None is used as a substitute.

Use `netgear dns --json` to classify the WAN address without inferring an
upstream configuration. `private` covers RFC 1918, `shared` covers
100.64.0.0/10, and `global` describes a globally scoped unicast address.
Other special ranges report `other`. A disabled WAN, an unspecified address
or a non-router role reports `unavailable`. None of these results proves
inbound reachability. The SDK makes no requests to the upstream gateway.

## DNS

| Goal | Existing read | Limit |
|---|---|---|
| Register a public hostname | `netgear ddns` | Reports provider choices, selection and enablement. Does not register or update a hostname. |
| Resolve a device by name on the LAN | `netgear dhcp reservations` | Shows DHCP assignments. A name here does not establish a DNS record. |
| Choose upstream resolvers | `netgear dns --json` | Compares the configured mode and ordered active resolver list. |

The [R6900v2 manual](https://www.downloads.netgear.com/files/GDC/R6900v2/R6900v2_UM_EN.pdf#page=113)
describes the public dynamic DNS workflow. Registration alone does not verify
inbound connectivity.

### Changing upstream resolvers

The Python clients support experimental DNS changes for the observed
no-login Ethernet profile with DHCP addressing and the default WAN MAC.
The router saves the entire Internet Setup form. A save can interrupt
connectivity or DNS resolution. Keep local access available and avoid
concurrent edits.

Read the current state using an authenticated blocking client. Await both
client methods when using the async client.

```python
from ipaddress import IPv4Address

from netgear import DnsRequest

before = router.get_dns_status()
request = DnsRequest(mode="manual", servers=(IPv4Address("192.0.2.53"),))
```

The address above is reserved for documentation. Replace it with a working
resolver before saving. Manual mode accepts one or two distinct IPv4
addresses in priority order. To return to automatic assignment, use
`DnsRequest(mode="automatic")` with a fresh snapshot.

The following call **saves the change**.

```python
after = router.apply_dns(request, expected=before, confirm=True)
```

The client compares the latest observations with the supplied snapshot,
checks a fresh Ethernet form, and sends at most one save without invoking
Test. It then rereads the configuration and active SOAP status. Manual mode
requires the exact ordered resolver list. Automatic mode requires the saved
automatic choice and a populated active list. This does not check whether
the servers answer queries. Account and domain contents are copied from
the fresh form and only their presence is compared.

An unavailable status or failed read triggers up to two fresh read sessions,
after waits of five and ten seconds respectively. A definite mismatch stops
verification immediately. No save is replayed. If verification fails, inspect
the saved and active settings before retrying. There is no automatic rollback.

Two hardware checks switched from automatic to manual with the same single
active resolver. Immediate verification failed during the transition, including
one immediate reconnect. Independent later reads verified manual mode and the
active resolver. Both tests restored the automatic baseline and confirmed WAN
readiness. The delayed read strategy has simulated coverage. Two manual
resolvers were tested offline. This operation does not register a hostname,
change dynamic DNS or configure passthrough.

## Wi-Fi preview

```sh
uv run netgear wifi-plan
uv run netgear wifi-plan --radio-2-4 on --radio-5 off
uv run netgear wifi-plan --channel-2-4 6 --channel-5 auto --smart-connect off
uv run netgear wifi-plan --rotate-password both
```

The CLI reads wireless status and calculates the preview locally. Python
callers can reuse an existing snapshot with no additional requests.

```python
from netgear import WifiRequest, plan_wifi

current = await service.get_wireless_status()
preview = plan_wifi(current, WifiRequest(radio_5=False, rotate_password="2.4"))
print(preview.model_dump_json(indent=2))
```

Omitted preferences stay unchanged. The radio switches affect the band,
including any guest network. Hiding an SSID is a separate control. Check
`netgear wireless-advanced` for stored schedules. Channel bounds screen out
obvious band mismatches. The router's regional choices still need verification.

### Local password check

Use the Python helper with current observations from an open blocking client.
Await the two reads with an async client. The helper itself runs locally.

```python
from getpass import getpass
from pydantic import SecretStr
from netgear import plan_password_rotation

current = router.management.get_wireless_status()
primary = router.settings.get_primary_wireless()
preview = plan_password_rotation(current, primary, band="both", password=SecretStr(getpass("Proposed Wi-Fi key: ")))
```

Select `"2.4"`, `"5"` or `"both"`. Both means one candidate for both networks.
Smart Connect requires both. The helper supports primary WPA2-Personal and
checks for conflicting broadcast and channel observations. It accepts 8–63
printable ASCII characters or 64 hex digits. The returned plan contains no
key. This checks format only. It cannot determine password strength, detect
reuse of the current key or confirm a successful rotation. No save is sent.

### Primary Wi-Fi changes

The blocking and async Python clients support one channel or WPA2-Personal
password change at a time. Both operations are **experimental**. The router
saves both networks together and may disconnect clients. Use a wired
connection and avoid concurrent edits. The SDK relies on your declaration
of wired access. The CLI, API and MCP cannot submit these changes.

Read the profile from an open blocking client. Await each method with an
async client. This first example only reads.

```python
from netgear import WifiRequest

before = router.get_primary_snapshot()
print(before.channels_2_4, before.channels_5, before.dfs_channels)
```

The following examples **submit real changes**. Choose one operation with a
fresh snapshot. To set channel 36 on 5 GHz, use

```python
after = router.apply_primary(WifiRequest(channel_5=36), expected=before, confirm=True, wired=True)
```

To rotate only the 2.4 GHz password, use

```python
from getpass import getpass
from pydantic import SecretStr

after = router.apply_primary(
    WifiRequest(rotate_password="2.4"),
    expected=before,
    new_password=SecretStr(getpass("New Wi-Fi key: ")),
    confirm=True,
    wired=True,
)
```

The supported profile is the observed US configuration on 10.0.0.1 with
both radios enabled, Smart Connect off, WPA2-Personal, and mode ceilings of
600 and 1300 Mbps. Channel lists come from offline browser observation of
this specific profile. The firmware populates them dynamically. Explicit
choices are 1–11 on 2.4 GHz and 36, 40, 44, 48, 149, 153, 157 or 161 on
5 GHz. Both accept `"Auto"`. The SDK declines explicit DFS channels.
Auto leaves the actual channel to the router.

The parent page and both frames contain the existing Wi-Fi credentials.
The SDK compares them in memory and omits them from the result. Keep
HTTP tracing disabled. The snapshot carries a process-local check of the
saved fields, excluded from serialization. Reuse the original object.
A fresh read must match before submission. A second session reads back the
complete saved form after one POST, even if the response is lost. A mismatch
or unavailable readback requires manual inspection. There is no retry or
automatic rollback. This verifies stored preferences only. Test client
association separately.

Both channel and password payloads matched the browser's 66 fields for
each band in offline simulations. Live work covered display reads only.
No save, credential change or reconnection has been tested on hardware.

### Explicit radio changes

Experimental Python support covers one switch per call. A change can
interrupt service for primary and guest clients. Use a wired connection
and keep the router console available. The SDK relies on your declaration
of wired access. It cannot detect how you are connected.

For example, with a blocking client and a **previously disabled** 5 GHz band,
the following call submits a real change if its checks pass.

```python
from netgear import WifiRequest

before = router.settings.get_advanced_wireless()
after = router.apply_radio(WifiRequest(radio_5=True), expected=before, confirm=True)
```

Await both calls with the async client. Choose `radio_2_4` for the other band.
Disabling requires `wired=True`. The SDK refuses a last-radio shutdown, a
no-op, enabled schedules, stored periods, mixed requests or a stale
`AdvancedWireless` snapshot. It accepts only the reviewed form at 10.0.0.1.

**Check the preamble before saving either band.** If `before.band_5.preamble`
is `None`, the page selects long preamble during save. The SDK stops unless
you explicitly pass `accept_long_preamble=True` to accept this additional
change. A blank 2.4 GHz preamble is unsupported.

The router saves a whole form. Avoid concurrent edits. The SDK reads fresh
fields, submits once, then compares every modeled Advanced Wireless preference
with the expected result. Unmodeled fields such as WPS preferences are outside
that comparison. If readback fails or differs, inspect the router before any
retry. There is no automatic rollback. Use `wifi-verify` to cross-check SOAP.

Offline browser validation on the observed page produced the same form fields
as the SDK for disabling either band. Re-enabling has synthetic test coverage.
Neither operation has been submitted to hardware.

### Verify both bands

```sh
uv run netgear wifi-verify --radio-2-4 on --radio-5 on
uv run netgear wifi-verify --channel-5 153 --smart-connect off
```

Both commands compare preferences without applying them. With no flags,
`wifi-verify` still reports the SOAP switch, stored switch and schedule
enablement for each band. The reads are sequential. A change between them
can cause a disagreement. For offline comparison, pass
`netgear.verify_wifi(current, stored, request, primary=primary)` the SOAP
status, advanced settings, request and primary settings. Omitting the optional
primary snapshot limits offline channel comparison to SOAP.

- `matched` and `different` compare a requested value to its readback.
  Smart Connect uses SOAP. A channel request also reads the two primary
  frames. A mismatch between SOAP and the stored channel gives `inconsistent`.
  Auto describes a preference. It does not identify the channel in active use. Radio enablement requires
  agreement between SOAP and Advanced Wireless.
- `inconsistent` flags conflicting radio observations even when the switch
  was omitted. Refresh before relying on either observation.
- `null` means no comparison was requested. A requested password rotation
  is always `unverified`. No password is read for comparison.
- A schedule warning indicates a stored scheduling preference. Neither the
  warning nor the switch state establishes present signal or client connectivity.

The shared Wi-Fi planner accepts only a rotation intent. It never compares keys.
The Python-only save method above handles the proposed key separately. The [manual, pages 80–82](https://www.downloads.netgear.com/files/GDC/R6900v2/R6900v2_UM_EN.pdf#page=80)
describes the personal Wi-Fi passphrase settings. Keep the administrator
credential in the local environment separate from Wi-Fi credentials.

## LAN and Wi-Fi changes

Use an authenticated Python client on a verified wired connection. Await
the same calls on the async client. The examples below prepare proposals
without submitting them. All four methods require `confirm=True` and
`wired=True` to save. The wired flag is an operator declaration. These
methods submit once and compare a fresh read with the expected result.
If a read fails or differs, inspect the router before considering a retry.

| Read the baseline | Prepare the change | Submit through the client |
|---|---|---|
| `router.dhcp.snapshot()` | `PoolChange(start=first, end=last)` | `apply_pool` |
| `router.settings.get_access_control()` | `AccessChange(device=row, status="blocked")` | `apply_access` |
| `router.get_primary_snapshot()` | `SsidChange(band="5", ssid=name)` | `apply_primary` |
| `router.get_guest_snapshot()` | `GuestChange(band="5", enabled=True, password=key, allow_local_access=False)` | `apply_guest` |

Pass the change as the first argument and the original baseline as
`expected`. Use `IPv4Address` for pool addresses and `SecretStr` for Wi-Fi
names and keys. Reuse the original wireless snapshots in the same process.
Their private comparison values are excluded from JSON.

- Pool changes require enabled DHCP on a /24. The inclusive range must
  exclude the router and retain every reservation. Review active leases
  and static assignments separately. The method preserves the LAN IP,
  subnet and DHCP enablement.
- Access changes require an already enabled policy. Select an exact
  connected row from the baseline. Use `"allowed"` to reverse a block
  while the device remains in that table. The SDK rejects the managing
  device. Offline lists and the new-device default are read-only. A
  disconnect or row reorder can make readback inconclusive.
- A primary rename changes one band on the supported WPA2 profile.
  Use 1 to 32 printable ASCII characters without surrounding spaces.
  Channel and key changes remain separate operations.
- Guest changes support the enabled switch, broadcast, local access,
  name and WPA2-Personal key on one band. Omitted values are retained.
  Supplying a key selects WPA2. Enabling an open network is rejected.
  Confirm local access explicitly if a disabled profile previously
  permitted it. WEP, enterprise and mixed modes are unsupported.

Hardware checks read the LAN, access and wireless forms, and constructed
pool and both bands' Wi-Fi payloads locally. No such saves were made.
The observed access policy was disabled. Guest profiles were disabled
and open. The protected guest profile, its security transition and all
four save paths above have synthetic coverage only. Check association
and guest isolation independently after any future live save.
