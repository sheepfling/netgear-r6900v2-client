# R6900v2 coverage

29 of 33 target features have at least one verified operation on firmware
`V1.2.1.92`. Safari displayed the full build `V1.2.1.92_1.0.1`.
Live DHCP reads covered empty, one-row and two-row reservation tables.
Live forwarding reads covered empty, one-rule and two-rule tables.
Populated static routes, trigger rules, UPnP mappings,
site keywords, service rules, radio-off periods and offline allow/block lists
have synthetic tests only.
The [Advanced Setup inventory](advanced-setup.json) records visible navigation
separately from SDK support. Only Advanced Wireless Settings displayed its
contents before reauthentication. Its controls included radio scheduling,
fragmentation and CTS/RTS thresholds, preamble mode, transmit power, WPS,
implicit beamforming, MU-MIMO and airtime fairness. No values were saved.
Checked items indicate the specific operations below. Unchecked items
remain unverified on this firmware.

The [verified SOAP registry](verified-soap.json) includes login and 19 reads.
CPU and memory utilization and the site blocking mode code are available
outside this checklist. The code alone does not establish firewall rule
coverage. The separate HTTPS reads verify site and service modes and the
shared schedule. Configured settings alone cannot demonstrate enforcement.
A check mark covers only the listed fields. Page controls, editing and
other settings within each feature require separate verification.

The [monitoring review](monitoring.json) records the separate HTTPS observations.
The statistics and logs reads work independently of SOAP. The detailed
device list has also returned truncated XML during live testing. The SDK discards malformed XML and requests a fresh basic inventory.
A successful fallback keeps link metrics available. Discovery omits the
failed detailed action from verified operations and includes it in
`unavailable`. A malformed fallback fails the check. The linked SOAP
registry records a previous successful run on this firmware.

## Additional reads outside the checklist

The [interface guide](interfaces.md#administration-and-access-control)
describes NTP, dynamic DNS, email preferences, VLAN and bridge settings,
and LED behavior. [Router role and management](interfaces.md#router-role-web-administration-and-parental-controls)
covers operation mode, web management and the local parental switch. These extend the original scope without changing its
denominator. Live checks covered stored settings only. SMTP delivery,
DNS updates, time synchronization and VLAN enforcement remain unverified.

## System

- [x] Router information (model)
- [x] Firmware information (version)
- [x] System uptime (seconds)
- [x] Reboot (one SDK submission, lower uptime and ready WAN after reconnection)
- [ ] Configuration backup and restore ([native download verified](sdk-operations.md), restore preflight verified live, submission tested offline)
- [x] System logs (sanitized events, local times and 11 logging categories)

## Networking

- [x] WAN configuration (address and MAC selection modes, IPv4 address, gateway, mask, MTU, connection type, DHCP server and lease times)
- [x] LAN configuration (router IPv4 address and mask)
- [x] DNS configuration (automatic selection, enabled flag and ordered upstream server list, one manual resolver and return to automatic verified live)
- [x] DHCP configuration (server switch and configured IPv4 pool bounds)
- [x] DHCP reservations ([creation, rename, reassignment, readback and cleanup verified live](network-controls.md#dhcp-hardware-check))
- [x] Static routes (empty list verified live, populated summaries synthetic only)
- [x] IPv6 (selected mode and nine choices, disabled during live validation)

## Wireless

- [x] 2.4 GHz settings (status, channel, mode, broadcast, power, thresholds, preamble and scheduling)
- [x] 5 GHz settings (status, channel, mode, broadcast, power, thresholds, preamble and scheduling)
- [x] Smart Connect (switch)
- [x] Wireless security (per-band primary and guest security modes, SOAP encryption and WPA modes)
- [x] Guest networks (per-band switch, broadcast, combined local access and security mode)
- [x] WPS (PIN preference, automatic lockout policy, failure limit and per-band preservation settings)

## Devices and security

- [x] Attached devices (IP, MAC, name, connection type, link speed, signal and access status from a single counted response)
- [x] Access control (switches, new-device policy, connected devices and empty offline lists)
- [x] Port forwarding (ten presets and [creation, rename, two-rule remapping and cleanup](network-controls.md#explicit-forwarding-changes) verified live)
- [x] Port triggering (global switch, timeout and empty list)
- [x] Firewall settings (WAN protection, DMZ switch, ping, NAT, SIP ALG, IGMP proxy and VPN passthrough)
- [x] UPnP (switch, advertisement period, TTL and empty mappings)
- [x] VPN configuration (OpenVPN switch, TUN and TAP transports and access scope, disabled during live validation)

## Monitoring and services

- [x] Ethernet port statistics (link speed, duplex and uptime, shared LAN counters)
- [x] Wireless statistics (per-radio counters, per-device signal and link speed when reported)
- [x] Traffic meter (switch, five time windows with combined totals, limit mode, rounding, warnings, cutoff preferences and restart schedule)
- [x] QoS (switch, WMM per band, uplink value and unit, service and device priorities, raw SOAP bandwidth and method code). Explicit device rules have synthetic coverage only.
- [ ] ReadySHARE (guest HTTP no-shares response verified, positive listing unverified)
- [ ] USB storage
- [ ] Download manager

## Navigation evidence

In the reviewed Advanced menu, four initially hidden entries had disabled
display flags. These were ARP Protection/IP-MAC Binding, Wireless Repeating
Function, Device Mode and Facebook Wi-Fi. No destination was requested for
these entries. The separate Router / AP / Bridge Mode display returned
router mode. Parental Controls linked outside the router. Its independent
SOAP switch was checked locally. The unresolved menu entries were
ReadySHARE Printer and ReadySHARE Vault.

The navigation report distinguishes related manual or screenshot evidence
from verified reads. A classified menu row alone does not establish API or
field coverage. Rebuild the [review](../research/review.md) after firmware
or configuration changes.

## API discovery priorities

1. Verify larger reservation tables and populated static route rows when present. Keep the router unchanged.
2. Verify multi-rule forwarding tables and populated triggering and UPnP tables when present.
3. Verify populated blocking lists and radio-off periods when present.
4. Verify additional IPv6 and VPN mode fields if already configured. Never initiate WPS pairing during discovery.
5. Keep USB-dependent reads on hold. Preserve the separation between read-only discovery and approved writes.

For each read, document the fields and units, validate the firmware response,
test empty and malformed inputs, and compare Python, CLI, REST and MCP output.
A screen label alone does not establish API support.
