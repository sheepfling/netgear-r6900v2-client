# Read contract audit

2027-01-01T05:29:03.170353+00:00

47/47 reads succeeded. 22/22 comparisons matched.

Fields describe SDK output only. Blank means null or whitespace. A field can vary across rows. Empty tables leave their child fields unseen. Sequential reads may differ if settings change.

| Read | Result | Populated | Blank | Empty collections | Unseen |
|---|---|---|---|---|---|
| get_system_info | ok | firmware, model | — | — | — |
| list_devices | ok | items[].ip, items[].mac, items[].name | — | — | — |
| get_device_inventory | ok | devices[].access, devices[].connection, devices[].ip, devices[].link_speed, devices[].mac, devices[].name, devices[].signal | devices[].link_speed | — | — |
| get_statistics | ok | interfaces[].counters.collisions, interfaces[].counters.rx_bytes_per_second, interfaces[].counters.rx_packets, interfaces[].counters.tx_bytes_per_second, interfaces[].counters.tx_packets, interfaces[].duplex, interfaces[].port, interfaces[].speed_mbps, interfaces[].uptime_seconds, lan_total.collisions, lan_total.rx_bytes_per_second, lan_total.rx_packets, lan_total.tx_bytes_per_second, lan_total.tx_packets, poll_interval_seconds, uptime_seconds | interfaces[].counters, interfaces[].duplex, interfaces[].speed_mbps, interfaces[].uptime_seconds | — | — |
| list_logs | ok | entries[].event, entries[].local_time | — | — | — |
| get_log_categories | ok | admin_connections, allowed_sites, blocked_sites, port_forwarding_triggering, readyshare, readyshare_mobile, router_operations, security_alerts, vpn, wireless_access, wireless_schedule | — | — | — |
| get_status | ok | attached_devices, router.firmware, router.model | — | — | — |
| get_readyshare_status | ok | http_status, state | — | — | — |
| get_firewall_status | ok | dmz_enabled, igmp_proxy_enabled, ipsec_passthrough, l2tp_passthrough, nat_filtering, port_scan_and_dos_protection, pptp_passthrough, respond_to_wan_ping, sip_alg_enabled | — | — | — |
| get_wps_status | ok | auto_lockout_enabled, failed_attempt_limit, keep_settings_2_4_ghz, keep_settings_5_ghz, router_pin_enabled | — | — | — |
| get_ipv6_status | ok | available_modes[], mode | — | — | — |
| get_vpn_status | ok | client_access, enabled, tap.port, tap.protocol, tun.port, tun.protocol | — | — | — |
| get_site_blocking | ok | mode | trusted_ip | keywords[] | — |
| get_service_blocking | ok | mode | — | rules[] | rules[].ip_scope, rules[].port, rules[].service_type |
| get_blocking_schedule | ok | adjust_for_daylight_saving, all_day, days[], end_minute, start_minute, time_zone_label | — | — | — |
| get_guest_wireless | ok | band_2_4.allow_local_access, band_2_4.broadcast, band_2_4.enabled, band_2_4.security_mode, band_5.allow_local_access, band_5.broadcast, band_5.enabled, band_5.security_mode | — | — | — |
| get_qos_settings | ok | device_table[].mac, device_table[].priority, enabled, service_rules[].category, service_rules[].name, service_rules[].priority, uplink_unit, uplink_value, wmm_2_4_ghz, wmm_5_ghz | — | device_rules[] | device_rules[].mac, device_rules[].priority |
| get_traffic_meter | ok | control, disconnect, enabled, flash_led, last_month.combined.average, last_month.combined.total, last_month.download.average, last_month.download.total, last_month.upload.average, last_month.upload.total, month.combined.average, month.combined.total, month.download.average, month.download.total, month.upload.average, month.upload.total, restart_day, restart_hour, restart_minute, today.combined.total, today.download.total, today.upload.total, week.combined.average, week.combined.total, week.download.average, week.download.total, week.upload.average, week.upload.total, yesterday.combined.total, yesterday.download.total, yesterday.upload.total | monthly_limit_hours, monthly_limit_mb, rounding_mb, today.combined.average, today.download.average, today.upload.average, warning_mb, warning_minutes, yesterday.combined.average, yesterday.download.average, yesterday.upload.average | — | — |
| get_internet_settings | ok | account_name_set, address_mode, dns_mode, domain_name_set, login_required, mac_mode | static_address, static_gateway, static_subnet_mask | manual_dns_servers[] | — |
| get_primary_wireless | ok | band_2_4.broadcast, band_2_4.security_mode, band_5.broadcast, band_5.security_mode, coexistence_20_40_mhz | — | — | — |
| get_advanced_wireless | ok | airtime_fairness, band_2_4.enabled, band_2_4.fragmentation_threshold, band_2_4.preamble, band_2_4.rts_threshold, band_2_4.schedule_enabled, band_2_4.transmit_power_percent, band_5.enabled, band_5.fragmentation_threshold, band_5.rts_threshold, band_5.schedule_enabled, band_5.transmit_power_percent, implicit_beamforming, mu_mimo | band_5.preamble | band_2_4.off_periods[], band_5.off_periods[] | band_2_4.off_periods[].end, band_2_4.off_periods[].recurrence, band_2_4.off_periods[].start, band_5.off_periods[].end, band_5.off_periods[].recurrence, band_5.off_periods[].start |
| get_ntp_status | ok | adjust_for_daylight_saving, server_source, time_zone_label | — | — | — |
| get_ddns_status | ok | enabled, provider | — | — | — |
| get_email_status | ok | download_notifications, enabled, immediate_alerts, log_frequency, smtp_authentication, smtp_ssl | local_hour, weekday | — | — |
| get_vlan_status | ok | displayed_groups[].priority, displayed_groups[].vlan_id, enabled, mode | — | — | — |
| get_led_status | ok | mode | — | — | — |
| get_access_control | ok | connected[].connection, connected[].ip, connected[].mac, connected[].status, enabled, new_devices | — | offline_allowed[], offline_blocked[] | offline_allowed[].connection, offline_allowed[].mac, offline_blocked[].connection, offline_blocked[].mac |
| get_operation_mode | ok | mode | — | — | — |
| get_web_management | ok | remote_enabled, remote_port, remote_scope, require_https | — | — | — |
| get_parental_controls | ok | enabled | — | — | — |
| get_wan_status | ok | address, addressing, connection_type, dns_enabled, dns_servers[], enabled, gateway, mac_override_enabled, mtu, subnet_mask | — | — | — |
| get_wan_lease | ok | address, dhcp_server, dns_servers[], gateway, lease_duration_minutes, remaining_minutes, subnet_mask | — | — | — |
| get_lan_status | ok | address, dhcp_enabled, subnet_mask | — | — | — |
| list_static_routes | ok | — | — | items[] | items[].active, items[].destination, items[].gateway, items[].name |
| list_port_forwards | ok | — | — | items[] | items[].external_ports[].end, items[].external_ports[].start, items[].internal_ports[].end, items[].internal_ports[].start, items[].server_ip, items[].service |
| get_port_triggering | ok | enabled, timeout_minutes | — | rules[] | rules[].enabled, rules[].inbound_connection, rules[].service, rules[].service_type, rules[].service_user |
| get_upnp_status | ok | advertisement_minutes, enabled, ttl_hops | — | mappings[] | mappings[].active, mappings[].external_port, mappings[].internal_port, mappings[].ip, mappings[].protocol |
| get_dhcp_settings | ok | enabled, pool_end, pool_start, router_address, subnet_mask | — | — | — |
| list_dhcp_reservations | ok | — | — | items[] | items[].ip, items[].mac, items[].name |
| get_wireless_status | ok | band_2_4.broadcast, band_2_4.channel, band_2_4.enabled, band_2_4.guest_enabled, band_2_4.mode, band_2_4.security, band_2_4.status, band_2_4.wpa_mode, band_5.broadcast, band_5.channel, band_5.enabled, band_5.guest_enabled, band_5.mode, band_5.security, band_5.status, band_5.wpa_mode, smart_connect | — | — | — |
| get_access_status | ok | access_control_enabled, parental_controls_enabled | — | — | — |
| get_links_status | basic links | devices[].access, devices[].connection, devices[].ip, devices[].link_speed, devices[].signal, source | devices[].link_speed | — | — |
| get_filter_status | ok | site_blocking_code | — | — | — |
| get_limit_status | ok | control, monthly_limit, restart_day, restart_hour, restart_minute | — | — | — |
| get_resources | ok | available_flash, cpu_percent, memory_percent, physical_flash, physical_memory | — | — | — |
| get_qos_status | ok | bandwidth.downlink, bandwidth.method_code, bandwidth.uplink, enabled | — | — | — |
| get_traffic_status | ok | enabled, last_month.connection_minutes, last_month.download.average, last_month.download.total, last_month.upload.average, last_month.upload.total, month.connection_minutes, month.download.average, month.download.total, month.upload.average, month.upload.total, today.connection_minutes, today.download.total, today.upload.total, week.connection_minutes, week.download.average, week.download.total, week.upload.average, week.upload.total, yesterday.connection_minutes, yesterday.download.total, yesterday.upload.total | today.download.average, today.upload.average, yesterday.download.average, yesterday.upload.average | — | — |

## Overlapping fields

- qos_status.enabled / qos_settings.enabled — match
- traffic_status.enabled / traffic_meter.enabled — match
- limit_status.restart_day / traffic_meter.restart_day — match
- limit_status.restart_hour / traffic_meter.restart_hour — match
- limit_status.restart_minute / traffic_meter.restart_minute — match
- wan_status.mac_override_enabled / internet_settings.mac_override_enabled — match
- wireless_status.band_2_4.guest_enabled / guest_wireless.band_2_4.enabled — match
- wireless_status.band_5.guest_enabled / guest_wireless.band_5.enabled — match
- wireless_status.band_2_4.broadcast / primary_wireless.band_2_4.broadcast — match
- wireless_status.band_5.broadcast / primary_wireless.band_5.broadcast — match
- lan_status.address / dhcp_settings.router_address — match
- lan_status.subnet_mask / dhcp_settings.subnet_mask — match
- lan_status.dhcp_enabled / dhcp_settings.enabled — match
- wan_status.address / wan_lease.address — match
- wan_status.subnet_mask / wan_lease.subnet_mask — match
- wan_status.dns_servers / wan_lease.dns_servers — match
- wan_status.gateway / wan_lease.gateway — match
- access_status.parental_controls_enabled / parental_controls.enabled — match
- access_status.access_control_enabled / access_control.enabled — match
- blocking_schedule.time_zone_label / ntp_status.time_zone_label — match
- blocking_schedule.adjust_for_daylight_saving / ntp_status.adjust_for_daylight_saving — match
- device_inventory / access_control connected IP and MAC pairs — match
