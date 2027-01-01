import json
import os
from pathlib import Path

import pytest
from typer.testing import CliRunner

from netgear.cli import app
from netgear.discovery import Registry
from netgear.soap import Action


@pytest.mark.skipif(os.getenv("NETGEAR_LIVE") != "1", reason="requires local router")
def test_r6900v2(tmp_path: Path) -> None:
    """Run all reviewed SOAP operations against the configured R6900v2."""
    args = ["discover", "soap", "--read-only", "--output", str(tmp_path)]
    if os.getenv("NETGEAR_INSECURE") == "1":
        args.append("--insecure")
    result = CliRunner().invoke(app, args)
    assert result.exit_code == 0, result.output
    report = Registry.model_validate_json((tmp_path / "endpoints.json").read_text())
    assert report.observed_on.model == "R6900v2"
    assert report.observed_on.firmware == "V1.2.1.92"
    verified = {(op.service, op.action) for op in report.operations}
    unavailable: set[tuple[str, str]] = {("DeviceInfo:1", "GetAttachDevice2")} if report.unavailable else set()
    assert not verified.intersection(unavailable)
    assert verified | unavailable == {(f"{service}:1", method) for service, method in (a.value for a in Action)}


@pytest.mark.skipif(os.getenv("NETGEAR_LIVE") != "1", reason="requires local router")
def test_monitoring_live() -> None:
    """Check the management reads without printing or storing router data."""

    for args, field, count in [
        (["wan-lease"], "", 7),
        (["firewall"], "", None),
        (["wps"], "", None),
        (["ipv6"], "", None),
        (["vpn"], "", None),
        (["site-blocking"], "", None),
        (["service-blocking"], "", None),
        (["blocking-schedule"], "", None),
        (["wireless-guest"], "", None),
        (["qos-settings"], "", None),
        (["traffic-meter"], "", None),
        (["internet"], "", None),
        (["wireless-primary"], "", None),
        (["wireless-advanced"], "", None),
        (["ntp"], "", None),
        (["ddns"], "", None),
        (["email"], "", None),
        (["vlan"], "", None),
        (["led"], "", None),
        (["access-control"], "", None),
        (["operation-mode"], "", None),
        (["web-management"], "", None),
        (["parental-controls"], "", None),
        (["routes"], "", None),
        (["forward-presets"], "", None),
        (["port-forwards"], "", None),
        (["port-triggering"], "rules", None),
        (["upnp"], "mappings", None),
        (["dhcp", "settings"], "", 5),
        (["dhcp", "reservations"], "", None),
        (["stats", "interfaces"], "interfaces", 7),
        (["logs", "list"], "entries", None),
        (["logs", "categories"], "", 11),
    ]:
        result = CliRunner().invoke(
            app,
            [*args, "--json", *(["--insecure"] if os.getenv("NETGEAR_INSECURE") == "1" else [])],
        )
        assert result.exit_code == 0
        data = json.loads(result.output)
        if field:
            data = data[field]
        if count is not None:
            assert len(data) == count
