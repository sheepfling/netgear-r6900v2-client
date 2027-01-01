"""Read the R6900v2 QoS Setup display without running its scripts or speed test."""

import re
from enum import StrEnum
from types import MappingProxyType
from typing import Final, Literal

from lxml import etree
from pydantic import Field

from ._model import Record
from .display import Display
from .soap import RouterError

__all__ = ["DevicePriority", "Priority", "QosSettings", "ServicePriority", "parse_qos"]


class Priority(StrEnum):
    """Stored QoS priority from highest to lowest."""

    HIGHEST = "highest"
    HIGH = "high"
    NORMAL = "normal"
    LOW = "low"


# Stored priority is a selectedIndex, not the reversed HTML option value.
_PRIORITIES: Final[MappingProxyType[str, Priority]] = MappingProxyType(
    {"0": Priority.HIGHEST, "1": Priority.HIGH, "2": Priority.NORMAL, "3": Priority.LOW}
)


class ServicePriority(Record):
    """Application or game rule with a user-controlled label."""

    category: Literal["application", "game"]
    name: str = Field(min_length=1, max_length=256, description="Untrusted rule label.")
    priority: Priority


class DevicePriority(Record):
    """MAC address and priority from one explicitly identified table."""

    mac: str = Field(pattern=r"^(?:[a-fA-F0-9]{2}:){5}[a-fA-F0-9]{2}$")
    priority: Priority


class QosSettings(Record):
    """Stored display values. The device table includes devices without explicit rules."""

    enabled: bool
    wmm_2_4_ghz: bool
    wmm_5_ghz: bool
    uplink_value: float = Field(ge=0, allow_inf_nan=False, description="Stored input, even when QoS is disabled.")
    uplink_unit: Literal["Kbps", "Mbps"]
    service_rules: tuple[ServicePriority, ...]
    device_rules: tuple[DevicePriority, ...]
    device_table: tuple[DevicePriority, ...]


def _rules(
    script: str, key: Literal["apply_qos_rules", "apply_qos_adv_rules"]
) -> tuple[list[ServicePriority], list[DevicePriority]]:
    """Return service rules and device rows separately, in their original order."""
    (raw,) = re.findall(
        r"^[ \t]*var\s+" + key + r'\s*=\s*"([^"\r\n]*)"[ \t]*;?[ \t]*(?:/\*[^\r\n]*?\*/)?[ \t\r]*$',
        script,
        re.MULTILINE,
    )
    services: list[ServicePriority] = []
    devices: list[DevicePriority] = []
    seen: set[str] = set()
    if raw:
        for record in raw.split("\x01"):
            category, name, source, _, code = record.split("\x02")
            priority = _PRIORITIES[code]
            if category == "2":
                if source.lower() in seen:
                    raise ValueError
                seen.add(source.lower())
                devices.append(DevicePriority(mac=source, priority=priority))
            elif category in ("0", "1"):
                services.append(
                    ServicePriority(
                        category="application" if category == "0" else "game",
                        name=name,
                        priority=priority,
                    )
                )
            else:
                raise ValueError
    return services, devices


def parse_qos(document: bytes) -> QosSettings:
    """Validate both copies of the uplink control and read literal rule lists."""
    try:
        page = Display(document)
        script = "\n".join(e.text or "" for e in page.root.iter("script"))
        if not re.search(r'var\s+str_priorty\s*=\s*new Array\("Highest",\s*"High",\s*"Normal",\s*"Low"\)', script):
            raise ValueError
        services, rules = _rules(script, "apply_qos_rules")
        _, table = _rules(script, "apply_qos_adv_rules")
        inputs = page.root.findall(".//input[@name='tcbw_value']")
        if len(inputs) != 2 or {node.get("id") for node in inputs} != {"bw_url", "bw_btn"}:
            raise ValueError
        (amount,) = {node.get("value", "") for node in inputs if node.get("type") == "text"}
        if any(node.get("type") != "text" for node in inputs) or not re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", amount):
            raise ValueError
        menus = page.root.findall(".//select[@name='tcbw_unit']")
        if len(menus) != 2 or any(
            [opt.get("value") for opt in menu.iter("option")] != ["Kbps", "Mbps"] for menu in menus
        ):
            raise ValueError
        return QosSettings.model_validate(
            {
                "enabled": page.switch("qosEnable"),
                "wmm_2_4_ghz": page.switch("wmm_enable_24G"),
                "wmm_5_ghz": page.switch("wmm_enable_5G"),
                "uplink_value": float(amount),
                "uplink_unit": page.field("h_tcbw_unit"),
                "service_rules": services,
                "device_rules": rules,
                "device_table": table,
            }
        )
    except (ValueError, KeyError, etree.LxmlError):
        raise RouterError("Invalid QoS Setup display.") from None
