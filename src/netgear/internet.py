"""Read the R6900v2 Ethernet Internet Setup display without applying or testing it."""

import re
from ipaddress import IPv4Address, IPv4Network
from typing import Literal, Self

from lxml import etree
from pydantic import Field, model_validator

from ._model import Record
from .display import Display
from .soap import RouterError

__all__ = ["InternetSettings", "parse_internet", "require_ethernet"]


class InternetSettings(Record):
    """Configured IPv4 preferences. Automatic fields are supplied by the WAN status read."""

    login_required: Literal[False]
    account_name_set: bool
    domain_name_set: bool
    address_mode: Literal["dhcp", "static"]
    static_address: IPv4Address | None
    static_subnet_mask: IPv4Address | None
    static_gateway: IPv4Address | None
    dns_mode: Literal["automatic", "manual"]
    manual_dns_servers: tuple[IPv4Address, ...] = Field(max_length=2)
    mac_mode: Literal["default", "computer", "custom"]

    @property
    def mac_override_enabled(self) -> bool:
        """Indicate selection of a cloned or explicitly supplied address."""
        return self.mac_mode != "default"

    @model_validator(mode="after")
    def validate_modes(self) -> Self:
        """Reject partial static settings or DNS overrides in automatic mode."""
        for field in (self.static_address, self.static_subnet_mask, self.static_gateway):
            if (field is not None) != (self.address_mode == "static"):
                raise ValueError("Address fields must agree with the selected mode.")
        if self.static_subnet_mask is not None:
            network = IPv4Network(f"0.0.0.0/{self.static_subnet_mask}")
            if network.netmask != self.static_subnet_mask:
                raise ValueError("Expected a subnet mask.")
        if bool(self.manual_dns_servers) != (self.dns_mode == "manual"):
            raise ValueError("DNS servers must agree with the selected mode.")
        return self


def require_ethernet(document: bytes) -> None:
    """Accept only the reviewed Internet Setup branch. Never execute navigation scripts."""
    try:
        page = Display(document)
        script = "\n".join(node.text or "" for node in page.root.iter("script"))
        script = re.sub(r"/\*.*?\*/|//[^\n]*", "", script, flags=re.DOTALL)

        def choice(key: str) -> str:
            (value,) = re.findall(r"\bvar\s+" + key + r'\s*=\s*"([^"]*)"\s*;', script)
            return value

        if (
            choice("typestr") not in ("dhcp", "no")
            or choice("wantraffictype") != ""
            or '"./BAS_ATM_ether.htm"' not in script
        ):
            raise ValueError
    except (ValueError, etree.LxmlError):
        raise RouterError("Unsupported Internet Setup mode or display.") from None


def parse_internet(document: bytes) -> InternetSettings:
    """Use only active fields. Never return account, domain or hardware identifiers."""
    try:
        page = Display(document)
        if page.radio("loginreq", {"yes", "no"}) != "no":
            raise ValueError
        fixed = page.radio("WANAssign", {"Dynamic", "Fixed"}) == "Fixed"
        manual = page.radio("DNSAssign", {"0", "1"}) == "1"
        mac = page.radio("MACAssign", {"0", "1", "2"})
        servers: tuple[IPv4Address, ...] = ()
        if manual:
            servers = (IPv4Address(page.field("c4_DAddr")),)
            secondary = page.field("c4_PDAddr").strip()
            if secondary and secondary != "0.0.0.0":
                servers += (IPv4Address(secondary),)
            if servers[0].is_unspecified:
                raise ValueError
        return InternetSettings(
            login_required=False,
            account_name_set=bool(page.field("system_name", "text").strip()),
            domain_name_set=bool(page.field("domain_name", "text").strip()),
            address_mode="static" if fixed else "dhcp",
            static_address=IPv4Address(page.field("c4_WPethr")) if fixed else None,
            static_subnet_mask=IPv4Address(page.field("c4_WMask")) if fixed else None,
            static_gateway=IPv4Address(page.field("c4_WGateway")) if fixed else None,
            dns_mode="manual" if manual else "automatic",
            manual_dns_servers=servers,
            mac_mode="default" if mac == "0" else "computer" if mac == "1" else "custom",
        )
    except (ValueError, KeyError, etree.LxmlError):
        raise RouterError("Invalid Internet Setup display.") from None
