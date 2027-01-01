"""The counted, delimited attached-device response used by the SDK."""

from collections.abc import Iterator
from dataclasses import dataclass
from ipaddress import IPv4Address
from typing import Annotated

from pydantic import Field, NonNegativeInt

from ._model import Record
from ._network import Connection, DeviceAccess, Signal
from .soap import RouterError

__all__ = ["Device", "DeviceInventory", "DeviceLink", "InventoryDevice", "parse_device_inventory", "parse_inventory"]


type _Mac = Annotated[str, Field(pattern=r"^(?:[a-fA-F0-9]{2}:){5}[a-fA-F0-9]{2}$")]


class Device(Record):
    """Attached IPv4 device with an untrusted name and hardware address."""

    ip: IPv4Address
    mac: _Mac
    name: str


def parse_inventory(payload: str) -> list[Device]:
    """Return validated identities in router order, including rows without link metrics."""
    return [row.device for row in _rows(payload)]


@dataclass(frozen=True, slots=True)
class _Row:
    device: Device
    columns: tuple[str, ...]


def _rows(payload: str) -> Iterator[_Row]:
    """Yield counted identities and the remaining protocol columns in router order."""
    count, *rows = payload.strip().split("@")
    if count != str(len(rows)):
        raise RouterError("Incomplete attached device list.")
    for index, row in enumerate(rows, 1):
        try:
            position, ip, name, mac, *extra = row.split(";")
            if position != str(index):
                raise ValueError
            yield _Row(device=Device(ip=IPv4Address(ip), name=name, mac=mac), columns=tuple(extra))
        except ValueError:
            raise RouterError("Invalid attached device record.") from None


class DeviceLink(Record):
    """IP and firmware link metrics. Values are not measured throughput."""

    ip: IPv4Address
    connection: Connection
    link_speed: NonNegativeInt | None
    signal: Signal | None
    access: DeviceAccess


class InventoryDevice(DeviceLink):
    """Identity and link fields from one counted SOAP row. Names are untrusted."""

    mac: _Mac
    name: str

    def link(self) -> DeviceLink:
        """Project metrics without carrying private device names or MACs into links."""
        return DeviceLink(
            ip=self.ip,
            connection=self.connection,
            link_speed=self.link_speed,
            signal=self.signal,
            access=self.access,
        )


class DeviceInventory(Record):
    """One complete GetAttachDevice response in firmware order."""

    devices: tuple[InventoryDevice, ...]


def parse_device_inventory(payload: str) -> DeviceInventory:
    """Require every row to carry the full set of link columns."""
    records: list[InventoryDevice] = []
    seen: set[tuple[IPv4Address, str]] = set()
    for row in _rows(payload):
        device = row.device
        key = (device.ip, device.mac.lower())
        if key in seen:
            raise RouterError("Duplicate device in attached inventory.")
        seen.add(key)
        try:
            connection, speed, signal, access = row.columns
            records.append(
                InventoryDevice.model_validate(
                    {
                        "ip": device.ip,
                        "mac": device.mac,
                        "name": device.name,
                        "connection": connection,
                        "link_speed": speed.strip() or None,
                        "signal": signal.strip() or None,
                        "access": access,
                    }
                )
            )
        except ValueError:
            raise RouterError("Invalid attached device metrics.") from None
    return DeviceInventory(devices=tuple(records))
