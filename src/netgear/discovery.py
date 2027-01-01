"""Record only the reviewed operations that returned validated data."""

from typing import Final, Literal

from pydantic import Field

from . import _responses as wire
from ._model import Record
from .client import AsyncNetgearClient, RouterInfo
from .pages import FormSummary, summarize_forms
from .soap import PATH, Action

__all__ = ["FormSummary", "Observation", "Registry", "discover", "summarize_forms"]


class Observation(Record):
    """Reviewed SOAP contract for one successful request."""

    action: str = Field(description="SOAP operation name.")
    service: str = Field(description="Service name and protocol version.")
    inputs: tuple[str, ...] = Field(description="Request field names in wire order.")
    outputs: tuple[str, ...] = Field(description="Response fields used by the client.")
    authentication: str = Field(description="Authentication used for this observation.")
    modifies_configuration: Literal[False] = Field(default=False, description="Read-only operation.")
    method: Literal["POST"] = Field(default="POST", description="HTTP request method.")
    path: str = Field(default=PATH, description="Router-relative SOAP path.")


class Registry(Record):
    """Validated operations observed on a specific firmware version."""

    schema_version: Literal[1] = Field(default=1, description="Registry format version.")
    observed_on: RouterInfo = Field(description="Router identity returned during discovery.")
    unavailable: tuple[Literal["DeviceInfo:1 / GetAttachDevice2"], ...] = Field(
        default=(),
        description="Detailed XML was malformed. Link metrics came from the validated basic inventory.",
    )
    operations: list[Observation] = Field(description="Successful operations in request order.")


_MANAGEMENT_READS: Final[tuple[type[wire.Response], ...]] = (
    wire.Wan,
    wire.Link,
    wire.Filter,
    wire.Limit,
    wire.Lan,
    wire.Radio,
    wire.Guest,
    wire.Radio5,
    wire.Guest5,
    wire.SmartConnect,
    wire.Access,
    wire.Parental,
    wire.Resources,
    wire.Qos,
    wire.Bandwidth,
    wire.Meter,
    wire.Traffic,
)


def _outputs(schema: type[wire.Response]) -> tuple[str, ...]:
    """Return the required registry paths in wire order, including nested device columns."""
    names = schema.field_names(required_only=True)
    if schema is wire.Link:
        return tuple(f"NewAttachDevice/Device/{name}" for name in names)
    return names


async def discover(router: AsyncNetgearClient, *, management: bool = False) -> Registry:
    """Record only verified actions and disclose any use of basic link data."""
    info = await router.system.get_info()
    await router.devices.list()
    extra: dict[Action, tuple[str, ...]] = {}
    fallback = False
    if management:
        reads = router.management
        wan = await reads.get_wan_status()
        if wan.mac_override_enabled is not None:
            extra[Action.WAN] = ("NewMACAddressOverride",)
        fallback = (await reads.get_links_status()).source == "basic"
        await reads.get_filter_status()
        await reads.get_limit_status()
        await reads.get_lan_status()
        wireless = await reads.get_wireless_status()
        for operation, radio in (
            (Action.RADIO_24, wireless.band_2_4),
            (Action.RADIO_5, wireless.band_5),
        ):
            if radio.wpa_mode is not None:
                extra[operation] = ("NewWPAEncryptionModes",)
        await reads.get_access_status()
        resources = await reads.get_resources()
        extra[Action.RESOURCES] = tuple(
            key
            for key, value in (
                ("NewPhysicalMemory", resources.physical_memory),
                ("NewPhysicalFlash", resources.physical_flash),
                ("NewAvailableFlash", resources.available_flash),
            )
            if value is not None
        )
        await reads.get_qos_status()
        await reads.get_traffic_status()
    operations: list[Observation] = []
    for action, inputs, outputs in (
        (Action.LOGIN, ("Username", "Password"), ("session cookie",)),
        (Action.INFO, (), wire.Identity.field_names()),
        (Action.DEVICES, (), wire.Attached.field_names()),
        *((schema.action, (), _outputs(schema)) for schema in _MANAGEMENT_READS if management),
    ):
        if fallback and action is Action.LINKS:
            continue
        service, method = action.value
        operations.append(
            Observation(
                action=method,
                service=f"{service}:1",
                inputs=inputs,
                outputs=outputs + extra.get(action, ()),
                authentication="admin credentials" if action is Action.LOGIN else "session cookie",
            )
        )
    return Registry(
        observed_on=info,
        operations=operations,
        unavailable=("DeviceInfo:1 / GetAttachDevice2",) if fallback else (),
    )
