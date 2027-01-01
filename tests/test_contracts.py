"""Prevent environment, transport and service contracts from drifting."""

import ast
import asyncio
import inspect
import os
from enum import Enum
from ipaddress import IPv4Address
from pathlib import Path
from typing import get_args, get_origin, get_type_hints

import httpx
import pytest
import respx
from pydantic import BaseModel, ValidationError

import netgear
from netgear import AsyncNetgearClient, RouterConfig, RouterError, RouterService, SyncRouterService
from netgear._responses import Lan, Link
from netgear.soap import Soap


def test_config_precedence_and_isolation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / ".env"
    monkeypatch.setenv("ADDRESS", "10.0.0.2")
    monkeypatch.setenv("USERNAME", "environment-user")
    monkeypatch.setenv("PASSWORD", "environment-password")
    initial = RouterConfig.load(path=path)
    assert initial.username == "environment-user"
    assert initial.address == IPv4Address("10.0.0.2")
    path.write_text("ADDRESS=10.0.0.1\nUSERNAME=file-user\nPASSWORD='private-${USERNAME}#literal'\n")
    resolved = RouterConfig.load(path=path)
    assert resolved.address == IPv4Address("10.0.0.1")
    assert resolved.password.get_secret_value() == "private-${USERNAME}#literal"
    assert resolved.username == "file-user"
    assert resolved.model_dump() == {"address": resolved.address}
    for secret in ("private-", "file-user"):
        assert secret not in repr(resolved) + resolved.model_dump_json()
    assert os.environ["PASSWORD"] == "environment-password"
    overridden = RouterConfig.load(path=path, host="10.0.0.3", username="explicit")
    assert overridden.username == "explicit" and str(overridden.address) == "10.0.0.3"
    assert overridden.password == resolved.password
    path.write_text("PASSWORD=\n")
    with pytest.raises(ValidationError):
        RouterConfig.load(path=path)


@pytest.mark.parametrize("host", ["127.0.0.1", "8.8.8.8", "0.0.0.0", "https://example.com"])
def test_reject_invalid_configuration(host: str) -> None:
    with pytest.raises(ValidationError) as error:
        RouterConfig.model_validate({"address": host, "username": "admin", "password": "private-canary"})
    assert "private-canary" not in str(error.value)


def test_public_returns_are_exported_models() -> None:
    """Every public management read returns a validated model or a list of them."""
    for name, method in inspect.getmembers(RouterService, inspect.iscoroutinefunction):
        if name.startswith("_"):
            continue
        result = get_type_hints(method)["return"]
        if get_origin(result) is list:
            (result,) = get_args(result)
        assert inspect.isclass(result) and issubclass(result, BaseModel), name
        assert result.model_config.get("extra") == "forbid", name
        assert result.model_config.get("validate_default"), name
        assert result.model_config.get("frozen"), name
        assert result.__name__ in netgear.__all__
        assert getattr(netgear, result.__name__) is result


@pytest.mark.parametrize(
    "extra", ["<modelname>private-canary</modelname>", "<FirmwareVersion>private-canary</FirmwareVersion>"]
)
def test_duplicate_soap_fields_are_rejected(extra: str) -> None:
    async def run() -> None:
        async with AsyncNetgearClient("10.0.0.1", "admin", "synthetic") as router:
            await router.system.get_info()

    with respx.mock() as mock:
        mock.post("https://10.0.0.1/soap/server_sa/").mock(
            side_effect=[
                httpx.Response(
                    200, headers={"Set-Cookie": "sid=example"}, text="<Body><ResponseCode>0</ResponseCode></Body>"
                ),
                httpx.Response(
                    200,
                    text=f"""<Body><GetInfoResponse><ModelName>R6900v2</ModelName>
             <Firmwareversion>v1</Firmwareversion>{extra}</GetInfoResponse><ResponseCode>0</ResponseCode></Body>""",
                ),
            ]
        )
        with pytest.raises(RouterError, match="Ambiguous SOAP") as error:
            asyncio.run(run())
        assert "private-canary" not in str(error.value)


def test_soap_returns_validated_lan_fields() -> None:
    async def read() -> Lan:
        soap = Soap("10.0.0.1", verify=True)
        try:
            await soap.login("admin", "synthetic")
            return await soap.read(Lan)
        finally:
            await soap.close()

    with respx.mock() as mock:
        mock.post("https://10.0.0.1/soap/server_sa/").mock(
            side_effect=[
                httpx.Response(
                    200, headers={"Set-Cookie": "sid=example"}, text="<Body><ResponseCode>0</ResponseCode></Body>"
                ),
                httpx.Response(
                    200,
                    text="""<Body><GetInfoResponse>
                <NewLANIP>10.0.0.1</NewLANIP><NewLANSubnet>255.255.255.0</NewLANSubnet>
                <NewDHCPEnabled>1</NewDHCPEnabled><SSID>private-canary</SSID>
                </GetInfoResponse><ResponseCode>0</ResponseCode></Body>""",
                ),
            ]
        )
        result = asyncio.run(read())
    assert isinstance(result, Lan)
    assert result.address == IPv4Address("10.0.0.1")
    assert result.dhcp is True
    assert "private-canary" not in result.model_dump_json()


def test_structured_returns_have_docstrings() -> None:
    root = Path(__file__).resolve().parents[1] / "src" / "netgear"
    containers = ("list[", "tuple[", "dict[", "set[", "Iterator[", "Generator[", "Mapping[", "Sequence[")
    missing: list[str] = []
    for path in sorted(root.rglob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if (
                isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                and node.returns
                and not ast.get_docstring(node)
            ):
                annotation = ast.unparse(node.returns)
                if any(key in annotation for key in containers):
                    missing.append(f"{path.name}:{node.name}")
    assert not missing


def test_nested_domain_types_are_public() -> None:
    """Every SDK model and enum in a public result can be imported directly."""

    def check(annotation: object) -> None:
        if (
            inspect.isclass(annotation)
            and issubclass(annotation, (BaseModel, Enum))
            and annotation.__module__.startswith("netgear.")
        ):
            assert annotation.__name__ in netgear.__all__
            assert getattr(netgear, annotation.__name__) is annotation
        for item in get_args(annotation):
            check(item)

    for name in netgear.__all__:
        model = getattr(netgear, name)
        if inspect.isclass(model) and issubclass(model, BaseModel):
            for field in model.model_fields.values():
                check(field.annotation)


def test_link_metrics_are_normalized_at_the_boundary() -> None:
    fields = {
        "IP": "192.0.2.1",
        "ConnectionType": "wired",
        "Linkspeed": " 0 ",
        "SignalStrength": " ",
        "AllowOrBlock": "Allow",
    }
    link = Link.model_validate(fields)
    assert link.speed == 0 and link.signal is None
    for key, value in (
        ("Linkspeed", "1.0"),
        ("SignalStrength", "101"),
        ("ConnectionType", "other"),
        ("AllowOrBlock", "yes"),
    ):
        with pytest.raises(ValidationError):
            Link.model_validate(fields | {key: value})


@pytest.mark.parametrize("invalid", [True, 6.0, "6", "auto", 0, 15, 153])
def test_preview_requires_typed_24ghz_channels(invalid: object) -> None:
    with pytest.raises(ValidationError):
        netgear.WifiRequest.model_validate({"channel_2_4": invalid})


def test_wifi_request_schema_describes_each_preference() -> None:
    for name, field in netgear.WifiRequest.model_fields.items():
        assert field.description, name
        assert not field.is_required()
    request = netgear.WifiRequest(channel_2_4=6, channel_5="Auto", radio_5=False)
    assert netgear.WifiRequest.model_validate_json(request.model_dump_json()) == request


def test_sync_and_async_service_parity() -> None:
    def methods(service: type[RouterService] | type[SyncRouterService], *, asynchronous: bool) -> set[str]:
        """Return the names of all public reads after checking their calling convention."""
        names: set[str] = set()
        for name, method in inspect.getmembers(service, inspect.isfunction):
            if name.startswith("_"):
                continue
            assert inspect.iscoroutinefunction(method) == asynchronous
            assert inspect.signature(method) == inspect.signature(getattr(RouterService, name))
            names.add(name)
        return names

    assert methods(RouterService, asynchronous=True) == methods(SyncRouterService, asynchronous=False)
