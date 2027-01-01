from pathlib import Path
from typing import cast

import httpx
import pytest
import respx
from respx.models import Call
from typer.testing import CliRunner

from netgear.cli import app
from netgear.discovery import Registry

URL = "https://10.0.0.1/soap/server_sa/"
INFO = Path(__file__).with_name("fixtures").joinpath("info.xml").read_text()
LOGIN = httpx.Response(
    200,
    text="<Body><ResponseCode>0</ResponseCode></Body>",
    headers={"Set-Cookie": "sid=private-session; Path=/"},
)
ROW = "1@1;192.168.1.3;private-device;00:11:22:33:44:55;wired"
runner = CliRunner()


@pytest.fixture(autouse=True)
def isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    Path(".env").write_text("ADDRESS=10.0.0.1\nUSERNAME=admin\nPASSWORD='private&<pwd>'\n")


def attached(rows: str) -> httpx.Response:
    return httpx.Response(
        200,
        text=f"""<Body><GetAttachDeviceResponse>
        <NewAttachDevice>{rows}</NewAttachDevice></GetAttachDeviceResponse>
        <ResponseCode>000</ResponseCode></Body>""",
    )


def test_discovery() -> None:
    with respx.mock() as mock:
        route = mock.post(URL).mock(side_effect=[LOGIN, httpx.Response(200, text=INFO), attached(ROW)])
        result = runner.invoke(app, ["discover", "--read-only"])
        assert result.exit_code == 0, result.output
        requests: list[httpx.Request] = [cast(Call, route.calls[i]).request for i in range(route.call_count)]
        assert [r.headers["SOAPAction"].split("#")[1] for r in requests] == [
            "SOAPLogin",
            "GetInfo",
            "GetAttachDevice",
        ]
        assert b"private&amp;&lt;pwd&gt;" in requests[0].content
        assert requests[1].headers["cookie"] == "sid=private-session"
        report = Path("research/endpoints.json").read_text()
        registry = Registry.model_validate_json(report)
        assert registry.observed_on.model == "R6900v2"
        assert len(registry.operations) == 3
        for value in ("private", "10.0.0.1", "192.168.1.3", "00:11", "admin"):
            assert value not in report.replace("admin credentials", "") + result.output


@pytest.mark.parametrize("rows", ["2", "1@broken", "1@1;bad;private;invalid", ""])
def test_bad_rows(rows: str) -> None:
    with respx.mock() as mock:
        mock.post(URL).mock(side_effect=[LOGIN, attached(rows)])
        result = runner.invoke(app, ["devices"])
        assert result.exit_code == 1
        assert "private" not in result.output


@pytest.mark.parametrize(
    "data",
    [
        "<Body><ResponseCode>401</ResponseCode></Body>",
        "<Body><ResponseCode>0</ResponseCode></Body>",
        "<bad",
        "<!DOCTYPE x><x/>",
    ],
)
def test_failed_login(data: str) -> None:
    with respx.mock() as mock:
        route = mock.post(URL).respond(200, text=data)
        result = runner.invoke(app, ["discover", "--read-only"])
        assert result.exit_code == 1
        assert route.call_count == 1
        assert not Path("research/endpoints.json").exists()
        assert "private" not in result.output


def test_no_redirect() -> None:
    with respx.mock() as mock:
        mock.post(URL).respond(307, headers={"Location": "https://example.org"})
        assert runner.invoke(app, ["devices"]).exit_code == 1
        assert len(mock.calls) == 1


def test_empty_list() -> None:
    with respx.mock() as mock:
        mock.post(URL).mock(side_effect=[LOGIN, httpx.Response(200, text=INFO), attached("0")])
        result = runner.invoke(app, ["status"])
        assert result.exit_code == 0
        assert "Attached devices: 0" in result.output


def test_missing_password() -> None:
    Path(".env").write_text("ADDRESS=10.0.0.1\nUSERNAME=admin\nPASSWORD=\n")
    assert "PASSWORD" in runner.invoke(app, ["status"]).output


def test_read_only_required() -> None:
    assert runner.invoke(app, ["discover"]).exit_code == 2


def test_forms() -> None:
    Path("sample.html").write_text(
        '<form><input value="private"><input type="hidden" value="private"><select></select></form>'
    )
    result = runner.invoke(app, ["forms", "sample.html"])
    assert result.exit_code == 0
    assert '"non_hidden_inputs": 1' in result.output
    assert "private" not in result.output


def test_home_challenge() -> None:
    """Authenticate only after a challenge and retain known labels once."""
    with respx.mock() as mock:
        route = mock.get("https://10.0.0.1/").mock(
            side_effect=[
                httpx.Response(401, headers={"WWW-Authenticate": 'Basic realm="router"'}),
                httpx.Response(
                    200,
                    text="""<title>NETGEAR Router R6900v2</title>
            <span>Home</span><span>Internet</span><span>Home</span><span>private</span>
            <a href="/private">private</a>""",
                ),
            ]
        )
        result = runner.invoke(app, ["home"])
        assert result.exit_code == 0
        assert route.call_count == 2
        assert "authorization" not in cast(Call, route.calls[0]).request.headers
        assert "authorization" in route.calls.last.request.headers
        assert result.output.count('"Home"') == 1
        assert "Internet" in result.output and "private" not in result.output


@pytest.mark.parametrize("status", [200, 302, 403])
def test_unrecognized_home(status: int) -> None:
    """Do not follow redirects or report arbitrary HTML as a home menu."""
    with respx.mock() as mock:
        mock.get("https://10.0.0.1/").respond(status, headers={"Location": "http://10.0.0.1/"}, text="private")
        result = runner.invoke(app, ["home"])
        assert result.exit_code == 1 and "private" not in result.output
        assert len(mock.calls) == 1
