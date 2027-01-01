"""Contracts for separate page observations and static rendering."""

import asyncio
from collections import Counter
from pathlib import Path

import pytest
from pydantic import ValidationError

from netgear.controls import Control, WirelessReview
from netgear.home import parse_home
from netgear.navigation import inspect_document


def test_wireless_review() -> None:
    """The inspected form has two independent copies of the band controls."""
    review = WirelessReview.model_validate_json(Path("docs/advanced-wireless.json").read_bytes())
    assert review.visible_count == 28
    assert Counter(c.kind for c in review.controls) == {
        "checkbox": 11,
        "button": 7,
        "submit": 1,
        "text": 5,
        "select": 4,
    }
    for band in ("2.4 GHz", "5 GHz"):
        fields = {c.label: c for c in review.controls if c.section == band}
        assert len(fields) == 9
        assert fields["Fragmentation length"].bounds == (256, 2346)
        assert fields["CTS/RTS threshold"].bounds == (1, 2347)
        assert fields["Transmit power"].choices == ("100%", "75%", "50%", "25%")
        assert fields["Preamble mode"].choices == ("Long Preamble", "Short Preamble")
    for incomplete in (review.controls[1:], (*review.controls[1:], review.controls[1])):
        with pytest.raises(ValidationError, match="Missing or duplicated"):
            WirelessReview(
                model=review.model,
                firmware=review.firmware,
                captured_at=review.captured_at,
                controls=incomplete,
                visible_count=review.visible_count,
            )


def test_no_selected_values() -> None:
    """Reject accidental persistence of settings values or unexpected menu text."""
    with pytest.raises(ValidationError):
        Control.model_validate({"section": "WPS", "kind": "text", "label": "PIN", "value": "private"})
    with pytest.raises(ValidationError):
        Control.model_validate({"section": "5 GHz", "kind": "select", "label": "Power", "choices": ["private"]})


def test_static_visibility() -> None:
    """Track document positions without executing scripts or leaking values."""
    page = b"""<title>NETGEAR Router R6900v2</title><span>Home</span>
    <input type="hidden" value="private"><input value="private">
    <div style="display:none"><input type="radio"></div>
    <button>private</button><script>document.body.innerHTML=''</script>"""
    capture = asyncio.run(inspect_document(page, parse_home(page)))
    assert capture.widgets and len(capture.widgets) == 3
    assert capture.visible_positions == (1, 3)
    assert "private" not in capture.model_dump_json()
