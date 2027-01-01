"""The reviewed native index must stay aligned with the offline SDK and SOAP registry."""

from pathlib import Path

import pytest

from netgear.discovery import Registry
from scripts.read_surfaces import build_index

_DOCS = Path(__file__).resolve().parents[1] / "docs"


def test_index_is_current() -> None:
    registry = Registry.model_validate_json((_DOCS / "verified-soap.json").read_bytes())
    index = build_index(registry)
    assert index.model_dump_json(indent=2, exclude_defaults=True) + "\n" == (_DOCS / "read-surfaces.json").read_text()
    rows = {row.operation: row for row in index.reads}
    assert rows["list_devices"].result == "list[Device]"
    assert rows["get_links_status"].fallback == rows["list_devices"].soap[0]
    assert rows["list_dhcp_leases"].dependencies == ("get_dhcp_history", "list_devices")
    assert rows["list_dhcp_reservations"].pages == rows["get_dhcp_settings"].pages
    assert all(sum(map(bool, (row.pages, row.soap, row.dependencies))) == 1 for row in index.reads)


def test_missing_or_duplicate_soap_evidence() -> None:
    registry = Registry.model_validate_json((_DOCS / "verified-soap.json").read_bytes())
    last = registry.operations.pop()
    with pytest.raises(ValueError, match="SOAP evidence"):
        build_index(registry)
    registry.operations.extend((last, last))
    with pytest.raises(ValueError, match="SOAP evidence"):
        build_index(registry)
