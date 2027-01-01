"""Check offline traversal, redaction and the public JSON contract."""

from pathlib import Path
from typing import Final

import pytest
from pydantic import ValidationError
from typer.testing import CliRunner

from netgear.cli import app
from netgear.discovery import summarize_forms
from netgear.pages import FormSummary, PageReport, Topic, VisibleMenu, crawl

_FIXTURES: Final[Path] = Path(__file__).parent / "fixtures" / "pages"


def test_inventory(tmp_path: Path) -> None:
    """A CLI report round-trips without any arbitrary page strings."""
    output = tmp_path / "report.json"
    result = CliRunner().invoke(app, ["crawl", str(_FIXTURES), "--output", str(output)])
    assert result.exit_code == 0, result.output
    data = output.read_text()
    assert all(value not in data for value in ("private", "example.invalid", "settings.htm"))
    report = PageReport.model_validate_json(data)
    assert report == crawl(_FIXTURES)
    wireless, status = report.pages
    assert wireless.topics == (Topic.WIRELESS,)
    assert wireless.controls == FormSummary(forms=1, non_hidden_inputs=1, selects=1, textareas=1)
    assert wireless.controls == summarize_forms(_FIXTURES / "advanced/settings.htm")
    assert status.topics == (Topic.ATTACHED, Topic.STATUS)
    assert status.tables == 1
    assert not report.skipped


def test_links_and_invalid_pages(tmp_path: Path) -> None:
    """Ignore symlinks and preserve the position of unreadable content."""
    root = tmp_path / "pages"
    root.mkdir()
    (root / "a.htm").touch()
    (root / "b.HTML").write_text("<h1>Unknown private heading</h1>")
    (root / "linked.html").symlink_to(_FIXTURES / "status.html")
    (root / "nested").symlink_to(_FIXTURES)
    (root / "loop").symlink_to(root)
    report = crawl(root)
    assert report.skipped == (1,)
    assert len(report.pages) == 1
    assert report.pages[0].ordinal == 2
    assert report.pages[0].topics == ()


def test_closed_schema() -> None:
    """Reject unrecognized report fields and negative counts."""
    with pytest.raises(ValidationError):
        PageReport.model_validate_json('{"pages":[],"skipped":[],"private":"secret"}')
    with pytest.raises(ValidationError):
        FormSummary(forms=-1, non_hidden_inputs=0, selects=0, textareas=0)


def test_failure_preserves_existing_report(tmp_path: Path) -> None:
    """An empty directory or unusable export must not erase a prior report."""
    output = tmp_path / "pages.json"
    output.write_text("prior")
    for name in ("ignored.txt", "empty.html"):
        (tmp_path / name).touch()
        result = CliRunner().invoke(app, ["crawl", str(tmp_path), "--output", str(output)])
        assert result.exit_code == 1
        assert output.read_text() == "prior"


def test_live_menu_record() -> None:
    """Keep the manual menu observation distinct from verified page contents."""
    source = Path(__file__).resolve().parents[1] / "docs" / "advanced-setup.json"
    menu = VisibleMenu.model_validate_json(source.read_bytes())
    assert len(set(menu.items)) == len(menu.items) == 13
    assert set(menu.viewed) <= set(menu.items)
    assert Topic.ADVANCED_WIRELESS in menu.viewed
    assert VisibleMenu.model_validate_json(menu.model_dump_json()) == menu


def test_widget_evidence(tmp_path: Path) -> None:
    """Record static control types in order and discard values, names and choices."""
    page = tmp_path / "fixture.html"
    page.write_text("""<form><input type="hidden" value="private">
    <input type="RADIO" name="private" checked><input type="checkbox" disabled>
    <input required type="password" value="private"><select>
    <option selected>private</option><option>private</option></select>
    <input type="private"><button>private</button></form>""")
    report = crawl(tmp_path)
    widgets = report.pages[0].widgets
    assert widgets is not None
    assert [w.kind for w in widgets] == [
        "radio",
        "checkbox",
        "password",
        "select",
        "other",
        "button",
    ]
    assert widgets[1].disabled and widgets[2].required and widgets[3].options == 2
    assert "private" not in report.model_dump_json()
