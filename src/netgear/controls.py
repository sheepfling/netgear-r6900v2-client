"""Reviewed UI evidence for the Advanced Wireless Settings page."""

from datetime import datetime
from typing import Literal, Self

from pydantic import Field, PositiveInt, model_validator

from ._model import Record

__all__ = ["Control", "WirelessReview"]


class Control(Record):
    """One reviewed label, grouped by band or by page section."""

    section: Literal["Page", "2.4 GHz", "5 GHz", "WPS", "Performance"]
    label: str = Field(min_length=1, description="Reviewed display label without current values.")
    kind: Literal["button", "submit", "checkbox", "text", "select"]
    choices: tuple[Literal["Long Preamble", "Short Preamble", "100%", "75%", "50%", "25%"], ...] = Field(
        default=(),
        description="All static option labels in source order without the selection.",
    )
    maxlength: PositiveInt | None = Field(default=None, description="HTML input character limit.")
    bounds: tuple[int, int] | None = Field(default=None, description="Printed lower and upper limits.")

    @model_validator(mode="after")
    def validate_constraints(self) -> Self:
        """Require menu choices and reject constraints on unrelated control types."""
        if bool(self.choices) != (self.kind == "select") or len(set(self.choices)) != len(self.choices):
            raise ValueError("Expected distinct choices on menus only.")
        if (self.maxlength or self.bounds) and self.kind != "text":
            raise ValueError("Only text fields have entry limits.")
        if self.bounds and self.bounds[0] > self.bounds[1]:
            raise ValueError("Reversed field bounds.")
        return self

    def description(self) -> str:
        """Format choices and constraints for a Markdown table cell."""
        details: list[str] = list(self.choices)
        if self.bounds:
            details.append(f"{self.bounds[0]}\u2013{self.bounds[1]}")
        if self.maxlength:
            details.append(f"Max {self.maxlength} characters")
        return ", ".join(details) or "—"


class WirelessReview(Record):
    """Reviewed static Chromium render of an authenticated HTTPS response."""

    model: Literal["R6900v2"]
    firmware: Literal["V1.2.1.92_1.0.1"]
    captured_at: datetime = Field(description="Time of the authenticated document response.")
    controls: tuple[Control, ...] = Field(min_length=1, description="Reviewed static controls in document order.")
    visible_count: PositiveInt = Field(description="Native controls visible to offline Chromium.")

    @model_validator(mode="after")
    def validate_review(self) -> Self:
        """Require exactly one reviewed label for every counted visible control."""
        if (
            len(self.controls) != self.visible_count
            or len({(c.section, c.label) for c in self.controls}) != self.visible_count
        ):
            raise ValueError("Missing or duplicated wireless controls.")
        return self
