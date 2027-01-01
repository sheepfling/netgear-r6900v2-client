"""Recognize reviewed menu text only. Never execute scripts or follow links."""

import re
from enum import StrEnum
from types import MappingProxyType
from typing import Final, Literal, Self

from lxml import etree
from pydantic import Field, NonNegativeInt, model_validator

from ._model import Record
from .pages import Topic
from .soap import RouterError

__all__ = ["Group", "SectionName", "Sidebar", "inspect_sidebar"]


class SectionName(StrEnum):
    """Top-level headings with a submenu on the reviewed build."""

    SETUP = "Setup"
    STORAGE = "USB Storage"
    SECURITY = "Security"
    DOWNLOADER = "NETGEAR Downloader"
    ADMINISTRATION = "Administration"
    ADVANCED = "Advanced Setup"


class Group(Record):
    """Static menu text, independent of rendered visibility."""

    heading: SectionName
    labels: tuple[Topic, ...] = Field(description="Known labels in first occurrence order within the group.")
    inferred_usb: Literal["ReadySHARE", "Basic Settings"] | None = Field(
        default=None, description="Likely conditional USB row label. Excluded from observed labels."
    )
    hidden_by_flag: tuple[Topic, ...] = Field(
        default=(),
        description="Initially hidden rows whose reviewed display condition is false. No feature support is inferred.",
    )
    unresolved: NonNegativeInt = Field(description="Rows with neither a recognized label nor an inference.")

    @model_validator(mode="after")
    def check_inference(self) -> Self:
        """Allow the conditional label only on the storage group."""
        if not set(self.hidden_by_flag) <= set(self.labels) or len(set(self.hidden_by_flag)) != len(
            self.hidden_by_flag
        ):
            raise ValueError("Inconsistent hidden menu labels.")
        if self.inferred_usb and self.heading != SectionName.STORAGE:
            raise ValueError("Unexpected USB inference outside storage.")
        return self


class Sidebar(Record):
    """One complete set of reviewed sidebar groups."""

    groups: tuple[Group, ...] = Field(description="Groups in source order without duplicates.")

    @model_validator(mode="after")
    def validate_groups(self) -> Self:
        """Reject incomplete documents or ambiguous group identities."""
        if len(self.groups) != len(SectionName) or {g.heading for g in self.groups} != set(SectionName):
            raise ValueError("Missing or repeated navigation group.")
        if any(not g.labels or len(set(g.labels)) != len(g.labels) for g in self.groups):
            raise ValueError("Empty or repeated menu labels.")
        return self

    def advanced_setup(self) -> tuple[Topic, ...]:
        """Return the static Advanced Setup labels once each in source order."""
        return next(group.labels for group in self.groups if group.heading == SectionName.ADVANCED)


def _usb_label(declarations: list[str], scripts: list[str]) -> Literal["ReadySHARE", "Basic Settings"] | None:
    """Recognize only the reviewed two-label display rule without evaluating code."""
    if len(declarations) != 1 or len(scripts) != 1:
        return None
    lines = [line.strip() for line in scripts[0].splitlines() if line.strip()]
    if (
        len(lines) != 4
        or lines[2] != "else"
        or re.fullmatch(r"if\s*\(\s*readyShareSupportedLevel\s*>\s*1\s*\)", lines[0]) is None
    ):
        return None
    for line, expected in ((lines[1], "ReadySHARE"), (lines[3], "Basic Settings")):
        if not line.startswith("document.write(") or re.findall(r"<span\b[^>]*>([^<>]*)</span>", line) != [expected]:
            return None
    return "ReadySHARE" if int(declarations[0]) > 1 else "Basic Settings"


_MENU_FLAGS: Final[MappingProxyType[Topic, tuple[str, str]]] = MappingProxyType(
    {
        Topic.BINDING: ("ipmac", "ipmac_flag"),
        Topic.REPEATING: ("wds", "wds_router_flag"),
        Topic.DEVICE_MODE: ("mode", "mode_router_flag"),
        Topic.FACEBOOK_WIFI: ("fbwifi", "fbwifi_router_flag"),
    }
)


def _hidden(topic: Topic, identifier: str, style: str, scripts: str) -> bool:
    """Recognize only the four reviewed literal menu conditions without executing them."""
    condition = _MENU_FLAGS.get(topic)
    if condition is None or not re.fullmatch(r"\s*display\s*:\s*none\s*;?\s*", style):
        return False
    row, flag = condition
    if row != identifier:
        return False
    assignments = re.findall(rf"(?m)^\s*(?:var\s+)?{flag}\s*=(?!=)\s*([^;\n]+);", scripts)
    if len(re.findall(rf"\b{flag}\s*=(?!=)", scripts)) != 1:
        return False
    if len(assignments) != 1 or assignments[0].strip() not in ("0", '"0"'):
        return False
    show = (
        rf'(?m)^\s*if\s*\(\s*{flag}\s*==\s*(?:"1"|1)\s*\)\s*\{{?\s*'
        rf'document\.getElementById\("{row}"\)\.style\.display\s*=\s*""\s*;'
    )
    return bool(re.search(show, scripts))


def inspect_sidebar(document: bytes) -> Sidebar:
    """Project recognized English headings and labels without retaining arbitrary text."""
    root = etree.fromstring(document, parser=etree.HTMLParser(no_network=True, encoding="utf-8"))
    if root is None:
        raise RouterError("Empty Advanced menu.")
    topics = {label.value: label for label in Topic}
    topics["VLAN/Bridge Settings"] = Topic.VLAN
    headings = {section.value: section for section in SectionName}
    declarations = [
        value
        for script in root.iter("script")
        for value in re.findall(r"(?m)^\s*var\s+readyShareSupportedLevel\s*=\s*([0-9]{1,4})\s*;", script.text or "")
    ]
    scripts = "\n".join(str(node.text or "") for node in root.iter("script"))
    groups: list[Group] = []
    current = None
    for element in root.iter("span", "dl"):
        if element.tag == "span":
            parent = element.getparent()
            if parent is None or parent.tag != "b":
                continue
            container = parent.getparent()
            if container is not None and container.tag == "div":
                current = headings.get(" ".join((element.text or "").split()))
            continue
        if current is None:
            continue
        items: list[Topic] = []
        hidden: list[Topic] = []
        unresolved = 0
        inferred = None
        for row in element.findall("./dt/a"):
            label = " ".join((row.findtext("./b/span") or "").split())
            item = topics.get(label)
            if item is None:
                if current == SectionName.STORAGE and not label and inferred is None:
                    inferred = _usb_label(declarations, [node.text or "" for node in row.iter("script")])
                    if inferred is not None:
                        continue
                unresolved += 1
            elif item not in items:
                items.append(item)
                parent_row = row.getparent()
                if parent_row is not None and _hidden(
                    item, str(parent_row.get("id", "")), str(parent_row.get("style", "")), scripts
                ):
                    hidden.append(item)
        groups.append(
            Group(
                heading=current,
                labels=tuple(items),
                hidden_by_flag=tuple(hidden),
                unresolved=unresolved,
                inferred_usb=inferred,
            )
        )
        current = None
    return Sidebar(groups=tuple(groups))
