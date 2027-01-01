"""Strict field extraction for reviewed HTML display documents."""

from lxml import etree

__all__ = ["Display"]


class Display:
    """Extract only named controls and recognized tables, without running scripts."""

    def __init__(self, document: bytes) -> None:
        """Parse one complete offline HTML document without executing scripts."""
        root = etree.fromstring(document, etree.HTMLParser(no_network=True, encoding="utf-8"))
        if root is None or b"</html>" not in document.lower():
            raise ValueError
        self.root = root

    def field(self, name: str, kind: str = "hidden") -> str:
        """Return the value of exactly one input of the expected type."""
        (node,) = self.root.findall(f".//input[@name='{name}']")
        if node.get("type", "").lower() != kind:
            raise ValueError
        return str(node.get("value", ""))

    def number(self, name: str) -> int:
        """Read an unsigned decimal text input."""
        value = self.field(name, "text")
        if not value.isascii() or not value.isdecimal():
            raise ValueError
        return int(value)

    def switch(self, name: str) -> bool:
        """Decode a checkbox and its stored enable or disable flag."""
        self.field(name, "checkbox")
        return {"enable": True, "disable": False}[self.field("h_" + name)]

    def radio(self, name: str, choices: set[str]) -> str:
        """Check the stored choice against the expected group of radio buttons."""
        nodes = self.root.findall(f".//input[@name='{name}']")
        if (
            len(nodes) != len(choices)
            or {e.get("value") for e in nodes if e.get("type", "").lower() == "radio"} != choices
        ):
            raise ValueError
        value = self.field("h_" + name)
        if value not in choices:
            raise ValueError
        return value

    def stored_radio(self, name: str, *, selected: str | None = None) -> str:
        """Return the stored code when exactly one radio matches its displayed value."""
        code = self.field("h_" + name)
        value = code if selected is None else selected
        nodes = self.root.findall(f".//input[@name='{name}']")
        if len(nodes) < 2 or any(n.get("type", "").lower() != "radio" for n in nodes):
            raise ValueError
        if sum(n.get("value") == value for n in nodes) != 1:
            raise ValueError
        return code

    def options(self, name: str) -> list[tuple[str, str]]:
        """Return option code and label pairs in display order."""
        (select,) = self.root.findall(f".//select[@name='{name}']")
        if select.find(".//script") is not None:
            raise ValueError
        return [(str(o.get("value", "")), (o.text or "").strip()) for o in select.iter("option")]

    def selected(self, name: str, *, allow_blank: bool = False) -> tuple[str, str]:
        """Return the stored option code and its display label, in that order."""
        code = self.field("h_" + name)
        choices = self.options(name)
        if not choices:
            raise ValueError
        if not code and allow_blank:
            return "", ""
        (label,) = [text for key, text in choices if key == code]
        return code, label

    def rows(
        self, header: tuple[str, ...], table_id: str | None = None, *, marker: str | None = None
    ) -> list[list[str]]:
        """Return body cells for one exact header, preserving row order."""
        matches: list[list[list[str]]] = []
        for table in self.root.iter("table"):
            if table_id and table.get("id") != table_id:
                continue
            if marker and len(table.findall(f".//input[@name='{marker}']")) != 1:
                continue
            if table.find(".//table") is not None:
                continue
            rows = [
                [" ".join("".join(str(t) for t in cell.itertext()).split()) for cell in tr.findall("td")]
                for tr in table.iter("tr")
            ]
            if rows and table_id == "PortForwarding" and tuple(rows[0][:-1]) == header:
                # Firmware adds a hidden IP sort key (zero in the header). Older
                # fixtures have a count in the header and no key on data rows.
                cells = [tr.findall("td") for tr in table.iter("tr")]
                keyed = any(len(row) == len(header) + 1 for row in rows[1:])
                for index, row in enumerate(rows):
                    if index and not keyed:
                        continue
                    if len(row) != len(header) + 1:
                        raise ValueError
                    style = str(cells[index][-1].get("style", "")).replace(" ", "").rstrip(";")
                    if style != "display:none":
                        raise ValueError
                    key = row.pop()
                    if index:
                        if key != row[-1].rsplit(".", 1)[-1]:
                            raise ValueError
                    elif key != ("0" if keyed else str(len(rows) - 1)):
                        raise ValueError
            if rows and tuple(rows[0]) == header:
                if table.find(".//script") is not None:
                    raise ValueError
                matches.append(rows[1:])
        (result,) = matches
        return result
