"""Check package structure independently of interpreter import order."""

import ast
from graphlib import TopologicalSorter
from importlib import import_module
from pathlib import Path
from typing import Final

_PACKAGE: Final[Path] = Path(__file__).resolve().parents[1] / "src" / "netgear"


def test_explicit_public_exports() -> None:
    """Every module declares its public names once, immediately after imports."""
    for path in sorted(_PACKAGE.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        declarations = [node for node in tree.body[1:] if not isinstance(node, (ast.Import, ast.ImportFrom))]
        exports = declarations[0]
        assert isinstance(exports, ast.Assign) and ast.unparse(exports.targets[0]) == "__all__", path
        assert isinstance(exports.value, ast.List), path
        names = [ast.literal_eval(item) for item in exports.value.elts]
        assert len(names) == len(set(names)), path
        module = import_module("netgear" if path.stem == "__init__" else f"netgear.{path.stem}")
        assert module.__all__ == names
        for name in names:
            assert isinstance(name, str) and hasattr(module, name), (path, name)


def test_module_dependencies_are_acyclic() -> None:
    """Include package re-exports and imports inside functions or typing guards."""
    modules = {path.stem: path for path in _PACKAGE.glob("*.py")}
    graph = TopologicalSorter[str]()
    for name, path in modules.items():
        graph.add(name)
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.ImportFrom):
                if node.level == 1 or node.module == "netgear":
                    if node.module and node.module != "netgear":
                        graph.add(name, node.module.split(".")[0])
                    else:
                        for alias in node.names:
                            graph.add(name, alias.name if alias.name in modules else "__init__")
                elif node.module and node.module.startswith("netgear."):
                    graph.add(name, node.module.split(".")[1])
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "netgear":
                        graph.add(name, "__init__")
                    elif alias.name.startswith("netgear."):
                        graph.add(name, alias.name.split(".")[1])
    graph.prepare()
