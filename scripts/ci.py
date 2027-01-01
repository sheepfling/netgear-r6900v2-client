"""Run the same offline quality checks locally and on hosted runners."""

import argparse
import os
import subprocess
import sys
from pathlib import Path
from typing import Final

__all__ = ["main"]

_ROOT: Final = Path(__file__).resolve().parents[1]
_QUALITY: Final = (
    ("scripts.sync_client", "--check"),
    ("ruff", "format", "--check", "."),
    ("ruff", "check", "."),
    ("pyright",),
)
_TESTS: Final = (("pytest", "--cov", "--cov-report=term-missing"),)


def main() -> None:
    """Run selected checks against the checkout with live router tests disabled."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("all", "quality", "tests"), default="all", nargs="?")
    mode = parser.parse_args().mode
    commands = _QUALITY if mode == "quality" else _TESTS if mode == "tests" else _QUALITY + _TESTS
    env = os.environ.copy()
    env["NETGEAR_LIVE"] = "0"
    for command in commands:
        print("+", *command, flush=True)
        subprocess.run([sys.executable, "-m", *command], cwd=_ROOT, env=env, check=True)


if __name__ == "__main__":
    main()
