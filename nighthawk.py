"""Compatibility entry point for the original local router commands."""

import sys

from netgear.cli import app

if __name__ == "__main__":
    args = sys.argv[1:] or ["status"]
    if args in (["status"], ["devices"]):
        args.append("--insecure")
    app(args=args)
