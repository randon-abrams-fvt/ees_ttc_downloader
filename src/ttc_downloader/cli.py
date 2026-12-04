"""Command-line entry point."""

import argparse
import sys

from .interfaces import list_interfaces


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ttc-downloader",
        description="Read-only Linux interface inventory for a future TTC updater.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    interfaces = commands.add_parser("interfaces", help="list CAN and Ethernet-like interfaces")
    interfaces.add_argument("--transport", choices=("can", "ethernet"))
    args = parser.parse_args(argv)

    try:
        found = list_interfaces()
    except OSError as exc:
        print(f"ttc-downloader: {exc}", file=sys.stderr)
        return 1

    for interface in found:
        if args.transport is None or interface.transport == args.transport:
            print(f"{interface.name}\t{interface.transport}")
    return 0
