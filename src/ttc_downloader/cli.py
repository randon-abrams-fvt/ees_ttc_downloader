"""Command-line entry point."""

import argparse
import sys
from pathlib import Path

from .checksums import crc32
from .firmware import FirmwareFormatError
from .intel_hex import load_intel_hex
from .interfaces import list_interfaces
from .srecord import load_srecords


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ttc-downloader",
        description="Offline firmware inspection and Linux interface inventory.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    interfaces = commands.add_parser("interfaces", help="list CAN and Ethernet-like interfaces")
    interfaces.add_argument("--transport", choices=("can", "ethernet"))
    inspect = commands.add_parser("inspect-hex", help="inspect an Intel HEX image offline")
    inspect.add_argument("path", type=Path, help="Intel HEX file")
    inspect_srec = commands.add_parser("inspect-srec", help="inspect a Motorola S3 image offline")
    inspect_srec.add_argument("path", type=Path, help="Motorola S-record file")
    args = parser.parse_args(argv)

    try:
        if args.command in ("inspect-hex", "inspect-srec"):
            if args.command == "inspect-hex":
                fragments = load_intel_hex(args.path)
                print("Intel HEX record checksums valid; target compatibility not checked.")
            else:
                image = load_srecords(args.path)
                fragments = image.fragments
                print("S-record checksums valid; target compatibility not checked.")
                print(f"S7 entry point: 0x{image.entry_point:08x} (not verified)")
            for fragment in fragments:
                print(
                    f"0x{fragment.address:08x}-0x{fragment.end_address - 1:08x}"
                    f"\t{len(fragment.data)} bytes"
                    f"\tCRC-32 (seed 0): 0x{crc32(fragment.data, 0):08x}"
                )
        else:
            for interface in list_interfaces():
                if args.transport is None or interface.transport == args.transport:
                    print(f"{interface.name}\t{interface.transport}")
    except (OSError, UnicodeError, FirmwareFormatError) as exc:
        print(f"ttc-downloader: {exc}", file=sys.stderr)
        return 1
    return 0
