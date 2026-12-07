"""Strict, offline parsing of the downloader's supported Intel HEX records."""

import re
from pathlib import Path
from typing import Iterable

from .firmware import ADDRESS_LIMIT, FirmwareFormatError, Fragment, merge_records

_HEX = re.compile(r"[0-9a-fA-F]+")


def parse_intel_hex(lines: Iterable[str]) -> tuple[Fragment, ...]:
    """Parse data, EOF and extended-linear-address records into sparse fragments."""
    base = 0
    eof = False
    records: list[tuple[int, int, bytes]] = []

    for line_number, raw_line in enumerate(lines, 1):
        line = raw_line.strip()
        if not line:
            continue
        if eof:
            raise FirmwareFormatError(f"line {line_number}: record after EOF")
        encoded = line[1:] if line.startswith(":") else ""
        if (len(encoded) < 10 or len(encoded) > 520 or len(encoded) % 2
                or not _HEX.fullmatch(encoded)):
            raise FirmwareFormatError(f"line {line_number}: invalid HEX record")
        record = bytes.fromhex(encoded)
        count = record[0]
        if len(record) != count + 5:
            raise FirmwareFormatError(f"line {line_number}: byte count does not match record")
        if sum(record) & 0xFF:
            raise FirmwareFormatError(f"line {line_number}: checksum mismatch")

        address = (record[1] << 8) | record[2]
        record_type = record[3]
        data = record[4:-1]
        if record_type == 0:
            absolute = base + address
            if absolute + len(data) > ADDRESS_LIMIT:
                raise FirmwareFormatError(f"line {line_number}: address exceeds 32 bits")
            if data:
                records.append((absolute, line_number, data))
        elif record_type == 1:
            if count != 0 or address != 0:
                raise FirmwareFormatError(f"line {line_number}: invalid EOF record")
            eof = True
        elif record_type == 4:
            if count != 2 or address != 0:
                raise FirmwareFormatError(f"line {line_number}: invalid extended linear address")
            base = int.from_bytes(data, "big") << 16
        else:
            raise FirmwareFormatError(
                f"line {line_number}: unsupported record type 0x{record_type:02x}"
            )

    if not eof:
        raise FirmwareFormatError("missing EOF record")
    if not records:
        raise FirmwareFormatError("image contains no data")
    return merge_records(records)


def load_intel_hex(path: Path) -> tuple[Fragment, ...]:
    with path.open("r", encoding="ascii") as source:
        return parse_intel_hex(source)
