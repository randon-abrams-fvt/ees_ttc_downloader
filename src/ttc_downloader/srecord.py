"""Strict, offline Motorola S3 image parsing."""

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from .firmware import ADDRESS_LIMIT, FirmwareFormatError, Fragment, merge_records

_HEX = re.compile(r"[0-9a-fA-F]+")
_ADDRESS_BYTES = {"0": 2, "3": 4, "5": 2, "6": 3, "7": 4}


@dataclass(frozen=True)
class SRecordImage:
    fragments: tuple[Fragment, ...]
    entry_point: int


def parse_srecords(lines: Iterable[str]) -> SRecordImage:
    """Parse S3 data with optional S0/count records and a required S7."""
    records: list[tuple[int, int, bytes]] = []
    data_count = 0
    declared_count = None
    header_seen = False
    entry_point = None

    for line_number, raw_line in enumerate(lines, 1):
        line = raw_line.strip()
        if not line:
            continue
        if entry_point is not None:
            raise FirmwareFormatError(f"line {line_number}: record after S7 termination")
        if len(line) < 4 or line[0].upper() != "S":
            raise FirmwareFormatError(f"line {line_number}: invalid S-record")
        kind = line[1]
        if kind not in _ADDRESS_BYTES:
            raise FirmwareFormatError(f"line {line_number}: unsupported S-record type S{kind}")
        encoded = line[2:]
        if (len(encoded) < 2 or len(encoded) > 512 or len(encoded) % 2
                or not _HEX.fullmatch(encoded)):
            raise FirmwareFormatError(f"line {line_number}: invalid S-record")
        record = bytes.fromhex(encoded)
        count = record[0]
        address_bytes = _ADDRESS_BYTES[kind]
        if len(record) != count + 1 or count < address_bytes + 1:
            raise FirmwareFormatError(f"line {line_number}: byte count does not match record")
        if sum(record) & 0xFF != 0xFF:
            raise FirmwareFormatError(f"line {line_number}: checksum mismatch")

        address = int.from_bytes(record[1:1 + address_bytes], "big")
        data = record[1 + address_bytes:-1]
        if kind == "0":
            if header_seen or data_count or declared_count is not None:
                raise FirmwareFormatError(f"line {line_number}: unexpected S0 header")
            header_seen = True
        elif kind == "3":
            if declared_count is not None:
                raise FirmwareFormatError(f"line {line_number}: data after count record")
            if address + len(data) > ADDRESS_LIMIT:
                raise FirmwareFormatError(f"line {line_number}: address exceeds 32 bits")
            data_count += 1
            if data:
                records.append((address, line_number, data))
        elif kind in ("5", "6"):
            if data or declared_count is not None:
                raise FirmwareFormatError(f"line {line_number}: invalid count record")
            declared_count = address
            if declared_count != data_count:
                raise FirmwareFormatError(f"line {line_number}: S3 record count mismatch")
        else:
            if data:
                raise FirmwareFormatError(f"line {line_number}: invalid S7 termination")
            entry_point = address

    if entry_point is None:
        raise FirmwareFormatError("missing S7 termination")
    if not records:
        raise FirmwareFormatError("image contains no S3 data")
    return SRecordImage(merge_records(records), entry_point)


def load_srecords(path: Path) -> SRecordImage:
    with path.open("r", encoding="ascii") as source:
        return parse_srecords(source)
