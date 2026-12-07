"""Sparse firmware image primitives shared by the offline parsers."""

from dataclasses import dataclass

ADDRESS_LIMIT = 1 << 32


class FirmwareFormatError(ValueError):
    """The input is malformed or uses an unsupported record."""


@dataclass(frozen=True)
class Fragment:
    address: int
    data: bytes

    @property
    def end_address(self) -> int:
        """Exclusive upper bound."""
        return self.address + len(self.data)


def merge_records(records: list[tuple[int, int, bytes]]) -> tuple[Fragment, ...]:
    fragments = []
    group = []
    start = end = 0

    def flush() -> None:
        if not group:
            return
        data = bytearray(end - start)
        for address, _, payload in sorted(group, key=lambda record: record[1]):
            position = address - start
            data[position:position + len(payload)] = payload
        fragments.append(Fragment(start, bytes(data)))

    for record in sorted(records, key=lambda item: item[0]):
        address, _, payload = record
        if group and address > end:
            flush()
            group = []
        if not group:
            start = address
            end = address
        group.append(record)
        end = max(end, address + len(payload))
    flush()
    return tuple(fragments)
