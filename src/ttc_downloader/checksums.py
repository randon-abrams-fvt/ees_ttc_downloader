"""Statically reconstructed downloader checksums, not device-verified."""

import zlib

_MASK32 = (1 << 32) - 1
_MASK64 = (1 << 64) - 1


def _validate_seed(seed: int, maximum: int) -> None:
    if not isinstance(seed, int) or not 0 <= seed <= maximum:
        raise ValueError(f"initial value must be an integer in 0..{maximum:#x}")


def crc32(data: bytes, initial: int) -> int:
    """Return the raw reflected CRC-32 accumulator, with no final XOR."""
    _validate_seed(initial, _MASK32)
    return zlib.crc32(data, initial ^ _MASK32) ^ _MASK32


def _make_crc64_table() -> tuple[int, ...]:
    table = []
    for index in range(256):
        value = index << 56
        for _ in range(8):
            high_bit = value & (1 << 63)
            value = (value << 1) & _MASK64
            if high_bit:
                value ^= 0x1B
        table.append(value)
    return tuple(table)


_CRC64_TABLE = _make_crc64_table()


def crc64(data: bytes, initial: int) -> int:
    """Return the reconstructed CRC-64 with per-block and output word swaps."""
    _validate_seed(initial, _MASK64)
    value = initial
    for offset in range(0, len(data), 8):
        block = data[offset:offset + 8].ljust(8, b"\x00")
        for byte in block[4:] + block[:4]:
            index = (value >> 56) ^ byte
            value = _CRC64_TABLE[index] ^ ((value << 8) & _MASK64)
    return ((value & _MASK32) << 32) | (value >> 32)
