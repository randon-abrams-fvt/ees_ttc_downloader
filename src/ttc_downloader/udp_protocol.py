"""Offline UDP packet codec based on unverified static protocol evidence.

This module does not send packets, authenticate peers, or retry operations.
"""

from enum import IntEnum

from .firmware import ADDRESS_LIMIT

MAX_DATAGRAM_SIZE = 1472
MAX_MEMORY_DATA = MAX_DATAGRAM_SIZE - 8
MAX_FLASH_LENGTH = 65536


class Command(IntEnum):
    MEM_READ = 0x04
    MEM_WRITE = 0x05
    FLASH_WRITE = 0x0B
    FLASH_ERASE = 0x0C
    MEM_CRC = 0x10


class ProtocolError(ValueError):
    """A response does not match the expected packet shape."""


def _uint(value: int, maximum: int, name: str) -> int:
    if type(value) is not int or not 0 <= value <= maximum:
        raise ValueError(f"{name} must be an integer in 0..{maximum:#x}")
    return value


def _target(node: int) -> int:
    # 0xff is used for broadcasts, not targeted memory/flash operations.
    return _uint(node, 0xFE, "node")


def _range(address: int, length: int, max_length: int) -> None:
    _uint(address, ADDRESS_LIMIT - 1, "address")
    if type(length) is not int or not 1 <= length <= max_length:
        raise ValueError(f"length must be an integer in 1..{max_length}")
    if address + length > ADDRESS_LIMIT:
        raise ValueError("address range exceeds 32 bits")


def _header(command: Command, node: int) -> bytes:
    return bytes((command, _target(node)))


def _memory_header(address: int, length: int) -> bytes:
    _range(address, length, MAX_MEMORY_DATA)
    return address.to_bytes(4, "big") + length.to_bytes(2, "big")


def encode_mem_read(node: int, address: int, length: int) -> bytes:
    return _header(Command.MEM_READ, node) + _memory_header(address, length)


def encode_mem_write(node: int, address: int, data: bytes) -> bytes:
    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")
    return _header(Command.MEM_WRITE, node) + _memory_header(address, len(data)) + data


def encode_flash_erase(node: int, address: int, length: int) -> bytes:
    _range(address, length, MAX_FLASH_LENGTH)
    return (
        _header(Command.FLASH_ERASE, node)
        + address.to_bytes(4, "big")
        + (length - 1).to_bytes(2, "big")
    )


def encode_flash_write(node: int, flash_address: int, buffer_address: int, length: int) -> bytes:
    _range(flash_address, length, MAX_FLASH_LENGTH)
    _range(buffer_address, length, MAX_FLASH_LENGTH)
    return (
        _header(Command.FLASH_WRITE, node)
        + buffer_address.to_bytes(4, "big")
        + (length - 1).to_bytes(2, "big")
        + flash_address.to_bytes(4, "big")
    )


def encode_mem_crc(node: int, address: int, length: int) -> bytes:
    """Encode MemCRC only; the target's CRC seed must be set separately."""
    _range(address, length, ADDRESS_LIMIT - 1)
    return (
        _header(Command.MEM_CRC, node)
        + length.to_bytes(4, "big")
        + address.to_bytes(4, "big")
    )


def _expect_header(packet: bytes, command: Command, node: int) -> None:
    expected = _header(command, node)
    if not isinstance(packet, bytes):
        raise TypeError("packet must be bytes")
    if len(packet) < 2 or packet[:2] != expected:
        raise ProtocolError("response command or node does not match")


def parse_mem_read_reply(packet: bytes, node: int, address: int, length: int) -> bytes:
    """Return one reply's data; multiple replies may be needed for a request."""
    header = _memory_header(address, length)
    _expect_header(packet, Command.MEM_READ, node)
    if len(packet) <= 8 or packet[2:8] != header or len(packet) - 8 > length:
        raise ProtocolError("invalid MemRead reply header or data length")
    return packet[8:]


def validate_mem_write_reply(packet: bytes, node: int, address: int, length: int) -> None:
    header = _memory_header(address, length)
    _expect_header(packet, Command.MEM_WRITE, node)
    if len(packet) != 8 or packet[2:] != header:
        raise ProtocolError("invalid MemWrite reply header or length")


def parse_flash_reply(packet: bytes, command: Command, node: int) -> bool:
    if command not in (Command.FLASH_ERASE, Command.FLASH_WRITE):
        raise ValueError("command must be FLASH_ERASE or FLASH_WRITE")
    _expect_header(packet, command, node)
    if len(packet) != 3 or packet[2] not in (0, 1):
        raise ProtocolError("invalid flash reply status or length")
    return packet[2] == 1


def parse_mem_crc_reply(packet: bytes, node: int) -> int:
    _expect_header(packet, Command.MEM_CRC, node)
    if len(packet) != 6:
        raise ProtocolError("invalid MemCRC reply length")
    return int.from_bytes(packet[2:], "big")
