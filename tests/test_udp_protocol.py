import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ttc_downloader.udp_protocol import (
    MAX_MEMORY_DATA,
    Command,
    ProtocolError,
    encode_flash_erase,
    encode_flash_write,
    encode_mem_crc,
    encode_mem_read,
    encode_mem_write,
    parse_flash_reply,
    parse_mem_crc_reply,
    parse_mem_read_reply,
    validate_mem_write_reply,
)


class UdpProtocolTests(unittest.TestCase):
    def test_memory_requests_and_responses(self):
        self.assertEqual(
            encode_mem_read(7, 0x12345678, 3),
            bytes.fromhex("04 07 12 34 56 78 00 03"),
        )
        self.assertEqual(
            encode_mem_write(7, 0x12345678, b"\xaa\xbb\xcc"),
            bytes.fromhex("05 07 12 34 56 78 00 03 aa bb cc"),
        )
        reply = bytes.fromhex("04 07 12 34 56 78 00 03 aa bb")
        self.assertEqual(parse_mem_read_reply(reply, 7, 0x12345678, 3), b"\xaa\xbb")
        validate_mem_write_reply(bytes.fromhex("05 07 12 34 56 78 00 03"), 7, 0x12345678, 3)

    def test_flash_and_crc_layouts(self):
        self.assertEqual(
            encode_flash_erase(7, 0x08010000, 65536),
            bytes.fromhex("0c 07 08 01 00 00 ff ff"),
        )
        self.assertEqual(
            encode_flash_write(7, 0x08010000, 0x20000000, 65536),
            bytes.fromhex("0b 07 20 00 00 00 ff ff 08 01 00 00"),
        )
        self.assertEqual(
            encode_mem_crc(7, 0x12345678, 0x102),
            bytes.fromhex("10 07 00 00 01 02 12 34 56 78"),
        )
        self.assertTrue(parse_flash_reply(bytes.fromhex("0b 07 01"), Command.FLASH_WRITE, 7))
        self.assertFalse(parse_flash_reply(bytes.fromhex("0c 07 00"), Command.FLASH_ERASE, 7))
        self.assertEqual(parse_mem_crc_reply(bytes.fromhex("10 07 12 34 56 78"), 7), 0x12345678)

    def test_rejects_invalid_memory_request_ranges(self):
        for node, address, length in [
            (255, 0, 1),
            (0, -1, 1),
            (0, 0, 0),
            (0, 0, MAX_MEMORY_DATA + 1),
            (0, 0xFFFFFFFF, 2),
        ]:
            with self.subTest(node=node, address=address, length=length):
                with self.assertRaises(ValueError):
                    encode_mem_read(node, address, length)
        self.assertEqual(len(encode_mem_write(0, 0, b"\x00" * MAX_MEMORY_DATA)), 1472)
        with self.assertRaises(ValueError):
            encode_mem_write(0, 0, b"\x00" * (MAX_MEMORY_DATA + 1))
        with self.assertRaises(TypeError):
            encode_mem_write(0, 0, bytearray(b"\x00"))

    def test_rejects_invalid_flash_and_crc_ranges(self):
        for operation in [
            lambda: encode_flash_erase(0, 0, 65537),
            lambda: encode_flash_erase(0, 0xFFFFFFFF, 2),
            lambda: encode_flash_write(0, 0, 0xFFFFFFFF, 2),
            lambda: encode_mem_crc(0, 0, 1 << 32),
            lambda: encode_mem_crc(0, 0xFFFFFFFF, 2),
        ]:
            with self.subTest(operation=operation), self.assertRaises(ValueError):
                operation()

    def test_rejects_unmatched_or_malformed_responses(self):
        read_header = bytes.fromhex("04 07 12 34 56 78 00 03")
        for packet in [
            b"",
            bytes.fromhex("04 08 12 34 56 78 00 03 aa"),
            read_header,
            read_header + b"\x01\x02\x03\x04",
            bytes.fromhex("04 07 12 34 56 79 00 03 aa"),
        ]:
            with self.subTest(packet=packet), self.assertRaises(ProtocolError):
                parse_mem_read_reply(packet, 7, 0x12345678, 3)
        for packet in [
            bytes.fromhex("05 07 12 34 56 78 00 02"),
            bytes.fromhex("05 07 12 34 56 78 00 03 00"),
        ]:
            with self.subTest(packet=packet), self.assertRaises(ProtocolError):
                validate_mem_write_reply(packet, 7, 0x12345678, 3)
        with self.assertRaises(ProtocolError):
            parse_flash_reply(bytes.fromhex("0b 07 02"), Command.FLASH_WRITE, 7)
        with self.assertRaises(ProtocolError):
            parse_mem_crc_reply(bytes.fromhex("10 07 01"), 7)


if __name__ == "__main__":
    unittest.main()
