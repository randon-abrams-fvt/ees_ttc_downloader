import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ttc_downloader.checksums import crc32, crc64
from ttc_downloader.cli import main
from ttc_downloader.intel_hex import FirmwareFormatError, Fragment, parse_intel_hex


def record(address, record_type, data=b""):
    body = bytes([len(data), address >> 8, address & 0xFF, record_type]) + data
    return ":" + (body + bytes([-sum(body) & 0xFF])).hex().upper()


class IntelHexTests(unittest.TestCase):
    def test_sparse_extended_addresses_and_last_write_wins(self):
        lines = [
            record(0, 4, b"\x00\x01"),
            record(0x10, 0, b"\x01\x02\x03\x04"),
            record(0x11, 0, b"\xaa\xbb"),
            record(0x0F, 0, b"\x99\x88"),
            record(0x20, 0, b"\x05"),
            record(0, 1),
        ]
        self.assertEqual(
            parse_intel_hex(lines),
            (
                Fragment(0x1000F, b"\x99\x88\xaa\xbb\x04"),
                Fragment(0x10020, b"\x05"),
            ),
        )

    def test_rejects_bad_checksum_and_length(self):
        for line, message in [
            (":0100000001FF", "checksum"),
            (":0200000001FD", "byte count"),
            (":01 00000001FE", "invalid HEX"),
        ]:
            with self.subTest(line=line), self.assertRaisesRegex(FirmwareFormatError, message):
                parse_intel_hex([line, record(0, 1)])

    def test_requires_eof_and_rejects_trailing_records(self):
        data = record(0, 0, b"\x01")
        for lines, message in [
            ([data], "missing EOF"),
            ([data, record(0, 1), data], "record after EOF"),
            ([record(0, 1)], "no data"),
        ]:
            with self.subTest(lines=lines), self.assertRaisesRegex(FirmwareFormatError, message):
                parse_intel_hex(lines)

    def test_rejects_unsupported_and_invalid_control_records(self):
        for line, message in [
            (record(0, 2, b"\x00\x00"), "unsupported"),
            (record(1, 1), "invalid EOF"),
            (record(0, 4, b"\x01"), "invalid extended"),
        ]:
            with self.subTest(line=line), self.assertRaisesRegex(FirmwareFormatError, message):
                parse_intel_hex([line, record(0, 1)])

    def test_rejects_address_overflow(self):
        lines = [
            record(0, 4, b"\xff\xff"),
            record(0xFFFF, 0, b"\x01\x02"),
            record(0, 1),
        ]
        with self.assertRaisesRegex(FirmwareFormatError, "exceeds 32 bits"):
            parse_intel_hex(lines)

    def test_cli_inspects_image_and_surfaces_errors(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "image.hex"
            path.write_text(record(0x10, 0, b"123456789") + "\n" + record(0, 1) + "\n")
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(main(["inspect-hex", str(path)]), 0)
            self.assertIn("0x00000010-0x00000018", output.getvalue())
            self.assertIn("0x2dfd2d88", output.getvalue())
            self.assertIn("target compatibility not checked", output.getvalue())

            path.write_text(":0100000001FF\n")
            output = io.StringIO()
            error = io.StringIO()
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(error):
                self.assertEqual(main(["inspect-hex", str(path)]), 1)
            self.assertEqual(output.getvalue(), "")
            self.assertIn("checksum mismatch", error.getvalue())


class ChecksumTests(unittest.TestCase):
    def test_crc32_raw_accumulator(self):
        self.assertEqual(crc32(b"123456789", 0), 0x2DFD2D88)
        self.assertEqual(crc32(b"123456789", 0xFFFFFFFF), 0x340BC6D9)
        self.assertEqual(crc32(b"", 0x12345678), 0x12345678)

    def test_crc64_word_order_and_partial_block(self):
        # Reference values were calculated from the decompiled lookup table.
        vectors = [
            (b"", 0x123456789ABCDEF0, 0x9ABCDEF012345678),
            (b"1", 0, 0xCB00000000000002),
            (b"12345678", 0, 0xC9E4FF8AA588930A),
            (b"123456789", 0, 0x984504EC9A541DE7),
            (b"123456789", 0x123456789ABCDEF0, 0x7BE3EC3679F2F4C1),
        ]
        for data, seed, expected in vectors:
            with self.subTest(data=data, seed=seed):
                self.assertEqual(crc64(data, seed), expected)

    def test_rejects_invalid_seeds(self):
        for function, seed in [(crc32, -1), (crc32, 1 << 32), (crc64, 1 << 64)]:
            with self.subTest(function=function, seed=seed), self.assertRaises(ValueError):
                function(b"data", seed)


if __name__ == "__main__":
    unittest.main()
