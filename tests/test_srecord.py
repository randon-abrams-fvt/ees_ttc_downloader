import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ttc_downloader.cli import main
from ttc_downloader.firmware import FirmwareFormatError, Fragment
from ttc_downloader.srecord import parse_srecords


def record(kind, address, data=b""):
    widths = {"0": 2, "1": 2, "3": 4, "5": 2, "6": 3, "7": 4}
    body = address.to_bytes(widths[kind], "big") + data
    count = len(body) + 1
    checksum = (~(count + sum(body))) & 0xFF
    return f"S{kind}{count:02X}" + body.hex().upper() + f"{checksum:02X}"


class SRecordTests(unittest.TestCase):
    def test_s3_sparse_overlap_count_and_entry(self):
        image = parse_srecords([
            record("0", 0, b"example"),
            record("3", 0x10000, b"\x01\x02\x03"),
            record("3", 0x10001, b"\xaa"),
            record("3", 0x20000, b"\x04"),
            record("5", 3),
            record("7", 0x10000),
        ])
        self.assertEqual(image.fragments, (
            Fragment(0x10000, b"\x01\xaa\x03"),
            Fragment(0x20000, b"\x04"),
        ))
        self.assertEqual(image.entry_point, 0x10000)

    def test_rejects_bad_checksum_and_length(self):
        valid = record("3", 0x1000, b"\x01")
        for line, message in [
            (valid[:-2] + "00", "checksum"),
            ("S3060000100001", "byte count"),
            ("S3 060000100001E8", "invalid S-record"),
        ]:
            with self.subTest(line=line), self.assertRaisesRegex(FirmwareFormatError, message):
                parse_srecords([line, record("7", 0)])

    def test_requires_termination_and_rejects_following_records(self):
        data = record("3", 0, b"\x01")
        for lines, message in [
            ([data], "missing S7"),
            ([data, record("7", 0), data], "record after"),
            ([record("7", 0)], "no S3 data"),
            ([record("1", 0, b"\x01"), record("7", 0)], "unsupported"),
        ]:
            with self.subTest(lines=lines), self.assertRaisesRegex(FirmwareFormatError, message):
                parse_srecords(lines)

    def test_rejects_count_mismatch_and_data_after_count(self):
        data = record("3", 0, b"\x01")
        for lines, message in [
            ([data, record("5", 2)], "count mismatch"),
            ([data, record("6", 1), data], "data after count"),
        ]:
            with self.subTest(lines=lines), self.assertRaisesRegex(FirmwareFormatError, message):
                parse_srecords(lines)

    def test_rejects_invalid_termination_and_overflow(self):
        for lines, message in [
            ([record("3", 0, b"\x01"), record("7", 0, b"\x02")], "invalid S7"),
            ([record("3", 0xFFFFFFFF, b"\x01\x02"), record("7", 0)], "exceeds 32 bits"),
        ]:
            with self.subTest(lines=lines), self.assertRaisesRegex(FirmwareFormatError, message):
                parse_srecords(lines)

    def test_cli_inspects_srecords_and_reports_errors(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "image.srec"
            path.write_text(record("3", 0x100, b"123456789") + "\n" + record("7", 0x100))
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(main(["inspect-srec", str(path)]), 0)
            self.assertIn("0x00000100-0x00000108", output.getvalue())
            self.assertIn("0x2dfd2d88", output.getvalue())
            self.assertIn("entry point: 0x00000100 (not verified)", output.getvalue())

            path.write_text(record("3", 0, b"\x01")[:-2] + "00\n")
            error = io.StringIO()
            with contextlib.redirect_stderr(error):
                self.assertEqual(main(["inspect-srec", str(path)]), 1)
            self.assertIn("checksum mismatch", error.getvalue())


if __name__ == "__main__":
    unittest.main()
