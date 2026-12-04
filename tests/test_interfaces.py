import contextlib
import io
import socket
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ttc_downloader.cli import main
from ttc_downloader.interfaces import Interface, list_interfaces


class InterfaceTests(unittest.TestCase):
    def test_inventory_and_transport_filter(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name, kind in (("eth0", "1"), ("can0", "280"), ("lo", "772")):
                (root / name).mkdir()
                (root / name / "type").write_text(kind)
            entries = [(1, "eth0"), (2, "lo"), (3, "can0")]
            with patch("ttc_downloader.interfaces.sys.platform", "linux"), \
                    patch.object(socket, "if_nameindex", return_value=entries):
                found = list_interfaces(root)
            self.assertEqual(found, [Interface("can0", "can"), Interface("eth0", "ethernet")])
            output = io.StringIO()
            with patch("ttc_downloader.cli.list_interfaces", return_value=found), \
                    contextlib.redirect_stdout(output):
                self.assertEqual(main(["interfaces", "--transport", "can"]), 0)
            self.assertEqual(output.getvalue(), "can0\tcan\n")

    def test_missing_interface_type_is_an_error(self):
        with tempfile.TemporaryDirectory() as directory, \
                patch("ttc_downloader.interfaces.sys.platform", "linux"), \
                patch.object(socket, "if_nameindex", return_value=[(1, "gone0")]):
            with self.assertRaisesRegex(OSError, "gone0"):
                list_interfaces(Path(directory))

    def test_invalid_interface_type_is_an_error(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "eth0").mkdir()
            (root / "eth0" / "type").write_text("invalid")
            with patch("ttc_downloader.interfaces.sys.platform", "linux"), \
                    patch.object(socket, "if_nameindex", return_value=[(1, "eth0")]):
                with self.assertRaisesRegex(OSError, "eth0"):
                    list_interfaces(root)

    def test_cli_surfaces_inventory_error(self):
        error = io.StringIO()
        with patch("ttc_downloader.cli.list_interfaces", side_effect=OSError("unavailable")), \
                contextlib.redirect_stderr(error):
            self.assertEqual(main(["interfaces"]), 1)
        self.assertIn("unavailable", error.getvalue())

    def test_unsupported_platform_is_an_error(self):
        with patch("ttc_downloader.interfaces.sys.platform", "win32"):
            with self.assertRaisesRegex(OSError, "requires Linux"):
                list_interfaces()


if __name__ == "__main__":
    unittest.main()
