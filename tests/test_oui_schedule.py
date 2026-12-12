import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from lan_monitor.oui import registry_due


class RegistryScheduleTests(unittest.TestCase):
    @patch("lan_monitor.oui.time.time", return_value=1000000)
    def test_weekly_refresh(self, clock):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "oui.json"
            self.assertTrue(registry_due(path))
            path.write_text('{"001122":"Example"}')
            for age, due in [(0, False), (604799, False), (604800, True), (-1, True)]:
                stamp = clock() - age
                os.utime(path, (stamp, stamp))
                self.assertEqual(registry_due(path), due)
            path.write_text("invalid")
            os.utime(path, (clock(), clock()))
            self.assertTrue(registry_due(path))

    @patch("lan_monitor.oui.build_opener")
    @patch("lan_monitor.__main__.Config.load")
    def test_http_failure_reports_source_and_keeps_cache(self, config, build):
        from urllib.error import HTTPError
        from lan_monitor.__main__ import main
        from lan_monitor.oui import IEEE_SOURCES

        url = IEEE_SOURCES[6]
        build.return_value.open.side_effect = HTTPError(url, 418, "Rejected", {}, None)
        with tempfile.TemporaryDirectory() as directory:
            config.return_value.database = Path(directory) / "monitor.db"
            cache = Path(directory) / "oui.json"
            cache.write_text('{"001122":"Example"}')
            with patch("sys.argv", ["lan_monitor", "update-oui"]), self.assertLogs(level="ERROR") as logs:
                self.assertEqual(main(), 1)
            self.assertIn("HTTP 418", logs.output[0])
            self.assertIn(url, logs.output[0])
            self.assertIn("Home-LAN-Monitor", dict(build.return_value.addheaders)["User-Agent"])
            self.assertEqual(cache.read_text(), '{"001122":"Example"}')
