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
