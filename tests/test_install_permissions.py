import grp
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from werkzeug.security import check_password_hash

from lan_monitor.auth import Auth, set_password
from lan_monitor.store import Store

from .test_monitor import A, observed

PASSWORD = "test-only install password"


class InstallPermissionsTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)

    def test_new_shared_database_and_wal_have_group_write(self):
        path = self.directory / "monitor.sqlite3"
        store = Store(path)
        previous = os.umask(0o007)
        try:
            store.initialize(shared=True)
            with store.connection(write=True):
                for file in (path, self.directory / "monitor.sqlite3-wal", self.directory / "monitor.sqlite3-shm"):
                    with self.subTest(file=file.name):
                        self.assertEqual(stat.S_IMODE(file.stat().st_mode), 0o660)
        finally:
            os.umask(previous)

    def test_existing_database_permissions_are_repaired_without_losing_records(self):
        path = self.directory / "monitor.sqlite3"
        store = Store(path)
        store.initialize()
        store.complete_scan(observed(A), 1000, True)
        path.chmod(0o640)
        store.initialize(shared=True)
        store.initialize(shared=True)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o660)
        self.assertEqual(store.device(A)["first_seen"], 1000)
        self.assertEqual(store.due_notification(1000)["kind"], "initial")

    def test_shared_initialization_does_not_change_symlink_target(self):
        target = self.directory / "target"
        target.write_text("keep")
        target.chmod(0o600)
        path = self.directory / "monitor.sqlite3"
        path.symlink_to(target)
        with self.assertRaises(OSError):
            Store(path).initialize(shared=True)
        self.assertEqual(target.read_text(), "keep")
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)

    @patch("lan_monitor.auth.getpass.getpass", return_value=PASSWORD)
    def test_password_creation_and_rotation_keep_the_requested_read_group(self, _):
        path = self.directory / "auth.json"
        group = grp.getgrgid(os.getgid()).gr_name
        set_password(path, group=group)
        auth = Auth.load(path)
        self.assertTrue(check_password_hash(auth.password_hash, PASSWORD))
        status = path.stat()
        self.assertEqual(stat.S_IMODE(status.st_mode), 0o640)
        self.assertEqual(status.st_gid, os.getgid())
        set_password(path, group=group)
        self.assertNotEqual(auth.secret_key, Auth.load(path).secret_key)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o640)
