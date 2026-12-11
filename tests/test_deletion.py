"""Regression coverage for deleting offline devices without corrupting state."""
import tempfile
import unittest
from pathlib import Path

from lan_monitor.store import Store
from .test_monitor import A, B, config_at, observed


class DeletionTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.store = Store(config_at(Path(temp.name)).database)
        self.store.initialize()
        self.store.begin_monitor(1000, True)
        self.store.complete_scan(observed(A), 1000, True)
        self.store.complete_scan(observed(A, B), 1001, True)
        self.store.enqueue_investigations([B], 1001, manual=True)
        for now in (1301, 1601, 1901):
            self.store.complete_scan(observed(A), now, True)
        self.assertFalse(self.store.device(B)["online"])
        self.expected = [(B, 1001, 1001)]

    def test_removes_references_and_preserves_reuse_protection(self):
        ip = next(iter(observed(B)[B].ips))
        with self.store.connection(write=True) as db:
            db.execute("INSERT INTO mdns_profiles VALUES (?, '{}', 1001)", (B,))
            db.execute("INSERT INTO device_reported_names VALUES (?, 'test', 'mdns', 1, 1001)", (B,))
            db.execute("INSERT INTO device_evidence VALUES (?, 'tcp', 1001, '{}')", (B,))
            db.execute("INSERT INTO investigation_results VALUES (?, 1001, 'partial', '{}')", (B,))
        self.assertEqual(self.store.delete_devices(self.expected, 1902), (1, 0, False))
        with self.store.connection() as db:
            for table in ("devices", "mdns_profiles", "device_reported_names", "device_evidence",
                          "device_investigations", "investigation_results", "notifications", "events"):
                self.assertEqual(db.execute(f"SELECT COUNT(*) FROM {table} WHERE mac = ?", (B,)).fetchone()[0], 0)
            self.assertFalse(db.execute("PRAGMA foreign_key_check").fetchall())
            owner = db.execute("SELECT * FROM mdns_ipv4_owners WHERE ip = ?", (ip,)).fetchone()
            self.assertIsNone(owner["mac"])
            self.assertGreaterEqual(owner["blocked_until"], 2202)
        self.assertIsNotNone(self.store.device(A))
        self.assertEqual(len(self.store.events("delete")), 1)
        self.store.complete_scan(observed(A, B), 1903, True)
        self.assertEqual(self.store.device(B)["first_seen"], 1903)
        self.assertEqual(self.store.device(B)["approved"], 0)
        with self.store.connection() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM notifications WHERE mac = ? AND kind = 'new'", (B,)).fetchone()[0], 1)

    def test_protects_approved_and_online_and_busy_scan(self):
        self.store.approval(B, True, 1902)
        self.assertEqual(self.store.delete_devices(self.expected, 1902), (0, 1, False))
        self.assertEqual(self.store.delete_devices([(A, 1000, 1901)], 1902), (0, 1, False))
        self.store.approval(B, False, 1902)
        self.assertTrue(self.store.claim_scan(1902, 60))
        self.assertEqual(self.store.delete_devices(self.expected, 1902), (0, 1, True))
        self.assertIsNotNone(self.store.device(B))

    def test_late_notification_result_does_not_restore_deleted_reference(self):
        with self.store.connection() as db:
            notice = db.execute("SELECT * FROM notifications WHERE mac = ?", (B,)).fetchone()
        self.assertIsNotNone(notice)
        self.assertEqual(self.store.delete_devices(self.expected, 1902), (1, 0, False))
        self.store.complete_scan(observed(A, B), 1903, True)
        self.store.finish_notification(notice, 1904)
        with self.store.connection() as db:
            pending = db.execute("SELECT * FROM notifications WHERE mac = ?", (B,)).fetchone()
            self.assertIsNone(pending["sent_at"])
            self.assertFalse(db.execute("PRAGMA foreign_key_check").fetchall())
