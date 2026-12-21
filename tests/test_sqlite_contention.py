import sqlite3
import tempfile
import threading
import time
import unittest
from pathlib import Path

from lan_monitor.store import Store, db_busy


class SQLiteContentionTest(unittest.TestCase):
    def test_wait_for_writer_then_execute_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "db.sqlite3"
            store = Store(path)
            store.initialize()
            holder = sqlite3.connect(path)
            holder.execute("BEGIN IMMEDIATE")
            started = threading.Event()
            calls = []
            errors = []
            def writer():
                try:
                    started.set()
                    with store.connection(write=True) as db:
                        calls.append(1)
                        db.execute("UPDATE monitor_status SET heartbeat=123 WHERE id=1")
                except Exception as exc:
                    errors.append(exc)
            thread = threading.Thread(target=writer)
            try:
                thread.start()
                self.assertTrue(started.wait(2))
                time.sleep(0.15)
                self.assertEqual(calls, [])
            finally:
                holder.rollback()
                holder.close()
                thread.join(5)
            self.assertFalse(thread.is_alive())
            self.assertEqual(errors, [])
            self.assertEqual(calls, [1])
            with store.connection() as db:
                self.assertEqual(db.execute("SELECT heartbeat FROM monitor_status WHERE id=1").fetchone()[0], 123)

    def test_exception_classification(self):
        self.assertTrue(db_busy(sqlite3.OperationalError("database is locked")))
        self.assertFalse(db_busy(sqlite3.OperationalError("disk I/O error")))
