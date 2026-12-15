import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, Mock

import requests

from lan_monitor.ap_filter import filter_payload, read_filter
from lan_monitor.buffalo import AP_MODELS, ApError, Buffalo, Jobs
from lan_monitor.store import Store
from .test_buffalo import A, B, FakeAp, filter_page, page

IPS = tuple(AP_MODELS)


class FilterTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.store = Store(Path(tmp.name) / "test.sqlite3")
        self.store.initialize()
        self.jobs = Jobs(self.store, IPS)
        self.aps = {ip: FakeAp([A, B]) for ip in IPS}

    def run_job(self):
        job = self.jobs.claim()
        self.assertIsNotNone(job)
        self.jobs.run(job, self.aps)
        return self.jobs.view()[0][0]

    def release(self, minutes=10):
        self.jobs.enqueue_filter(0, minutes, expected_last=self.jobs.filter_view()[2])
        return self.run_job()

    def expire(self):
        with self.store.connection(write=True) as db:
            db.execute("UPDATE ap_filter_window SET deadline=0 WHERE id=1")

    def test_payload_and_post_not_repeated(self):
        data, params = filter_payload(filter_page(), False)
        self.assertEqual(data["WIFIMACFilterEnable"], "0")
        self.assertEqual(data["WIFIMACFilterEnable_5g"], "0")
        self.assertIn("timestampt", params)
        data, params = filter_payload(filter_page(False), True)
        self.assertEqual(data["WIFIMACFilterEnable"], "1")
        self.assertEqual(data["WIFIMACFilterEnable_5g"], "1")
        self.assertEqual(params, {})
        self.assertEqual(read_filter(filter_page()), (True, True))
        client = Buffalo(IPS[0], "example", session_factory=Mock)
        client.session.post.side_effect = requests.Timeout()
        with patch.object(client, "page", return_value=page([A, B])) as verify, patch.object(client, "filter_page", return_value=filter_page(False)):
            self.assertEqual(client.change_filter(filter_page(), False)[1], [A, B])
        client.session.post.assert_called_once()
        verify.assert_called_once_with(recovery=True)

    def test_release_manual_restore_and_list_preservation(self):
        self.assertEqual(self.release(0)["state"], "done")
        states, window, last = self.jobs.filter_view()
        self.assertIsNone(window["deadline"])
        self.assertTrue(all(not r["band24"] and not r["band5"] for r in states.values()))
        with self.assertRaises(ValueError):
            self.jobs.enqueue_filter(0, 10, expected_last=last)
        self.jobs.enqueue_filter(1)
        self.assertEqual(self.run_job()["state"], "done")
        self.assertIsNone(self.jobs.filter_view()[1])
        for ap in self.aps.values():
            self.assertTrue(ap.enabled)
            self.assertEqual(ap.macs, [A, B])
            self.assertEqual(ap.filter_writes, 2)

    def test_durable_auto_restore_prioritizes_expired_window(self):
        self.assertEqual(self.release(5)["state"], "done")
        self.assertIsNotNone(self.jobs.filter_view()[1]["deadline"])
        self.jobs.enqueue()
        self.expire()
        # Simulate worker restart: new Jobs instance, same SQLite.
        self.jobs = Jobs(self.store, IPS)
        row = self.run_job()
        self.assertEqual(row["state"], "done")
        self.assertIn("自動復旧", row["detail"])
        self.assertIsNone(self.jobs.filter_view()[1])
        self.assertTrue(all(ap.enabled for ap in self.aps.values()))
        self.assertTrue(any(r["state"] == "cancelled" for r in self.jobs.view()[0]))

    def test_partial_release_triggers_recovery(self):
        self.aps[IPS[1]].fail = True
        self.assertEqual(self.release(0)["state"], "failed")
        self.assertFalse(self.aps[IPS[0]].enabled)
        self.assertTrue(self.aps[IPS[1]].enabled)
        self.assertEqual(self.run_job()["state"], "done")
        self.assertTrue(all(ap.enabled for ap in self.aps.values()))

    def test_restore_failure_does_not_block_other_ap_or_retry(self):
        self.release()
        self.aps[IPS[0]].fail = True
        self.expire()
        self.assertEqual(self.run_job()["state"], "failed")
        self.assertTrue(self.aps[IPS[1]].enabled)
        self.assertEqual(self.jobs.filter_view()[1]["state"], "failed")
        self.assertIsNone(self.jobs.claim())
        with self.store.connection() as db:
            self.assertGreater(db.execute("SELECT COUNT(*) FROM notifications WHERE kind='ap_failed'").fetchone()[0], 0)

    def test_interrupted_release_arms_restore(self):
        self.jobs.enqueue_filter(0, 0, expected_last=0)
        self.jobs.claim()
        with self.store.connection(write=True) as db:
            db.execute("INSERT INTO ap_filter_window VALUES(1,NULL,'active')")
            self.jobs.interrupted_filter(db)
            db.execute("UPDATE ap_jobs SET state='failed' WHERE state='running'")
        self.aps[IPS[0]].enabled = False
        self.assertEqual(self.run_job()["state"], "done")
        self.assertTrue(self.aps[IPS[0]].enabled)

    def test_stale_confirmation_and_busy(self):
        self.jobs.enqueue_filter(0, 5, expected_last=0)
        with self.assertRaises(ValueError):
            self.jobs.enqueue_filter(1)
        self.run_job()
        self.jobs.enqueue_filter(1)
        self.run_job()
        with self.assertRaises(ValueError):
            self.jobs.enqueue_filter(0, 5, expected_last=0)

    def test_malformed_form_and_kids_timer_rejected(self):
        for text in (filter_page().replace("mac_enable_tmp_5g", "bad"),
                     filter_page().replace("KidsTimerEnable = '0'", "KidsTimerEnable = '1'")):
            with self.assertRaises(ApError):
                filter_payload(text, False)
