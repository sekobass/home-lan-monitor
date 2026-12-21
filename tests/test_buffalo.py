import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import requests
from lan_monitor.ap_access import ApAccess
from lan_monitor.buffalo import AP_MODELS, ApError, Buffalo, Jobs, payload, read_list
from lan_monitor.store import Store

A = "00:71:47:e4:4c:fb"
B = "02:00:00:00:16:01"
IPS = tuple(AP_MODELS)


def page(macs):
    rows = "\n".join(f'<td id="mac_text{i}">{mac.upper()}</td>' for i, mac in enumerate(macs, 1))
    return f"""
<script>
function MacAdd() {{
 var macnum="{len(macs)}";
 document.getElementById("id_selectItem").value = "add";
 document.getElementById("id_maclist").value = "x";
 document.getElementById("id_wificontrollist_tmp").value = "x";
 document.getElementById("id_saveflag").value = 0;
 YAHOO.util.Connect.asyncRequest('POST','mac_reg.html',oCallback);
}}
function MacDelete(index) {{
 document.getElementById("id_selectItem").value = "delete";
 document.getElementById("id_edit_index").value = index;
 YAHOO.util.Connect.asyncRequest('POST','mac_reg.html',oCallback);
}}
</script>
<form method="POST">
<input type="hidden" name="nosave_session_num" value="123">
<input type="hidden" name="WIFIAccessControlList" value="">
<input type="hidden" name="saveflag" value="0">
<input type="hidden" name="Editindex" value="">
<input type="hidden" name="SelectItem" value="0">
<input type="hidden" name="MACList" value="0">
{rows}
</form>
"""


def filter_page(enabled=True):
    checked = " checked" if enabled else ""
    return f"""
<script>
var KidsTimerEnable = '0';
function setMACEnable(item,item_5g) {{
 YAHOO.util.Connect.asyncRequest('POST','mac.html',oCallback);
}}
function Apply() {{ document.forms[0].submit(); }}
</script>
<form method="POST" action="mac.html">
<input type="checkbox" id="mac_enable_tmp"{checked}>
<input type="checkbox" id="mac_enable_tmp_5g"{checked}>
<input type="hidden" name="WIFIMACFilterEnable" value="0">
<input type="hidden" name="WIFIMACFilterEnable_5g" value="0">
<input type="hidden" name="nosave_session_num" value="123">
</form>
"""


class FakeAp:
    def __init__(self, macs, fail=False):
        self.macs = list(macs)
        self.fail = fail
        self.writes = 0
        self.enabled = True
        self.filter_writes = 0

    def page(self):
        return page(self.macs)

    def filter_page(self):
        return filter_page(self.enabled)

    def change_filter(self, text, enabled):
        from lan_monitor.ap_filter import filter_payload
        filter_payload(text, enabled)
        self.filter_writes += 1
        if self.fail:
            raise ApError("管理画面復帰・認証確認失敗")
        self.enabled = enabled
        return self.filter_page(), list(self.macs)

    def change(self, text, mac, desired):
        payload(text, mac, desired)
        self.writes += 1
        if self.fail:
            raise ApError("管理画面復帰・認証確認失敗")
        if desired:
            self.macs.append(mac)
        else:
            self.macs.remove(mac)
        return self.page()


class BuffaloTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.store = Store(Path(tmp.name) / "test.sqlite3")
        self.store.initialize()
        self.access = ApAccess(self.store, IPS)
        self.jobs = Jobs(self.store, IPS)

    def test_payload_and_order(self):
        self.assertEqual(read_list(page([A, B])), [A, B])
        data, params = payload(page([B]), A, 1)
        self.assertEqual(data["SelectItem"], "add")
        self.assertEqual(data["MACList"], A.upper())
        self.assertEqual(data["WIFIAccessControlList"], A.upper())
        self.assertIn("timestampt", params)
        data, _ = payload(page([A, B]), B, 0)
        self.assertEqual(data["SelectItem"], "delete")
        self.assertEqual(data["Editindex"], "2")
        with self.assertRaises(ApError):
            payload(page([A]), B, 0)

    def test_invalid_list_and_protection(self):
        for value in ("Redirect Page", page([A, A]), page([A]).replace("mac_text1", "mac_text2")):
            with self.assertRaises(ApError):
                read_list(value)
        mac = "c4:3c:ea:e6:c8:40"
        with self.assertRaises(ApError):
            payload(page([mac]), mac, 0)
        self.access.set_request(mac, "AP", 0, 1)
        with self.assertRaises(ValueError):
            self.jobs.enqueue(mac)

    def test_sequential_add_and_noop(self):
        self.access.set_request(A, "Kindle", 1, 1)
        self.jobs.enqueue(A)
        with self.assertRaises(ValueError):
            self.jobs.enqueue(A)
        with self.assertRaises(ValueError):
            self.access.set_request(A, "Kindle", 0, 2)
        first, second = FakeAp([B, A]), FakeAp([B])
        self.jobs.run(self.jobs.claim(), dict(zip(IPS, (first, second))))
        rows, snapshots = self.jobs.view()
        self.assertEqual(rows[0]["state"], "done")
        self.assertEqual((first.writes, second.writes), (0, 1))
        self.assertEqual(snapshots[IPS[0]][1], {A, B})
        self.assertEqual(snapshots[IPS[1]][1], {A, B})
        self.assertEqual(len(self.access.requests()[1]), 2)

    def test_first_failure_stops_second_and_notifies(self):
        self.access.set_request(A, "Kindle", 1, 1)
        self.jobs.enqueue(A)
        first, second = FakeAp([B], fail=True), FakeAp([B])
        self.jobs.run(self.jobs.claim(), dict(zip(IPS, (first, second))))
        rows, snapshots = self.jobs.view()
        self.assertEqual(rows[0]["state"], "failed")
        self.assertEqual((first.writes, second.writes), (1, 0))
        self.assertNotIn(IPS[0], snapshots)
        with self.store.connection() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM ap_job_backups").fetchone()[0], 2)
            self.assertEqual(db.execute("SELECT kind FROM notifications").fetchone()[0], "ap_failed")
        self.assertIsNone(self.jobs.claim())

    def test_delete_preserves_other_entries(self):
        self.access.set_request(A, "Kindle", 0, 1)
        self.jobs.enqueue(A)
        first, second = FakeAp([B, A]), FakeAp([A, B])
        self.jobs.run(self.jobs.claim(), dict(zip(IPS, (first, second))))
        self.assertEqual(self.jobs.view()[0][0]["state"], "done")
        self.assertEqual(first.macs, [B])
        self.assertEqual(second.macs, [B])

    def test_post_timeout_not_retried(self):
        client = Buffalo(IPS[0], "example", session_factory=Mock)
        client.session.post.side_effect = requests.Timeout()
        with patch.object(client, "page", return_value=page([A, B])) as verify:
            self.assertEqual(read_list(client.change(page([B]), A, 1)), [A, B])
        client.session.post.assert_called_once()
        verify.assert_called_once_with(recovery=True)

    def test_refresh_does_not_write(self):
        self.jobs.enqueue()
        first, second = FakeAp([B]), FakeAp([A, B])
        self.jobs.run(self.jobs.claim(), dict(zip(IPS, (first, second))))
        self.assertEqual(self.jobs.view()[0][0]["state"], "done")
        self.assertEqual((first.writes, second.writes), (0, 0))

    def test_fifo_cooldown_and_persistence(self):
        with patch("lan_monitor.buffalo.time.time", return_value=1000):
            self.jobs.submit(A, "A", 1)
            self.jobs.submit(B, "B", 0)
            with self.assertRaises(ValueError):
                self.jobs.submit(A, "A", 0)
            job = self.jobs.claim()
            self.assertEqual(job["mac"], A)
            self.assertIsNone(self.jobs.claim())
            self.jobs.run(job, {ip: FakeAp([B]) for ip in IPS})
            self.assertIsNone(self.jobs.claim())
        self.jobs = Jobs(self.store, IPS)
        with patch("lan_monitor.buffalo.time.time", return_value=1029):
            self.assertIsNone(self.jobs.claim())
        with patch("lan_monitor.buffalo.time.time", return_value=1500):
            job = self.jobs.claim()
            self.assertEqual(job["mac"], B)
            self.assertEqual(job["desired"], 0)

    def test_failure_pauses_fifo_until_explicit_refresh(self):
        with patch("lan_monitor.buffalo.time.time", return_value=1000):
            self.jobs.submit(A, "A", 1)
            self.jobs.submit(B, "B", 0)
            self.jobs.run(self.jobs.claim(), {ip: FakeAp([B], fail=True) for ip in IPS})
            self.assertIsNone(self.jobs.claim())
            self.jobs.enqueue()
            refresh = self.jobs.claim()
            self.assertIsNone(refresh["mac"])
            self.assertIsNone(refresh["desired"])
            self.jobs.run(refresh, {ip: FakeAp([B]) for ip in IPS})
        with patch("lan_monitor.buffalo.time.time", return_value=1030):
            self.assertEqual(self.jobs.claim()["mac"], B)

    def test_interruption_never_replays(self):
        self.jobs.submit(A, "A", 1)
        self.jobs.submit(B, "B", 0)
        self.assertEqual(self.jobs.claim()["mac"], A)
        self.jobs.recover_interrupted()
        self.jobs.recover_interrupted()
        self.assertIsNone(self.jobs.claim())
        with self.store.connection() as db:
            self.assertEqual(db.execute("SELECT state FROM ap_jobs WHERE mac=?", (A,)).fetchone()[0], "failed")
            self.assertEqual(db.execute("SELECT COUNT(*) FROM notifications WHERE kind='ap_failed'").fetchone()[0], 1)

    def test_legacy_unique_index_migrates_without_losing_jobs(self):
        with self.store.connection(write=True) as db:
            db.execute("CREATE UNIQUE INDEX ap_one_active ON ap_jobs((1)) WHERE state IN ('queued','running')")
        self.jobs.submit(A, "A", 1)
        self.store.initialize()
        self.jobs.submit(B, "B", 0)
        self.assertEqual([row["mac"] for row in reversed(self.jobs.view()[0])], [A, B])
        self.assertEqual(self.jobs.claim()["mac"], A)
        self.assertIsNone(self.jobs.claim())
