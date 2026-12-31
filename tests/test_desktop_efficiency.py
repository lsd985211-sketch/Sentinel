"""Exercise the real Windows notification channel with disposable state only."""
from types import SimpleNamespace
from unittest.mock import Mock, patch
import queue
import tempfile
import unittest
from pathlib import Path
from test_sentinel import Base
import sentinel_console as c
from sentinel_desktop import DesktopEvents

class Notifications(unittest.TestCase):
    def test_changes_and_repeated_launch(self):
        with tempfile.TemporaryDirectory() as tmp:
            events=queue.Queue()
            first=DesktopEvents(tmp)
            second=DesktopEvents(tmp)
            self.assertTrue(first.claim())
            try:
                first.start(SimpleNamespace(event_generate=lambda name,when: events.put(name)))
                self.assertIsNotNone(first.change)
                self.assertFalse(second.claim())
                self.assertEqual(events.get(timeout=2),'<<SentinelActivate>>')
                (Path(tmp)/'state.json').write_text('{}')
                self.assertEqual(events.get(timeout=2),'<<SentinelChanged>>')
            finally:
                second.close()
                first.close()
                first.thread.join(2)
            self.assertFalse(first.thread.is_alive())
            third=DesktopEvents(tmp)
            self.assertTrue(third.claim())
            third.close()

class IdleConsole(Base):
    def setUp(self):
        super().setUp()
        from tk_fixture import interpreter
        self.root=c.tk.Toplevel(interpreter())
        self.root.withdraw()
        self.root._desktop_events=SimpleNamespace(passive=False, change=True)
        self.view=c.Console(self.root)
        self.addCleanup(self.view._close)
        self.drain()

    def drain(self):
        deadline=c.time.monotonic()+3
        while self.view._refreshing and c.time.monotonic()<deadline:
            self.root.update()
            c.time.sleep(.005)
        self.assertFalse(self.view._refreshing)

    def test_idle_and_minimized(self):
        v=self.view
        self.assertIsNone(v._poll_after)
        evt=SimpleNamespace(widget=self.root)
        v._unmapped(evt)
        self.assertIsNone(v._tick_after)
        v._changed()
        self.assertIsNone(v._change_after)
        v._mapped(evt)
        self.drain()
        self.assertIsNotNone(v._tick_after)
        self.assertIsNone(v._poll_after)

    def test_change_burst(self):
        v=self.view
        with patch.object(v, "refresh_now") as refresh:
            for i in range(20):
                v._changed()
            self.root.after(260,self.root.quit)
            self.root.mainloop()
            refresh.assert_called_once()

    def test_armed_timer_never_waits_for_file_changes(self):
        v=self.view
        v._last_snapshot={'armed':True}
        with patch.object(self.root,'after',return_value=None) as after:
            v._schedule_tick()
            after.assert_called_once_with(2000,v._tick)
        self.assertTrue(v._desktop.passive)

    def test_failed_notification_reverts_to_timer(self):
        v=self.view
        v._desktop.change=None
        with patch.object(self.root,'after',return_value=None) as after:
            v._schedule_tick()
            after.assert_called_once_with(4000,v._tick)

    def test_unchanged_snapshot_skips_widget_writes(self):
        v=self.view
        snap=c.snapshot()
        v._render_snapshot(snap)
        with patch.object(v,'_render') as render:
            v._render_snapshot(dict(snap,checked_at='00:00:01'))
            render.assert_not_called()
            v._render_snapshot(dict(snap,config_problem=True))
            render.assert_called_once()

    def test_disarmed_ages_do_not_repaint_but_watchdog_threshold_does(self):
        v = self.view
        snap = dict(c.snapshot(), elapsed=30, brain_age=8, watchdog_age=140,
                    last_lock={"at": "2026-12-01T09:00:00", "age": 1})
        v._render_snapshot(snap)
        with patch.object(v, "_render", wraps=v._render) as paint:
            v._render_snapshot(dict(snap, elapsed=35, brain_age=12, watchdog_age=180,
                                    last_lock=dict(snap["last_lock"], age=2)))
            paint.assert_not_called()
            v._render_snapshot(dict(snap, watchdog_age=181))
            paint.assert_called_once()
        self.assertIn("过期", v.health_labels["wd"].cget("text"))

    def test_armed_timer_only_updates_changed_controls(self):
        v = self.view
        snap = dict(c.snapshot(), armed=True, core_alive=True, elapsed=10, grace_seconds=30)
        v._last_snapshot = snap
        v._render_snapshot(snap)
        with patch.object(v.header, "configure") as header, patch.object(v.lock_var, "set") as lock, \
             patch.object(v.home_warning, "pack") as pack, patch.object(v.policy_label, "configure") as policy:
            v._render_snapshot(dict(snap, elapsed=12, heartbeat_age=13))
            for method in (header, lock, pack, policy):
                method.assert_not_called()
        self.assertIn("18 秒", v.next_step.cget("text"))
        self.assertIn("13 秒", v.health_labels["hb"].cget("text"))
        v._render_snapshot(dict(snap, locked=True))
        self.assertIn("屏幕已锁定", v.state_label.cget("text"))

    def test_mail_summary_throttles_timer_only(self):
        v = self.view
        v._mail_checked_at = c.time.monotonic()
        with patch.object(v, "_request_refresh") as request:
            v._tick()
            self.assertFalse(request.call_args.kwargs["mail_info"])
            v.refresh_now()
            self.assertTrue(request.call_args.kwargs["mail_info"])
            v._mail_checked_at -= 31
            v._tick()
            self.assertTrue(request.call_args.kwargs["mail_info"])

    def test_no_status_pulse_or_list_rebuild_on_background_scan(self):
        v = self.view
        with patch.object(c.inventory, "connected_devices", return_value=[]):
            v._scan_devices()
            self.drain()
            v._inventory_at -= 10
            with patch.object(v.device_status, "configure") as status, \
                 patch.object(v, "_render_device_list") as redraw:
                v._request_refresh(devices=True)
                self.drain()
                status.assert_not_called()
                redraw.assert_not_called()

    def test_device_failure_cannot_be_cleared_by_selection(self):
        v = self.view
        device = dict(id="USB-1", name="键盘", kind="键盘", interfaces=["USB-1"])
        v._display_devices([], [], [device])
        v.device_tree.selection_set("0")
        v._refresh_failed()
        v._device_selected()
        self.assertTrue(v.device_add.instate(["disabled"]))
        v._render_snapshot(c.snapshot())
        self.assertFalse(v.device_add.instate(["disabled"]))
        v._display_devices([], [], [])
        self.assertFalse(v.device_tree.selection())
        self.assertTrue(v.device_add.instate(["disabled"]))

    def test_incremental_event_rows_preserve_only_exact_selections(self):
        v = self.view
        def event(i):
            return dict(time="10:00", title="记录-%d" % i, level="info", sources=[str(i)],
                        detail="备注\n第二行", session="S", key=str(i), technical=[dict(index=i)],
                        evidence="proof.jpg")
        v._display_events([event(i) for i in range(50)])
        v._event_checks[("30",)].set(True)
        original = v._event_rows[30].pick
        baseline = len(v.events_text._tclCommands)
        for start in range(1, 12):
            v._display_events([event(i) for i in range(start, start+50)])
            self.assertIs(original, v._event_rows[30-start].pick)
            self.assertEqual(len(v.events_text.children), 50)
            self.assertEqual(len(v.events_text._tclCommands), baseline)
            self.assertTrue(v._event_checks[("30",)].get())
            for i, (line, end, record) in enumerate(v._event_blocks):
                title = "记录-%d" % (start+i)
                self.assertIn(title, v.events_text.get("%d.0" % line, "%d.end" % line))
                self.assertIn(title, record)
                self.assertEqual(end, line + 2)
        v._toggle_event_details("30")
        self.assertIn('"index": 30', v.events_text.get("1.0", "end"))
        self.assertTrue(v._event_checks[("30",)].get())
        v._display_events([dict(event(30), sources=["30", "new"])])
        self.assertFalse(v._event_checks[("30", "new")].get())
        v._display_events([])
        self.assertFalse(v.events_text.children)
        self.assertEqual(len(v.events_text._tclCommands), baseline-300)

    def test_minimize_discards_stale_results(self):
        v = self.view
        old = v._snapshot_number
        v._unmapped(SimpleNamespace(widget=self.root))
        v._results.put(("base", (old, c.snapshot())))
        v._results.put(("refresh", {"number": old, "snapshot": c.snapshot()}))
        with patch.object(v, "_render_snapshot") as paint:
            v._poll_results()
            paint.assert_not_called()
        self.assertTrue(v._state_unknown)
        v._mapped(SimpleNamespace(widget=self.root))
        self.drain()
        self.assertFalse(v._state_unknown)


class ProjectionTests(unittest.TestCase):
    def test_cache_overflow_append_filter_rename_delete_and_recovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            reader = c.HistoryReader(tmp)
            for i in range(129):
                file = Path(tmp) / ("S-%03d" % i) / "events.jsonl"
                file.parent.mkdir()
                file.write_text('{"kind":"armed"}\n')
            calls = []
            def project(page):
                group = page["groups"][0]
                calls.append(group["session"])
                return [r["kind"] for r in group["records"]]
            def read(context=1):
                return reader.projected_page("", None, "events", context, project)
            rows, meta = read()
            self.assertEqual((len(rows), meta["total"]), (129, 129))
            calls.clear()
            with patch.object(Path, "open", side_effect=AssertionError("reread")):
                self.assertIs(rows, read()[0])
            self.assertEqual(calls, [])
            with file.open("a") as out:
                out.write('{"kind":"added"}\ninvalid\n')
            rows, meta = read()
            self.assertIn("added", rows)
            self.assertEqual(meta["invalid_lines"], 1)
            self.assertEqual(calls, ["S-128"])
            calls.clear()
            read(2)
            self.assertEqual(len(calls), 129)
            replacement = file.with_suffix(".new")
            replacement.write_text('{"kind":"replaced"}\n')
            replacement.replace(file)
            with patch.object(Path, "open", side_effect=PermissionError):
                rows, meta = read(2)
            self.assertEqual(len(meta["errors"]), 1)
            self.assertNotIn("added", rows)
            self.assertIn("replaced", read(2)[0])
            file.unlink()
            self.assertEqual(len(read(2)[0]), 128)
