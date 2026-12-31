"""Only simulated audio. No hardware changes or network activity."""
import contextlib
import os
import threading
from unittest.mock import patch, Mock
from test_sentinel import Base, sc, cli, beepmod as b


class Recovery(Base):
    def setUp(self):
        super().setUp()
        self.cfg = dict(alarm_beep_enabled=True, alarm_beep_volume=50, alarm_beep_seconds=5)
        self.state = [0.0, True]
        self.history = []
        self.lost = 0
        def change(ep, slot, value):
            if self.lost and slot == 7 and not value:
                self.lost -= 1
                return False
            self.state[{7:0,14:1}[slot]] = value
            self.history.append(tuple(self.state))
            return True
        def play(*args):
            self.history.append(("play", *self.state))
            return True
        self.stub = {}
        for name, obj in dict(_open_endpoint_volume=Mock(return_value=object()), _release=Mock(),
                              _levels=Mock(side_effect=lambda ep: tuple(self.state)),
                              _set=Mock(side_effect=change),
                              list_devices=Mock(return_value=[dict(name="Speaker (Realtek)",index=1)]),
                              _play_pcm=Mock(side_effect=play), _play_default=Mock(side_effect=play)).items():
            self.stub[name] = self.enterContext(patch.object(b, name, obj))

    def test_zero_muted(self):
        r = b._play(self.cfg, None)
        self.assertTrue(r["ok"] and r["restored"] and r["original_muted"])
        self.assertFalse(r["play_muted"])
        self.assertIn(("play",.5,False), self.history)
        self.assertEqual(self.state,[0.,True])

    def test_muted_high_before(self):
        self.state[:] = [.95,True]
        r = b._play(self.cfg, None)
        self.assertTrue(r["ok"])
        self.assertNotIn((.95,False), self.history)
        self.assertEqual(self.state,[.95,True])

    def test_unmuted_low_before(self):
        self.state[:] = [.11,False]
        self.assertTrue(b._play(self.cfg, None)["ok"])
        self.assertEqual(self.state,[.11,False])
        self.assertIn(("play",.5,False), self.history)

    def test_zero_unmuted_before(self):
        self.state[:] = [0.,False]
        self.assertTrue(b._play(self.cfg,None)["ok"])
        self.assertEqual(self.state,[0.,False])

    def test_restore_before_default_and_on_double_exception(self):
        self.stub["_play_pcm"].side_effect = OSError()
        self.stub["_play_default"].side_effect = ValueError()
        r = b._play(self.cfg, None)
        self.assertFalse(r["ok"])
        self.assertEqual(len(r["attempts"]),2)
        self.assertTrue(all(x["original_muted"] and x["restored"] for x in r["attempts"]))
        self.assertEqual(self.state,[0.,True])

    def test_fallback_and_log_failure(self):
        self.stub["_play_pcm"].side_effect = OSError()
        r = b._play(self.cfg,Mock(side_effect=OSError()))
        self.assertTrue(r["ok"])
        self.assertEqual(r["method"],"PlaySound")
        self.assertIn(("play",.5,False),self.history)
        self.assertEqual(self.state,[0.,True])

    def test_restore_retries(self):
        self.lost = 1
        self.assertTrue(b._play(self.cfg,None)["ok"])
        self.assertEqual(self.state,[0.,True])

    def test_failed_restore_not_success(self):
        self.lost = 3
        r = b._play(self.cfg,None)
        self.assertFalse(r["restored"] or r["ok"])
        self.assertTrue(self.state[1])
        self.stub["_play_default"].assert_not_called()

    def test_snapshot_read_failed_no_changes(self):
        self.stub["_levels"].side_effect = OSError()
        r = b._play(self.cfg,None)
        self.assertFalse(r["ok"])
        self.stub["_set"].assert_not_called()

    def test_mute_refused(self):
        self.stub["_set"].side_effect = lambda ep,slot,val: False
        r = b._play(self.cfg,None)
        self.assertFalse(r["ok"])
        self.assertEqual(self.state,[0.,True])

    def test_fast_unlock_worker_and_callback(self):
        done = threading.Event()
        rows = []
        def callback(k,v):
            rows.append((k,threading.current_thread().daemon,tuple(self.state)))
            if k != "beep_start":
                done.set()
        with patch.dict(os.environ,SENTINEL_DRY_RUN="0"):
            self.assertEqual(b.alarm(self.cfg,report=callback),"started")
            self.assertTrue(done.wait(3))
        self.assertEqual(rows,[("beep_start",False,(.5,False)),("beep_done",False,(0.,True))])

    def test_armed_test_refused(self):
        sc.save_state({"armed":True})
        with patch.object(b,"alarm") as fn, patch.object(cli,"_out") as out:
            cli.do_test_beep([])
            fn.assert_not_called()
            self.assertEqual(out.call_args.args[0]["error"],"armed")

    def test_formal_events_attach_to_incident(self):
        core=self.make_agent()
        core.config.update(self.cfg)
        def emit(config,report):
            report("beep_start",dict(volume=50))
            report("beep_done",dict(restored=True))
            return "started"
        with patch.object(b,"alarm",side_effect=emit), patch.object(core,"_notify_async"), patch.object(sc,"record_event") as rec:
            inc=core.open_incident("R1","S2","mock",immediate=False)
        calls=[c for c in rec.call_args_list if c.args[1].startswith("beep_")]
        self.assertEqual([c.args[1] for c in calls],["beep_start","beep_done"])
        self.assertTrue(all(c.kwargs["incident_id"] == inc["incident_id"] for c in calls))
