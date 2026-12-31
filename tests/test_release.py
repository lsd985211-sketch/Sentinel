import json
import queue
import tempfile
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch
import unittest
from test_sentinel import Base
import sentinel_common as sc
import sentinel_core as core
import sentinel_console as ui
import sentinel_feed as feed
import sentinel_notify as notify
import sentinel_system_guard as guard


class ReleaseTests(Base):
    def test_full_batch_and_retry_at_capacity(self):
        agent = self.make_agent()
        folder = core.SECURITY_FEED_DIR
        folder.mkdir(exist_ok=True)
        sc.write_json_atomic(folder / "collector-status.json", {"ts": sc.iso()})
        path = folder / "security-events.jsonl"
        ts = sc.iso()
        path.write_text(''.join(json.dumps(dict(ts=ts,id='4800',rid=str(i),pad='-'*120))+'\n'
                                for i in range(1250)), encoding='utf-8')
        self.assertGreater(path.stat().st_size, 131072)
        agent.events.q = queue.Queue(maxsize=900)
        got = []
        for _ in range(3):
            self.assertTrue(agent._consume_security_feed())
            got.extend(r["rid"] for r in agent.events.drain())
        self.assertEqual(got, list(map(str, range(1250))))
        self.assertEqual(agent.events.take_losses(),0)
        self.assertEqual(len(agent._saved_ids()),1250)

    def test_rotation_and_unfinished_record(self):
        f = self.tmp / 'feed'
        cursor = {}
        line = lambda n: json.dumps(dict(ts=sc.iso(),rid=n)).encode()+b'\n'
        a,b,c = line(1),line(2),line(3)
        f.write_bytes(a+b[:-2])
        self.assertEqual([r['rid'] for r in feed.records(f,cursor)], [1])
        f.write_bytes(a+b)
        f.rename(self.tmp/'feed.1')
        f.write_bytes(c)
        self.assertEqual([r['rid'] for r in feed.records(f,cursor)], [1,2,3])
        self.assertFalse(list(feed.records(f,cursor)))

    def test_guard_deduplicates_after_rotation(self):
        path=self.tmp/'feed'
        state={}
        ts=sc.iso()
        path.write_text(''.join(json.dumps(dict(id='4800',ts=ts,rid=i))+'\n' for i in range(55)))
        with patch.object(guard, 'FEED_FILE',path):
            guard.consume_feed(state,{})
            path.rename(self.tmp/'feed.1')
            guard.consume_feed(state,{})
        self.assertEqual(len(state["feed_seen"]),55)

    def test_realtime_overflow_visible_and_reset(self):
        events=core.EventQueue()
        events.q=queue.Queue(maxsize=1)
        self.assertTrue(events.push('input'))
        self.assertFalse(events.push('input'))
        self.assertEqual(events.take_losses(),1)
        self.assertEqual(events.take_losses(),0)

    def test_corrupt_state_is_unknown(self):
        sc.STATE_PATH.write_text('{')
        with self.assertRaises(ValueError):ui.snapshot()
        sc.STATE_PATH.write_text('{"armed":"false"}')
        with self.assertRaises(ValueError):sc.protection_inputs()

    def test_corrupt_settings_require_repair(self):
        sc.CONFIG_PATH.write_text('{"shutdown_enabled":"false"}')
        self.assertTrue(ui.snapshot()['config_problem'])
        with self.assertRaises(ValueError):sc.protection_inputs()

    def test_health_does_not_reuse_previous_session(self):
        now=sc.now()
        arm=now-timedelta(seconds=70)
        report={'ts':sc.iso(arm-timedelta(seconds=1))}
        self.assertEqual(ui.collector_health(False,arm,now,report)[1],'idle')
        self.assertEqual(ui.collector_health(True,arm,now,report)[1],'warn')
        report.update(ts=sc.iso(),truncated=True)
        self.assertIn("补读",ui.collector_health(True,arm,now,report)[0])
        report['error']='failed'
        self.assertEqual(ui.collector_health(True,arm,now,report)[1],'bad')

    def test_mail_due_order(self):
        d=sc.undelivered_dir(self.session)
        for name,due in [('A',9),('B',1),('C','invalid')]:
            sc.write_json_atomic(d/(name+'.json'),dict(next_attempt_at=due))
        with patch.object(notify,'_deliver_queued',return_value={'status':'stub'}):
            rows=notify.retry_undelivered({},limit=1,sender=lambda:None)
        self.assertEqual(rows[0]['incident_id'],'B')
