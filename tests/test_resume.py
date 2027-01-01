"""Replay suspend/remove/arrival/USB fallback/unlock without touching devices."""
import time
import os
import threading
from datetime import timedelta
from unittest.mock import patch, Mock
from test_sentinel import Base, core, sc
import sentinel_resume as resume

VOL = r'\\?\storage#volume#{volume-a}#0000000000100000#{vol-guid}'
USB = r'usb\vid_0951&pid_177f\msft30example'
RAW = '\\\\?\\' + USB.replace('\\', '#') + '#{' + resume.USB_DEVICE_GUID + '}'


class ResumeTests(Base):
    def setUp(self):
        super().setUp()
        self.a = a = self.make_agent()
        self.tick = (10., 100.)
        self.mapping = {VOL: USB}
        a._resume.previous = self.tick
        self.enterContext(patch.object(resume, 'clocks', side_effect=lambda: self.tick))
        self.enterContext(patch.object(resume, 'storage', side_effect=lambda api: self.mapping.copy()))
        self.enterContext(patch.object(core, 'list_portable_interfaces', return_value=[]))
        self.enterContext(patch.object(a, 'resend_pass'))
        self.enterContext(patch.object(a, 'settle_pass'))
        self.alarm = self.enterContext(patch.object(a, 'open_incident', return_value={}))
        self.notice = self.enterContext(patch.object(a, '_notify_custom_async'))
        a.brain_once()
        self.tick = (70010., 102.)

    def disk(self, volume=VOL, raw=RAW):
        self.a.events.push('device', action='removal', cls='volume', name=volume)
        self.a.events.push('device', action='arrival', cls='volume', name=volume)
        if raw:
            self.a.events.push('device', action='arrival', cls='portable', name=raw, source='wpd_poll')

    def test_returning_disk_and_fallback_then_unlock(self):
        self.disk()
        self.a.brain_once()
        self.assertEqual(self.a._resume.live, self.mapping)
        self.assertFalse(self.a._resume.pending)
        self.alarm.assert_not_called()
        self.a.events.push('session', event='unlock', local_console=True)
        self.a.brain_once()
        self.assertFalse(self.a.state['armed'])

    def test_replug_after_reconciliation(self):
        self.disk()
        self.a.brain_once()
        self.disk()
        self.a.brain_once()
        self.alarm.assert_called_once()

    def test_short_mapping_gap(self):
        self.disk()
        self.mapping = {}
        self.a.brain_once()
        self.assertEqual(len(self.a._resume.pending), 2)
        self.tick = (70010., 103.)
        self.mapping = {VOL: USB}
        self.a.brain_once()
        self.assertFalse(self.a._resume.pending)
        self.alarm.assert_not_called()

    def test_missing_mapping_cannot_silence_alarm(self):
        self.disk()
        self.mapping = {}
        self.a.brain_once()
        self.tick = (70010., 104.)
        self.a.brain_once()
        self.assertTrue(self.alarm.called)
        self.assertFalse(self.a._resume.pending)

    def test_new_raw_usb_during_gap_alerts_immediately(self):
        self.mapping = {}
        self.disk(raw=RAW.replace('example','second'))
        self.a.brain_once()
        self.alarm.assert_called_once()

    def test_different_serial_same_volume(self):
        self.mapping = {VOL: USB.replace('example', 'second')}
        self.disk(raw=RAW.replace('example', 'second'))
        self.a.brain_once()
        self.alarm.assert_called_once()

    def test_two_physical_disks_not_merged(self):
        self.tick = (10., 102.)
        self.mapping['other'] = USB+'2'
        self.disk()
        self.disk('other', None)
        self.a.brain_once()
        self.assertEqual(self.alarm.call_count, 2)

    def test_no_sleep_even_after_stall(self):
        self.tick = (10., 70102.)
        self.disk()
        self.a.brain_once()
        self.alarm.assert_called_once()

    def test_unverified_clock(self):
        self.tick = None
        self.disk()
        self.a.brain_once()
        self.alarm.assert_called_once()

    def test_late_replug(self):
        self.tick = (70010., 112.)
        self.disk()
        self.a.brain_once()
        self.alarm.assert_called_once()

    def test_no_removal_no_exemption(self):
        self.a.events.push('device', action='arrival', cls='volume', name=VOL)
        self.a.brain_once()
        self.alarm.assert_called_once()

    def test_port_only_id(self):
        self.assertFalse(resume.usb_parent(RAW.replace('msft30example','7&ffff&0&1')))

    def feed(self, age, error=''):
        self.a.config['security_log_enabled'] = True
        self.a._next_poll['seclog'] = 0
        sc.write_json_atomic(core.SECURITY_FEED_DIR/'collector-status.json',
            {'ts': sc.iso(sc.now()-timedelta(seconds=age)), 'error':error})
        self.a.brain_once()

    def test_recovered_collector_reads_new_events(self):
        self.feed(70012)
        self.notice.assert_not_called()
        self.tick = (70010., 114.)
        with patch.object(self.a, '_accept_feed') as accept:
            self.feed(1)
            accept.assert_called_once()
        self.notice.assert_not_called()
        self.assertFalse(self.a._seclog_disabled)

    def test_unavailable_alert_once_and_rearm_on_recovery(self):
        self.feed(70012)
        self.tick = (70010., 131.)
        self.feed(70040)
        self.feed(70041)
        self.notice.assert_called_once()
        self.feed(1)
        self.feed(220)
        self.assertEqual(self.notice.call_count, 2)

    def test_preexisting_outage(self):
        self.feed(70500)
        self.notice.assert_called_once()

    def test_old_error_not_masked_by_resume(self):
        self.feed(70010, 'access denied')
        self.notice.assert_called_once()

    def test_actual_multiline_format(self):
        p = self.tmp/'failure.json'
        p.write_text('{"ok":false,"error":"Exception: 媒体源无法从停止状态变为暂停状态。\r\n失败"}',encoding='utf8')
        self.assertEqual(core.capture._camera_failure(p), 'camera_stream_failed')
        p.write_text('{"ok":true,"error":"abc"}',encoding='utf8')
        self.assertIsNone(core.capture._camera_failure(p))

    def test_retry_on_explicit_camera_failure_only(self):
        a = self.a
        inc = dict(state='OPEN',token='a')
        a._camera_token = 'a'
        ctx = dict(started_at=time.time(),timeout=8)
        err = dict(ok=False, reason='camera_stream_failed')
        with patch.object(core.capture,'collect_webcam',return_value=err) as collect, \
             patch.object(core.capture,'start_webcam',return_value={'ok':True}) as start:
            self.assertEqual(a._collect_photo(inc,ctx),err)
            self.assertEqual(collect.call_count,2)
            a._unlock_signal=True
            a._collect_photo(inc,ctx)
            start.assert_called_once()
            self.assertLessEqual(start.call_args.kwargs['timeout'],8)

    def test_screen_skipped_only_with_lock_confirmation(self):
        a=self.make_agent()
        a.config.update(capture_on_alarm=True,alarm_beep_enabled=False)
        a.state['locked']=True
        with patch.object(core.sd,'session_status',return_value='locked'), \
             patch.object(core.capture,'capture_screen') as screen, \
             patch.object(a,'_notify_async'),patch.object(a,'_lock'):
            inc=a.open_incident('R2','S2','test')
            self.assertIn('已锁屏',inc['mail_screen'])
            screen.assert_not_called()

    def test_remove_queued_before_sleep(self):
        self.a.events.push('device', action='removal', cls='volume', name=VOL, sleep_bias=10.)
        self.a.events.push('device', action='arrival', cls='volume', name=VOL)
        self.a.brain_once()
        self.alarm.assert_called_once()

    def test_fresh_error_not_treated_as_healthy(self):
        self.feed(1, 'read failed')
        self.notice.assert_called_once()

    def test_priority_mail_drains_before_exit(self):
        ready, release = threading.Event(), threading.Event()
        def smtp(*args, **kwargs):
            ready.set()
            release.wait(2)
            return {'status':'sent', 'account_id':'default'}
        with patch.object(core.delivery,'send',side_effect=smtp) as send, \
             patch.dict(os.environ, SENTINEL_DRY_RUN='0'):
            core.SentinelCore._notify_custom_async(self.a,'notice','text',routes={'default':'test'})
            self.assertTrue(ready.wait(2))
            self.a._stop.set()
            threading.Timer(.08,release.set).start()
            self.a._finish_notifications()
            self.assertTrue(release.is_set())
            self.assertFalse(list((self.tmp/'priority').glob('*.json')))
            core.delivery.retry()
            send.assert_called_once()

    def test_priority_thread_tracked(self):
        worker=Mock()
        with patch.object(core.delivery,'enqueue',return_value=worker):
            core.SentinelCore._notify_custom_async(self.a,'notice','text')
        self.assertIn(worker,self.a._notification_threads)
