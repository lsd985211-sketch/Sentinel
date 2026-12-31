"""Regression coverage for the 2026-12-01 alarm delivery incident (no live IO)."""
import os
from email import policy
from email.parser import BytesParser
from pathlib import Path
from unittest import mock

from test_sentinel import Base
import sentinel_common as sc
import sentinel_mail as mail
import sentinel_notify as notify
import sentinel_ack as ack
import sentinel_core as core
import sentinel_watchdog as watchdog


class AlarmDeliveryTests(Base):
    def incident(self):
        return dict(session=self.session, incident_id='INC-REGRESSION', token='SENT-REGRESSION',
                    rule_id='R1', severity='S2', state='OPEN', created_at=sc.iso(),
                    summary='武装期出现非豁免的人机输入（mouse，前台 pythonw.exe）')

    def test_actual_long_chinese_subject_roundtrips_with_both_attachments(self):
        incident = self.incident()
        attachments = [self.tmp / name for name in ('screen.jpg', 'webcam.jpg')]
        for i, path in enumerate(attachments):
            path.write_bytes(b'captured-image-' + bytes([i]))
        cfg = dict(account='sender@example.com', recipient='owner@example.com', sender_name='哨兵')
        for subject in (notify.alert_subject(incident), '[补发] ' + notify.alert_subject(incident)):
            message = mail._build_message(cfg, subject, '报警现场', attachments, {'X-Sentinel-Incident': incident['incident_id']})
            parsed = BytesParser(policy=policy.default).parsebytes(message.as_bytes(policy=policy.SMTP))
            self.assertEqual(str(parsed['Subject']), subject)
            self.assertEqual(parsed['From'].addresses[0].display_name, cfg['sender_name'])
            self.assertEqual([part.get_payload(decode=True) for part in parsed.iter_attachments()],
                             [path.read_bytes() for path in attachments])

    def test_long_sender_name_does_not_break_header_construction(self):
        cfg = dict(account='sender@example.com', recipient='owner@example.com', sender_name='哨兵' * 40)
        message = mail._build_message(cfg, '告警', '正文', None, None)
        parsed = BytesParser(policy=policy.default).parsebytes(message.as_bytes(policy=policy.SMTP))
        self.assertEqual(parsed['From'].addresses[0].addr_spec, cfg['account'])

    def test_alarm_locked_incident_still_accepts_remote_code(self):
        agent = self.make_agent()
        incident = self.incident()
        incident.update(state='LOCKED', lock_reason='lock_on_alarm', answers=[])
        agent.incidents[incident['token']] = incident
        agent.state['locked'] = True
        self.bind_reply(agent,incident)
        agent.settle_pass()
        self.assertEqual(incident['state'], 'ALLOWED')
        self.assertEqual(incident['settled_by']['face'], 'mail')
        self.assertTrue(agent.state['locked'])  # mail does not bypass Windows logon
        self.assertTrue(agent.state['armed'])

    def test_one_remote_code_settles_only_bound_incident(self):
        agent = self.make_agent()
        first = self.incident()
        second = dict(first, token='SENT-SECOND', incident_id='INC-SECOND')
        agent.incidents = {first['token']: first, second['token']: second}
        # The real IMAP scanner associates a message with its first matching incident.
        self.bind_reply(agent,first)
        agent.settle_pass()
        self.assertEqual([i['state'] for i in agent.incidents.values()], ['ALLOWED', 'OPEN'])

    def test_retry_recovers_previous_session_after_disarm_and_preserves_images(self):
        agent = self.make_agent()
        prior = 'ARM-PRIOR'
        shot = self.tmp / 'screen.jpg'
        shot.write_bytes(b'screen')
        queue = sc.undelivered_dir(prior) / 'INC-PRIOR.json'
        sc.write_json_atomic(queue, dict(session=prior, incident_id='INC-PRIOR', token='SENT-PRIOR',
                                        ts=sc.iso(), subject='旧周期告警', body='现场', attachments=[str(shot)]))
        sent = []
        agent.state['armed'] = False
        with mock.patch.object(notify, 'send_plain_mail', side_effect=lambda *a, **k: (sent.append(k), {'status': 'sent', 'message_id': '<receipt@example.com>'})[1]):
            agent.resend_pass()
            agent._resend_thread.join(5)
        self.assertEqual(len(sent), 1)
        self.assertEqual(sent[0]['attachments'], [shot])
        self.assertEqual(sent[0]['extra_headers']['X-Sentinel-Incident'], 'INC-PRIOR')
        self.assertTrue((queue.parent / 'sent' / queue.name).is_file())

    def test_initial_attempt_is_durable_before_smtp(self):
        incident = self.incident()
        path = sc.undelivered_dir(self.session) / (incident['incident_id'] + '.json')
        def send(*args, **kwargs):
            self.assertTrue(path.is_file())
            return dict(status='failed', error='simulated timeout')
        with mock.patch.dict(os.environ, {'SENTINEL_DRY_RUN': '0'}), mock.patch.object(mail, 'send_mail', side_effect=send):
            self.assertEqual(notify.send_mail_alert(incident, {})['status'], 'failed')
        self.assertTrue(path.is_file())

    def test_watchdog_retries_queue_even_while_disarmed(self):
        with mock.patch.object(watchdog, 'run_once', return_value={'action': 'reset'}), \
                mock.patch.object(notify, 'retry_undelivered', return_value=[]) as retry, \
                mock.patch.dict(os.environ, {'SENTINEL_DRY_RUN': '0'}):
            watchdog.main([])
        retry.assert_called_once()

    def test_success_has_durable_receipt_and_is_not_retried(self):
        incident = self.incident()
        with mock.patch.dict(os.environ, {'SENTINEL_DRY_RUN': '0'}), \
                mock.patch.object(mail, 'send_mail', return_value=dict(status='sent', message_id='<ok@example.com>')) as send:
            self.assertEqual(notify.send_mail_alert(incident, {})['status'], 'sent')
            notify.retry_undelivered({})
        self.assertEqual(send.call_count, 1)
        sent = sc.undelivered_dir(self.session) / 'sent' / (incident['incident_id'] + '.json')
        self.assertEqual(sc.read_json(sent)['delivery_status'], 'sent')
        self.assertEqual(sc.read_json(sent)['message_id'], '<ok@example.com>')

    def test_core_and_watchdog_cannot_deliver_same_item_concurrently(self):
        incident = self.incident()
        path = notify.queue_mail_alert(incident, {})
        with notify._delivery_guard(path) as acquired:
            self.assertTrue(acquired)
            with mock.patch.dict(os.environ, {'SENTINEL_DRY_RUN': '0'}), \
                    mock.patch.object(mail, 'send_mail') as send:
                self.assertEqual(notify.retry_undelivered({}), [])
                send.assert_not_called()

    def test_failed_delivery_is_retained_and_backed_off(self):
        path = notify.queue_mail_alert(self.incident(), {})
        with mock.patch.dict(os.environ, {'SENTINEL_DRY_RUN': '0'}), \
                mock.patch.object(mail, 'send_mail', return_value=dict(status='failed', error='timeout')) as send:
            notify.retry_undelivered({})
            notify.retry_undelivered({})
        self.assertEqual(send.call_count, 1)
        rec = sc.read_json(path)
        self.assertEqual(rec['attempts'], 1)
        self.assertEqual(rec['last_error'], 'timeout')

    def test_receipt_written_before_interruption_prevents_duplicate(self):
        path = notify.queue_mail_alert(self.incident(), {})
        rec = sc.read_json(path)
        rec.update(delivery_status='sent', message_id='<accepted@example.com>')
        sc.write_json_atomic(path, rec)
        with mock.patch.dict(os.environ, {'SENTINEL_DRY_RUN': '0'}), mock.patch.object(mail, 'send_mail') as send:
            notify.retry_undelivered({})
            send.assert_not_called()
        self.assertTrue((path.parent / 'sent' / path.name).exists())

    def test_missing_photo_does_not_silently_send_without_attachment(self):
        path = notify.queue_mail_alert(self.incident(), {}, attachments=[self.tmp / 'missing.jpg'])
        with mock.patch.dict(os.environ, {'SENTINEL_DRY_RUN':'0'}), mock.patch.object(mail,'send_mail',return_value={'status':'sent'}) as send:
            res = notify.retry_undelivered({})
            send.assert_called_once()
            self.assertIn("附件不可用",send.call_args.args[1])
            self.assertIsNone(send.call_args.kwargs["attachments"])
        self.assertEqual(res[0]["status"],"sent")
        self.assertFalse(path.exists())

    def test_immediate_lock_email_describes_remote_wait_accurately(self):
        body = notify.alert_body(self.incident(), dict(lock_on_alarm=True, lock_enabled=True))
        self.assertIn('尚未确认 Windows 锁屏结果', body)
        self.assertNotIn('所有待处理事件', body)
        self.assertNotIn('已请求锁屏', body)
        self.assertNotIn('未应答 → 自动锁屏', body)

    def test_completed_camera_photo_is_recoverable_after_worker_restart(self):
        import time
        from PIL import Image
        import sentinel_capture as capture
        state = self.tmp / 'camera-state'
        state.mkdir()
        image = state / 'capture-test.jpg'
        Image.new('RGB', (8, 8)).save(image)
        with mock.patch.dict(os.environ, {'SENTINEL_DRY_RUN': '0'}):
            result = capture.collect_webcam(self.session, dict(ok=True, state=str(state),
                                                              started_at=time.time() - 20, timeout=8))
        self.assertTrue(result['ok'])
        self.assertTrue(Path(result['path']).is_file())
