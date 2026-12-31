"""Offline regressions for mobile alarm copy; use only synthetic events."""
from datetime import timedelta
from email import policy
from email.parser import BytesParser
from unittest.mock import patch

from test_sentinel import Base
import sentinel_ack as ack
import sentinel_common as sc
import sentinel_core as core
import sentinel_mail as mail
import sentinel_mail_copy as copytext
import sentinel_notify as notify
import sentinel_system_guard as guard


class MailCopyTests(Base):
    def item(self, **kw):
        return dict(dict(session=self.session, incident_id='INC-TEST', token='SENT-TEST',
                         created_at='2026-12-26T14:38:31.028+08:00', state='OPEN',
                         rule_id='R1', summary='黑屏警备期出现人机操作（left）'), **kw)

    def test_mobile_subject_and_mime(self):
        inc = self.item(ticket=core.auth.ticket('A',self.session,2000000000),state='LOCKED', lock_reason='lock_on_alarm', mail_pending='',
                        mail_confirmed='2026-12-26T14:38:31.947+08:00')
        paths = [self.tmp / n for n in ('20261226-143831-873-screen.jpg', '20261226-143834-156-webcam.jpg')]
        for p in paths:
            p.write_bytes(b'fixture')
        subject, body = copytext.alert(inc, {'reply_code': '82165347'}, paths)
        self.assertIn('已锁屏', subject)
        self.assertEqual(subject, '【哨兵】检测到鼠标点击，电脑已锁屏')
        for phrase in ('黑屏期间检测到鼠标左键点击','如果这是你允许的操作，请尽快确认','直接回复本邮件','只填数字口令',
                       '本机解锁','回复不会解锁电脑'):
            self.assertIn(phrase,body)
        self.assertLess(len(body),150)
        self.assertNotIn('异常处理',body)
        for word in ('left', '82165347', 'SENT-TEST', 'R1', 'S2', str(self.tmp)):
            self.assertNotIn(word, subject + body)
        msg = mail._build_message(dict(account='a@example.com', recipient='b@example.com'), subject, body, paths, {'X-Sentinel-Kind':'request'})
        read = BytesParser(policy=policy.default).parsebytes(msg.as_bytes(policy=policy.SMTP))
        self.assertEqual(read['Subject'], subject)
        self.assertEqual([p.get_filename() for p in read.iter_attachments()], ['屏幕截图.jpg','现场照片.jpg'])
        for kind in ('plain','html'):
            text=read.get_body((kind,)).get_content()
            self.assertIn('直接回复本邮件',text)
            self.assertNotIn('82165347',text)
            self.assertNotIn('http',text)
        self.assertIsNone(ack._verdict_from_text(ack._message_text(read), '82165347'))

    def test_inputs(self):
        for key, label in [('right', '右键'), ('middle', '中键'), ('x1', '侧键 1'), ('x2', '侧键 2'),
                           ('horizontal', '横向滚动'), ('vertical', '纵向滚动'), ('keyboard', '键盘输入')]:
            with self.subTest(key=key):
                title, detail = copytext.describe("R1", "", {"device": key, "fg": "private-file.exe"})
                self.assertIn(label, title)
                self.assertNotIn("private-file", detail)

    def test_system_confirmation_only_after_wts(self):
        agent = self.make_agent()
        inc = self.item(created_at=sc.iso())
        agent.incidents = {inc['token']: inc}
        with patch.object(core.lockmod, 'do_lock', return_value={'locked':True}):
            agent._lock(inc, 'lock_on_alarm')
        self.assertIn('已请求锁屏', notify.alert_subject(inc))
        agent.events.push('session', event='lock', ts=sc.iso(sc.now() - timedelta(seconds=30)))
        agent.brain_once()
        self.assertNotIn('已锁屏', notify.alert_subject(inc))
        agent.events.push('session', event='lock')
        agent.brain_once()
        self.assertIn('已锁屏', notify.alert_subject(inc))
        agent.events.push('session', event='unlock')
        agent.brain_once()
        title, body = copytext.alert(inc, {})
        self.assertIn('事件已结束', title)
        self.assertIn('本次操作已确认', body)
        self.assertIn('已解锁', body)
        self.assertNotIn('填写数字口令', body)

    def test_action_matches_lock_and_reply_availability(self):
        cfg={'reply_code':'824037','lock_enabled':True,'T2_seconds':30}
        item=self.item(ticket=core.auth.ticket('A',self.session,2000000000))
        body=copytext.alert(item,cfg)[1]
        self.assertIn('请求锁屏',body)
        self.assertIn('直接回复本邮件',body)
        self.assertNotIn('本机解锁',body)
        item.update(state='LOCKED',lock_reason='lock_on_alarm',mail_confirmed=sc.iso())
        body=copytext.alert(item,dict(cfg,remote_confirm=False))[1]
        self.assertIn('本机解锁',body)
        self.assertNotIn('直接回复',body)
        self.assertNotIn('请求锁屏',body)
        item['mail_pending']='pending'
        body=copytext.alert(item,cfg)[1]
        self.assertIn('关机预警',body)
        self.assertIn('不能取消关机',body)
        item['ticket']['deadline']=1
        body=copytext.alert(item,cfg)[1]
        self.assertNotIn('直接回复',body)
        self.assertNotIn('尽快确认',body)
        self.assertIn('已过期',body)

    def test_outcome_text_and_failed_reply(self):
        for state,decision,phrase in [('UNCONFIRMED','unconfirmed','未确认'),('DENIED','denied','拒绝'),
                                     ('ALLOWED','allowed','已确认')]:
            for old in (False,True):
                text=copytext.alert(self.item(state=state,decision=decision),{},history=old)[1]
                self.assertIn(phrase,text)
                self.assertNotIn('直接回复',text)
                self.assertNotIn('按异常',text)
        for reason in ('expired','invalid','frozen'):
            _,text=copytext.unsuccessful({'ref':'A123','deadline':2000000000},reason)
            self.assertNotIn('按异常',text)
            self.assertEqual('重新回复' in text,reason=='invalid')

    def test_lock_outcomes(self):
        for action, phrase in [('failed', '锁屏失败'), ('disabled', '锁屏已关闭'), ('skipped', '未执行锁屏')]:
            self.assertIn(phrase, copytext.alert(self.item(mail_lock=action), {})[0])

    def test_camera_failure_and_disabled_screen(self):
        agent = self.make_agent()
        agent.config.update(capture_webcam=True, capture_on_alarm=False, lock_on_alarm=False, alert_repeat_seconds=0)
        with patch.object(core.capture, 'start_webcam', return_value={'ok': True}), \
                patch.object(core.capture, 'collect_webcam', return_value={'ok': False, 'reason': 'timeout'}):
            inc = agent.open_incident('R1', 'S2', '黑屏警备期出现人机操作（keyboard）')
            self.assertTrue(self.wait_for(lambda: inc.get("notified")))
        body = notify.alert_body(inc, agent.config)
        self.assertIn('未附现场照片（抓拍超时）', body)
        self.assertNotIn('截图', body)
        self.assertNotIn('随信附上', body)

    def test_retry_uses_settlement_and_keeps_delivery_headers(self):
        inc = self.item()
        p = notify.queue_mail_alert(inc, {})
        inc.update(state='ALLOWED', settled_by={'face':'local', 'why':'windows_unlock'})
        sc.write_json_atomic(sc.incidents_path(self.session), {'incidents':{inc['token']:inc}})
        with patch.object(notify, 'send_plain_mail', return_value={'status':'sent'}) as send:
            notify.retry_undelivered({}, sender=send)
        subject, body = send.call_args.args[:2]
        self.assertIn('历史记录', subject)
        self.assertIn('本次操作已确认', body)
        self.assertIn('2026-12-26 14:38:31', body)
        self.assertNotIn('填写数字口令', body)
        self.assertEqual(send.call_args.kwargs['extra_headers']['X-Sentinel-Resend'], '1')
        self.assertEqual(sc.read_json(p.parent/'sent'/p.name)['subject'], subject)

    def test_legacy_queue_does_not_repeat_old_instructions(self):
        p = sc.undelivered_dir(self.session) / 'INC-OLD.json'
        sc.write_json_atomic(p, {'ts':sc.iso(), 'body':'回复你的数字口令 = 是我'})
        with patch.object(notify, 'send_plain_mail', return_value={'status':'sent'}) as send:
            notify.retry_undelivered({}, sender=send)
        self.assertIn('请勿回复', send.call_args.args[1])
        self.assertNotIn('是我', send.call_args.args[1])

    def test_guard_uses_original_deadline(self):
        when = sc.parse_iso('2026-12-27T00:00:03+08:00').timestamp()
        with patch.object(notify, 'send_plain_mail', return_value={}) as send:
            guard.send_alert({'_mail_deadline':when, 'shutdown_failed_window_seconds':125}, 6, 30)
        title, body = send.call_args.args[:2]
        self.assertIn('00:00:03', title)
        self.assertIn('125 秒内累计登录失败 6 次', body)
        self.assertNotIn('输错密码', body)
        self.assertIn('登录 Windows', body)
        self.assertIn('2026-12-27', body)

    def test_shutdown_wording_uses_real_trigger_and_deadline(self):
        agent = self.make_agent()
        agent.state['locked'] = True
        agent.config['shutdown_enabled'] = True
        with patch.object(agent, '_notify_custom_async') as send:
            agent._shutdown('failed_logons=4', delay=90)
            subject, body = send.call_args.args
            self.assertIn('关机', subject)
            self.assertIn('登录失败 4 次', body)
            self.assertIn(copytext.deadline_text(agent._pending_shutdown_at)[11:], body)
            self.assertNotIn('email_shutdown', body)
            self.assertIsNone(ack._verdict_from_text(body, '59231478'))
            agent._cancel_pending_shutdown('email_code', notify=True)
            self.assertIn('本轮关机已取消', send.call_args.args[0])
            self.assertTrue(agent.state['locked'])

    def test_other_risks(self):
        self.assertIn('远程交互式登录', copytext.describe('R4', '', {'logon_type':'10'})[0])
        self.assertIn('配置', copytext.describe('R6', '哨兵配置在武装期被改动')[0])
        self.assertIn('85 秒', copytext.describe('R6', '心跳中断 85 秒')[1])
        self.assertIn('移动硬盘', copytext.describe('R2', '设备：移动硬盘')[1])
        self.assertNotIn('VID_', copytext.describe('R3', r'设备：\\?\HID#VID_1234')[1])
