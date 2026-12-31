"""Offline regression coverage for single-dispatch alerts and scoped mail replies."""
import time
import os
from datetime import timedelta
from unittest.mock import patch,Mock
from email.message import EmailMessage
from email import policy
from test_sentinel import Base,ak,sc,mail,core,notify
import sentinel_authorization as auth
import sentinel_mail_copy as copytext
import sentinel_shutdown as sd
import sentinel_delivery as delivery

ADDR='test@example.invalid'
PIN='00456789'
class MailWorkflow(Base):
    def setUp(self):
        super().setUp()
        a=self.a=self.make_agent()
        a.config.update(T1_seconds=30,T2_seconds=30,alert_repeat_seconds=10,lock_on_alarm=True,
                        lock_enabled=True,shutdown_enabled=True,shutdown_grace_seconds=30,shutdown_strict=False,reply_code=PIN)
        mail.save_mail_config(dict(account=ADDR,recipient=ADDR,enabled=True,ack_allowed_from=[ADDR]))
        sc.write_json_atomic(sc.CONFIG_PATH,{'reply_code':PIN})
        self.ia={'incident_id':'INC-PROBE','rule_id':'R1','severity':'S2','token':'T-TEST',
                 'created_at':sc.iso(),'state':'LOCKED','lock_reason':'lock_on_alarm',
                 'mail_confirmed':sc.iso(),'session':a.session,'answers':[]}
        self.t=self.ia['ticket']=auth.ticket('A',a.session,time.time()+600,'T-TEST')
        self.a.incidents['T-TEST']=self.ia
        self.a.state['locked']=True
        self.a.save_incidents()
        self.a.save_state()
        self.b=auth.ticket('B',a.session,time.time()+30)
        self.t.update(direct_only=True)
        self.b.update(direct_only=True,min_reply_window=15)
        for tick,mid in ((self.t,'<original@example.invalid>'),(self.b,'<warn@example.invalid>')):
            auth.remember(tick,'default',mid,delivered=True)
    def message(self,body=PIN,parent='<original@example.invalid>',role='human'):
        m=EmailMessage()
        m['From']=ADDR
        m['Message-ID']='<reply@example.invalid>' if role=='human' else '<rewritten@example.invalid>'
        if parent:m['In-Reply-To']=parent
        if role!='human':
            m['X-Sentinel-Incident']=self.t['ref']
            m['X-Sentinel-Request']=self.t['nonce']
            m['Auto-Submitted']='auto-generated'
        m.set_content(body)
        return m
    def scan(self,items,low=0,ts=None,version='v'):
        self.requests=[]
        def uid(cmd,*args):
            if cmd=='search':
                start=int(args[-1].split(':')[0])
                return 'OK',[' '.join(str(i) for i in sorted(items) if i>=start).encode()]
            self.requests.append((args[0],args[1]))
            m=items[int(args[0])]
            s=m.as_bytes(policy=policy.SMTP)
            if 'HEADER' in args[1]:s=s.split(b'\r\n\r\n')[0]+b'\r\n\r\n'
            return 'OK',[(b'',s)]
        with patch.object(ak,'_imap_login',return_value=(Mock(uid=uid),'v')):
            return ak._scan_mail_one(self.a.config,[self.t,self.b] if ts is None else ts,low,version)
    def test01_locked_ticket_expires_unconfirmed(self):
        self.ia['created_at']=sc.iso(sc.now()-timedelta(seconds=601))
        self.t['deadline']=time.time()-1
        self.a.timeout_pass()
        self.assertEqual(self.ia['state'],'UNCONFIRMED')
        self.assertTrue(self.a._closed(self.ia))
        self.assertNotIn(self.t,self.a._tickets([self.ia]))
        result=self.scan({1:self.message()})
        self.assertEqual(result[0][self.t['token']][0]['verdict'],'expired')
        self.a._apply_scan([self.ia],result,PIN)
        self.assertEqual(self.ia['decision'],'unconfirmed')
    def test02_unlock_never_authorizes_denied_or_timed_out(self):
        for why,decision in [('timeout_no_allow','unconfirmed'),('any_face_denied','denied')]:
            self.ia.update(lock_reason=why,decision=decision)
            self.a._resolve_incidents('owner_unlocked')
            self.assertEqual(self.ia['decision'],decision)
            self.assertNotEqual(self.ia['state'],'ALLOWED')
    def test03_normal_reply_affects_A_only(self):
        self.a._ticket=self.b;self.a._pending_shutdown_at=self.b['deadline']
        self.a.save_state()
        result=self.scan({1:self.message(PIN+'\n\n> quoted')})
        with patch.object(self.a,'_notify_custom_async') as report:
            self.a._apply_scan([self.ia],result,PIN)
            self.assertEqual(report.call_count,1)
        self.assertEqual(self.ia['state'],'ALLOWED')
        self.assertEqual(self.a._ticket,self.b)
        self.assertTrue(self.a.state['locked'] and self.a.state['armed'])
    def test04_B_cancel_leaves_A_pending_and_desktop_locked(self):
        self.a._ticket=self.b;self.a._pending_shutdown_at=self.b['deadline']
        self.a.save_state()
        result=self.scan({1:self.message(parent='<warn@example.invalid>')})
        with patch.object(self.a,'_notify_custom_async') as report:
            self.a._apply_scan([self.ia],result,PIN)
            self.a._apply_scan([self.ia],result,PIN)
            self.assertEqual(report.call_count,1)
        self.assertEqual(self.ia['state'],'LOCKED')
        self.assertFalse(self.a._pending_shutdown_at)
        self.assertTrue(self.a.state['locked'] and self.a.state['armed'])
    def test05_same_batch_rewrite_maps(self):
        out,uid,*_=self.scan({1:self.message(parent='<rewritten@example.invalid>'),2:self.message('notice',None,'system')})
        self.assertEqual(out['T-TEST'][0]['verdict'],'allow')
    def test06_reply_before_original_is_revisited_with_no_pin_on_disk(self):
        items={1:self.message(parent='<rewritten@example.invalid>')}
        out,uid,valid,note=self.scan(items)
        self.assertFalse(out)
        self.assertEqual(uid,1)
        self.assertIn('awaiting_parent',note)
        self.assertFalse(sd.complete(note))
        path=next((sc.SENTINEL_DIR/'mail-routes').glob('wait-*.json'))
        for value in (PIN,ADDR,'rewritten@'):
            self.assertNotIn(value,path.read_text(encoding='utf-8'))
        items[2]=self.message('notice',None,'system')
        out,uid,*_=self.scan(items,uid)
        self.assertEqual(uid,2)
        self.assertEqual(out['T-TEST'][0]['verdict'],'allow')
        self.assertFalse(path.exists())
    def test07_smtp_receipt_arrives_after_reply(self):
        new=auth.ticket('A',self.a.session,time.time()+60)
        items={7:self.message()}
        out,uid,valid,note=self.scan(items,ts=[new])
        self.assertFalse(out)
        self.assertFalse(sd.complete(note))
        auth.remember(new,'default','<original@example.invalid>',delivered=True)
        out,uid,*_=self.scan(items,uid,ts=[new])
        self.assertEqual(uid,7)
        self.assertEqual(out[new['token']][0]['verdict'],'allow')
    def test08_freeze_blocks_daily_ready_gate(self):
        attempts={}
        answer={'received':time.time(),'face':'mail','verdict':'invalid','ref':self.b['ref'],'account_id':'default'}
        for _ in range(5):v=auth.accept(self.b,answer,attempts)
        self.assertEqual(v,'frozen')
        self.assertEqual(auth.accept(self.b,dict(answer,verdict='allow'),attempts),'frozen')
        self.assertFalse(sd.mail_ready(self.b,self.a.config,True,failures=attempts))
    def test09_delayed_lock_shows_actual_deadline(self):
        with patch.object(self.a,'_notify_async'):
            inc=self.a.open_incident("R1","S2","test",immediate=False)
        t=inc["ticket"]
        self.assertEqual(t["deadline"]-sc.parse_iso(inc["created_at"]).timestamp(),30)
        sub,body=copytext.alert(inc,self.a.config)
        self.assertIn(copytext.deadline_text(t['deadline'])[11:],body)
        self.assertIn("请求锁屏",body)
        inc['created_at']=sc.iso(sc.now()-timedelta(seconds=32))
        with patch.object(self.a,'_lock') as lock:
            self.a.timeout_pass()
        lock.assert_called_once_with(inc,reason='timeout_no_allow')
        self.assertEqual(inc["decision"],"unconfirmed")
    def test10_duplicate_after_success_is_not_sent_twice(self):
        with patch.dict(os.environ,SENTINEL_DRY_RUN='0'),patch.object(mail,'send_mail',return_value=dict(status='sent',message_id='<id@example.invalid>')) as tx:
            notify.send_mail_alert(self.ia,self.a.config)
            notify.send_mail_alert(self.ia,self.a.config)
            self.assertEqual(tx.call_count,1)
        self.assertEqual(len(list((sc.undelivered_dir(self.a.session)/'sent').glob('*.json'))),1)
    def test11_active_retry_keeps_original_request(self):
        self.ia['ticket']=self.t=auth.ticket("A",self.a.session,time.time()+600,self.ia['token'])
        self.a.save_incidents()
        p=notify.queue_mail_alert(self.ia,self.a.config)
        with patch.dict(os.environ,SENTINEL_DRY_RUN='0'),patch.object(mail,'send_mail',side_effect=[dict(status='failed',error='timeout'),dict(status='sent',message_id='<receipt@example.invalid>')]) as tx:
            notify.send_mail_alert(self.ia,self.a.config)
            rec=sc.read_json(p)
            rec['next_attempt_at']=0
            sc.write_json_atomic(p,rec)
            notify.retry_undelivered(self.a.config)
            self.assertEqual(tx.call_count,2)
            self.assertNotIn('历史',tx.call_args.args[0])
            self.assertIn('直接回复本邮件',tx.call_args.args[1])
            self.assertEqual(tx.call_args.kwargs['extra_headers']['X-Sentinel-Request'],self.t['nonce'])
            self.assertGreater(self.t['deadline'],time.time())
    def test_smtp_receipt_before_local_archive_prevents_duplicate(self):
        path=notify.queue_mail_alert(self.ia,self.a.config)
        sc.write_json_atomic(path,dict(sc.read_json(path),attempts=1,next_attempt_at=0))
        with patch.dict(os.environ,SENTINEL_DRY_RUN='0'),patch.object(mail,'send_mail') as tx:
            res=notify.retry_undelivered(self.a.config)
        tx.assert_not_called()
        self.assertTrue(res[0]["already_sent"])
        self.assertEqual(sc.read_json(path.parent/'sent'/path.name)['message_id'],'<original@example.invalid>')

    def test12_single_exact_reference_and_reply_prefix(self):
        m=self.message(parent=None)
        m['Subject']='Re: '+self.t['ref']
        self.assertFalse(self.scan({1:m})[0])
        m['References']='<original@example.invalid>'
        self.assertEqual(self.scan({2:m})[0]['T-TEST'][0]['verdict'],'allow')
        m.replace_header('Subject','Fwd: '+self.t['ref'])
        self.assertFalse(self.scan({3:m})[0])
        m.replace_header('Subject','回复：哨兵')
        m.replace_header('References','<warn@example.invalid> <original@example.invalid>')
        self.assertFalse(self.scan({4:m})[0])
    def test13_chinese_signature_OK_unknown_nonquote_text_rejected(self):
        good=self.message(PIN+'\n发自我的手机')
        other=self.message(PIN+'\n额外文字')
        out,*_=self.scan({1:good,2:other})
        self.assertEqual([a['uid'] for a in out['T-TEST']],[1])
    def test14_protection_scan_classifies_initial_baseline_as_incomplete(self):
        r=self.scan({},None,ts=[],version='')
        self.assertEqual(r[-1],'baseline_established')
        self.assertFalse(sd.complete(r[-1]))
    def test15_late_B_is_not_ready(self):
        self.b['deadline']=time.time()+0.01
        self.assertFalse(sd.mail_ready(self.b,self.a.config,True))
        self.assertFalse(sd.mail_ready(self.b,dict(self.a.config,remote_cancel=False),True))
    def test16_lock_failure_is_part_of_first_alarm(self):
        self.a.state['locked']=False
        self.a.config['alert_repeat_seconds']=0
        with patch.object(core.lockmod,'do_lock',return_value={'locked':False}),patch.object(self.a,'_notify_custom_async') as custom,patch.object(self.a,'_notify_async') as first:
            self.a.open_incident('R1','S2','test')
            custom.assert_not_called()
            first.assert_called_once()
            self.assertIn('锁屏失败',copytext.alert(first.call_args.args[0],self.a.config)[0])
            self.assertEqual(first.call_args.args[0]['mail_lock'],'failed')
    def test17_rejected_unrelated_messages_and_internal_mail(self):
        wrong=self.message()
        wrong.replace_header('From','other@example.invalid')
        auto=self.message();auto['Auto-Submitted']='auto-replied'
        empty=self.message('> '+PIN)
        own=self.message('notice',None,'system')
        reply_table={1:wrong,2:auto,3:empty,4:own}
        out,uid,*_=self.scan(reply_table)
        self.assertFalse(out);self.assertEqual(uid,4)
    def test18_B_result_deadline_scanner_observation_not_sent_time(self):
        when=self.b['deadline']+6
        h=ak.parse_header(self.message(parent='<warn@example.invalid>').as_bytes(),1)
        _,a=auth.decide(h,PIN,[self.b],'default',PIN,now=when)
        self.assertEqual(a['verdict'],'expired')
    def test19_unlock_before_send_never_exposes_obsolete_reply(self):
        self.a._resolve_incidents('owner_unlocked')
        with patch.dict(os.environ,SENTINEL_DRY_RUN='0'),patch.object(mail,'send_mail',return_value={'status':'sent','message_id':'<id@example.invalid>'}) as tx:
            notify.send_mail_alert(self.ia,self.a.config)
            self.assertIn('本机已解锁，本次操作已确认',tx.call_args.args[1])
            self.assertNotIn('直接回复',tx.call_args.args[1])
            self.assertNotIn('X-Sentinel-Request',tx.call_args.kwargs['extra_headers'])
    def test_unlock_confirms_only_live_events_once_and_cancels_shutdown(self):
        from copy import deepcopy
        import sentinel_console as ui
        a=self.a
        a._ticket=self.b
        a._pending_shutdown_at=self.b['deadline']
        for key,state in [('second','OPEN'),('third','ESCALATED'),('late','LOCKED')]:
            other=deepcopy(self.ia)
            other.update(state=state,token=key,incident_id=key)
            if key=='late':
                other['ticket']['deadline']=time.time()-1
            a.incidents[key]=other
        a.events.push('session',event='unlock')
        with patch.object(a,'_notify_custom_async') as send:
            a.brain_once()
            send.assert_not_called()
        self.assertFalse(sc.load_state()['armed'])
        self.assertFalse(a._pending_shutdown_at)
        data=sc.read_json(sc.incidents_path(a.session))['incidents']
        for key in ['T-TEST','second','third']:
            self.assertEqual(data[key]['decision'],'allowed')
            self.assertEqual(data[key]['state'],'ALLOWED')
        self.assertEqual(data['late']['decision'],'unconfirmed')
        self.assertEqual(data['late']['settled_by']['why'],'timeout_no_allow')
        self.assertFalse(a._tickets(list(a.incidents.values())))
        import json
        events=[json.loads(s) for s in (sc.EVIDENCE_DIR/a.session/'events.jsonl').read_text('utf8').splitlines()]
        settled=[e for e in events if e['kind']=='settle' and e['verdict']=='allow']
        self.assertEqual(len(settled),3)
        self.assertIn('本机解锁',ui.translate_event(settled[0])['title'])
        self.assertIn('已确认',ui.translate_event(settled[0])['title'])

    def test_no_confirmation_from_disarm_or_probe_alone(self):
        for why in ('local_key','disarmed','owner_logged_in','owner_logged_in_after_reboot',
                    'max_arm_reached','unlock_not_detected'):
            self.ia.update(state='LOCKED',decision='pending')
            self.a._resolve_incidents(why)
            self.assertEqual(self.ia['decision'],'unconfirmed',why)

    def test_unlock_uses_original_timestamp_at_deadline(self):
        when=time.time()
        self.t['deadline']=when-1
        self.ia['created_at']=sc.iso(sc.now()-timedelta(seconds=30))
        self.a._resolve_incidents('owner_unlocked',unlocked_at=when-2)
        self.assertEqual(self.ia['decision'],'allowed')

    def test_another_session_and_remote_unlock_do_not_confirm(self):
        a=self.a
        a._wndproc(0,core.WM_WTSSESSION_CHANGE,core.WTS_SESSION_UNLOCK,43)
        self.assertFalse(a._unlock_signal)
        self.assertFalse(a.events.drain())
        a.events.push('session',event='unlock',local_console=False)
        a.brain_once()
        self.assertEqual(self.ia['decision'],'unconfirmed')

    def test_unlock_and_local_key_in_same_batch(self):
        self.a.events.push('session',event='unlock')
        self.a.events.push('local_disarm')
        with patch.object(self.a,'open_incident') as other:
            self.a.brain_once()
            other.assert_not_called()
        self.assertEqual(self.ia['decision'],'allowed')

    def test_missed_unlock_requires_matching_windows_evidence(self):
        a=self.a
        self.ia['created_at']=sc.iso(sc.now()-timedelta(seconds=60))
        a.state['last_lock']={'at':sc.iso(sc.now()-timedelta(seconds=45)), 'reason':'session_lock'}
        a.save_state()
        a._accept_feed([dict(id='4801',ts=sc.iso(sc.now()-timedelta(seconds=3)),sid='S-1-test',session_id=42)])
        with patch.object(core.kernel32,'WTSGetActiveConsoleSessionId',return_value=42), \
             patch.object(a,'_workstation_locked',return_value=False), \
             patch.object(sd,'session_status',return_value='unlocked'):
            a.brain_once()
            a.brain_once()
        self.assertEqual(self.ia['decision'],'allowed')

    def test_remote_decision_survives_unlock(self):
        self.a.settle(self.ia,ak.ALLOW,'mail','email_code')
        self.a._resolve_incidents('owner_unlocked')
        self.assertEqual(self.ia['settled_by']['face'],'mail')

    def test20_B_capture_bypass_default_A_timeout(self):
        self.assertEqual(self.a._mail_delay([self.ia]),5)
        self.a._pending_shutdown_at=self.b['deadline']
        self.assertEqual(self.a._mail_delay([self.ia]),2)
        self.assertEqual(auth.cutoff(self.b)-self.b['deadline'],5)

    def test_typo_then_valid_in_batch_only_returns_success(self):
        for kind, parent, phrase in [('A','<original@example.invalid>','本次操作已确认'),
                                     ('B','<warn@example.invalid>','本轮关机已取消')]:
            if kind=='B':
                self.a._ticket=self.b
                self.a._pending_shutdown_at=self.b['deadline']
                self.a.save_state()
            result=self.scan({1:self.message('87654321',parent),2:self.message(PIN,parent)})
            with patch.object(self.a,'_notify_custom_async') as report:
                self.a._apply_scan([self.ia],result,PIN)
                report.assert_called_once()
                self.assertIn(phrase,report.call_args.args[0])
                self.assertEqual(report.call_args.kwargs['parent'],parent)

    def test_transport_exit_cannot_undo_accepted_message(self):
        import smtplib
        from unittest.mock import MagicMock
        client=MagicMock()
        client.__exit__.side_effect=smtplib.SMTPResponseException(421,b'quit timeout')
        with patch.dict(os.environ,SENTINEL_DRY_RUN='0'),patch.object(mail,'_smtp_session',return_value=client), \
             patch.object(mail,'_missing_fields',return_value={'smtp':[]}),patch.object(mail,'load_secret',return_value={}):
            result=mail._send_one("test","test")
        self.assertEqual(result["status"],"sent")
        self.assertTrue(auth.message_id(result["message_id"]))
        client.__enter__.return_value.send_message.assert_called_once()

    def test_transport_failure_before_acceptance_must_retry(self):
        from unittest.mock import MagicMock
        client=MagicMock()
        client.__enter__.return_value.send_message.side_effect=TimeoutError('DATA timeout')
        with patch.dict(os.environ,SENTINEL_DRY_RUN='0'),patch.object(mail,'_smtp_session',return_value=client), \
             patch.object(mail,'_missing_fields',return_value={'smtp':[]}),patch.object(mail,'load_secret',return_value={}):
            result=mail._send_one("test","test")
        self.assertEqual(result["status"],"failed")
        self.assertFalse(result.get("permanent"))

    def test_untrusted_identifiers_do_not_reach_headers(self):
        for parent in ('<a@b> <c@d>','<a@b>\nCc: other@example.invalid','<非标准@b>', '<a b@c>'):
            self.assertNotIn('In-Reply-To',delivery.headers(None,parent=parent))

    def test_baseline_reset_even_when_empty_does_not_satisfy_final_scan(self):
        result=self.scan({},low=7,version='changed')
        self.assertFalse(sd.complete(result[-1]))
        self.assertEqual(result[1],0)

    def test_direct_only_never_activates_legacy_commands(self):
        for text in ('确认 '+self.t['ref']+' '+PIN,'锁屏','取消关机 '+self.b['ref']+' '+PIN):
            self.assertFalse(self.scan({1:self.message(text)})[0])
            self.assertFalse(self.scan({2:self.message(text,parent=None)})[0])

    def _due(self,margin):
        a=self.a
        sc.write_json_atomic(sc.CONFIG_PATH,dict(reply_code=PIN,shutdown_enabled=True,shutdown_strict=False,
                                                shutdown_grace_seconds=30,remote_cancel=True))
        a.state["config_hash"]=sc.config_hash()
        a._shutdown_gate=lambda: "locked"
        with patch.object(a,"_notify_custom_async"):
            a._shutdown("failed_logons=4", delay=30)
        t=a._ticket
        self.assertEqual(t["min_reply_window"],15)
        t["deadline"]=a._pending_shutdown_at=time.time()-.1
        auth.remember(t,'default','<real-warning@example.invalid>',delivered=True,accepted_at=t["deadline"]-margin)
        a.save_state()
        return t

    def test_too_late_warning_pauses_daily_shutdown(self):
        self._due(2)
        with patch.object(sd,"session_status",return_value="locked"),patch.object(core.lockmod,"shutdown_workstation") as system, \
             patch.object(self.a,"_notify_custom_async") as report:
            self.a._shutdown_tick()
            self.a._shutdown_tick()
            system.assert_not_called()
            report.assert_called_once()
            self.assertIn('关机已暂停',report.call_args.args[0])
        self.assertEqual(sc.load_state()["shutdown_outcome"]["status"],"paused")

    def test_no_reply_daily_shutdown_follows_policy_with_adequate_time(self):
        self._due(16)
        with patch.object(sd,"session_status",return_value="locked"), \
             patch.object(core.lockmod,"shutdown_workstation",return_value={"dry_run":True}) as system:
            self.a._shutdown_tick()
            self.a._shutdown_tick()
            system.assert_called_once()
        self.assertTrue(sc.load_state().get('shutdown_commit'))

    def test_locked_out_mail_must_pause_in_daily_mode(self):
        self._due(24)
        self.a.state["remote_failures"]={"default":[time.time()]*10}
        self.a.save_state()
        with patch.object(sd,"session_status",return_value="locked"),patch.object(core.lockmod,"shutdown_workstation") as system:
            self.a._shutdown_tick()
            system.assert_not_called()
        self.assertEqual(sc.load_state()["shutdown_outcome"]["status"],"paused")

    def test_older_automatic_unlock_does_not_impersonate_user_confirmation(self):
        import sentinel_console as ui
        legacy=ui.translate_event({"kind":"settle","verdict":"allow","why":"owner_unlocked"})
        closed=ui.translate_event({"kind":"settle","verdict":"unconfirmed","why":"timeout_no_allow"})
        allowed=ui.translate_event({"kind":"settle","verdict":"allow","face":"mail"})
        self.assertNotIn("确认是本人",legacy["title"])
        self.assertIn("自动关闭",legacy["title"])
        self.assertIn("未确认",closed["title"])
        self.assertIn("截止",closed["detail"])
        self.assertIn("允许",allowed["title"])

    def test_countdown_uses_the_same_deadline_as_the_mail(self):
        import sentinel_console as ui
        values=ui.snapshot()["incidents"]
        self.assertEqual(len(values),1)
        self.assertTrue(590 <= values[0]['seconds_left'] <= 600)
        self.ia.update(decision='unconfirmed',state='LOCKED', lock_reason='timeout_no_allow')
        self.a.save_incidents()
        self.assertFalse(ui.snapshot()["incidents"])

    def test_busy_camera_does_not_mix_two_events(self):
        import threading
        wait=threading.Event()
        p=self.tmp/"first-webcam.jpg"
        p.write_bytes(b"fixture")
        deliveries={}
        def camera(*args,**kwargs):
            wait.wait(3)
            return dict(ok=True,path=str(p))
        def send(inc,cfg,attachments=None):
            deliveries[inc["token"]]=(inc,attachments)
            return {"mail":{"status":"sent"}}
        self.a.config.update(capture_webcam=True)
        with patch.object(core.capture,"start_webcam",return_value=dict(ok=True)) as launch, \
             patch.object(core.capture,"collect_webcam",side_effect=camera), \
             patch.object(core.notify,"notify_incident",side_effect=send):
            first=self.a.open_incident("R1","S2","test",immediate=False)
            second=self.a.open_incident("R2","S2","test",immediate=False)
            wait.set()
            for thread in self.a._notification_threads:
                thread.join(3)
        launch.assert_called_once()
        self.assertFalse(self.a._camera_token)
        self.assertEqual(len(deliveries),2)
        self.assertEqual(deliveries[first["token"]][1],[p])
        self.assertIsNone(deliveries[second["token"]][1])
        self.assertEqual(second["mail_webcam"],"相机正忙")
        self.assertNotEqual(first["ticket"]["nonce"],second["ticket"]["nonce"])

    def test_stale_or_subsequent_camera_output_is_not_attached(self):
        from PIL import Image
        from datetime import datetime
        start=time.time()-45
        ctx=dict(ok=True,started_at=start,state=str(self.tmp),timeout=8,windowed=True)
        def write(timestamp):
            p=self.tmp/datetime.fromtimestamp(timestamp).strftime("capture-%Y%m%d-%H%M%S-%f.jpg")
            Image.new("RGB",(16,16)).save(p,"JPEG")
            os.utime(p,(start+1,start+1))
        with patch.dict(os.environ,SENTINEL_DRY_RUN='0'):
            write(start-4)
            write(start+11)
            self.assertFalse(core.capture.collect_webcam(self.a.session,ctx)["ok"])
            write(start+.5)
            self.assertTrue(core.capture.collect_webcam(self.a.session,ctx)["ok"])

    def test_camera_starts_before_screenshot_and_lock_never_waits_for_photo(self):
        order=[]
        self.a.config.update(capture_on_alarm=True,capture_webcam=True,lock_on_alarm=True)
        with patch.object(core.capture,'start_webcam',side_effect=lambda **k:order.append("camera") or {"ok":True}), \
             patch.object(core.capture,'capture_screen',side_effect=lambda *a,**k:order.append("screen") or {"ok":False}), \
             patch.object(self.a,'_lock',side_effect=lambda *a,**k:order.append("lock")), \
             patch.object(core.capture,'collect_webcam',side_effect=lambda *a,**k:order.append("collect") or {"ok":False}):
            self.a.open_incident("R1","S2","test")
            self.a._notification_threads[-1].join(2)
        self.assertEqual(order,["camera","screen","lock","collect"])

    def test_failed_helper_does_not_wait_on_missing_photo(self):
        from datetime import datetime
        start=time.time()
        out=self.tmp/datetime.fromtimestamp(start+.1).strftime("capture-%Y%m%d-%H%M%S-%f.jpg.json")
        sc.write_json_atomic(out,{"ok":False,"error":"unavailable"})
        os.utime(out,(start+.1,start+.1))
        ctx=dict(ok=True,started_at=start,state=str(self.tmp),timeout=2,windowed=True)
        with patch.dict(os.environ,SENTINEL_DRY_RUN='0'):
            res=core.capture.collect_webcam(self.a.session,ctx)
        self.assertEqual(res["reason"],"capture_failed")
        self.assertLess(time.time()-start,1)

    def test_late_final_scan_cannot_pass_the_daily_shutdown_check(self):
        self._due(20)
        self.assertTrue(sd.mail_ready(self.a._ticket,self.a.config,True))
        with patch.object(time,"time",return_value=self.a._ticket["deadline"]+6):
            self.assertFalse(sd.mail_ready(self.a._ticket,self.a.config,True))

    def test_duplicate_auto_reply_and_conflicting_headers_ignored(self):
        for name,value in (("X-Auto-Reply","yes"),("Subject","自动回复：哨兵"),("Resent-From",ADDR),
                           ("In-Reply-To","<warn@example.invalid>"),("References","<warn@example.invalid>")):
            m=self.message()
            m[name]=value
            self.assertFalse(self.scan({2:m})[0])

    def test_device_name_hides_paths_and_four_digit_sequences(self):
        for value in (PIN,"PC-"+PIN,ADDR,r"C:\Private","name@example.com","<file>"):
            self.assertFalse(copytext.device_name(value))
        self.assertEqual(copytext.device_name("  书房电脑 "),"书房电脑")
