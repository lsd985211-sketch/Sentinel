"""Offline integration tests. No real mailbox, audio, lock or shutdown."""
import threading
import time
from unittest.mock import patch, Mock
from email.message import EmailMessage
from test_sentinel import Base, ak, core, sc, mail
import sentinel_authorization as auth
import sentinel_shutdown as sd

PIN = "00456789"
ADDR = "test@example.invalid"


class RemoteTests(Base):
    def setup_request(self):
        a = self.make_agent()
        inc = a.open_incident("R1","S2","test",immediate=False)
        return a, self.bind_reply(a,inc)

    def test_silent_alarm_keeps_evidence_lock_and_notification(self):
        a = self.make_agent()
        a.config.update(lock_on_alarm=True,capture_on_alarm=True)
        with patch.object(core.beepmod,"alarm") as sound, patch.object(a,"_lock") as lock, \
             patch.object(core.capture,"capture_screen",return_value={"ok":False}) as screen, \
             patch.object(a,"_notify_async") as notify:
            for immediate in (True,False):
                a.state["immediate_arm"]=immediate
                a.config["alarm_beep_enabled"]=False
                a.open_incident("R1","S2","test")
            sound.assert_not_called()
            self.assertEqual((lock.call_count,screen.call_count,notify.call_count),(2,2,2))
            a.config["alarm_beep_enabled"]=True
            a.open_incident("R1","S2","test")
            sound.assert_called_once()

    def test_slow_camera_does_not_hold_first_mail(self):
        a = self.make_agent()
        a.config.update(capture_webcam=True, mail_photo_wait_seconds=.06)
        photo = sc.SENTINEL_DIR/"webcam.jpg"
        photo.write_bytes(b"test")
        gate = threading.Event()
        def collect(*args,**kwargs):
            gate.wait(6)
            return {"ok":True,"path":str(photo)}
        delivered = []
        def send(view,cfg,attachments):
            delivered.append((view,attachments))
            gate.set()
            return {"mail":{"status":"sent"}}
        with patch.object(core.capture,"start_webcam",return_value={"ok":True}), \
                patch.object(core.capture,"collect_webcam",collect),patch.object(core.notify,"notify_incident",send):
            inc = a.open_incident("R1","S2","test",immediate=False)
            a._notification_threads[-1].join(3)
            gate.set()
        self.assertFalse(a._notification_threads[-1].is_alive())
        self.assertEqual(len(delivered),1)
        self.assertIsNone(delivered[0][1])
        self.assertEqual(delivered[0][0]["mail_webcam"],"未能及时附上")
        self.assertEqual(delivered[0][0]["ticket"]["ref"], inc["ticket"]["ref"])
        self.assertEqual(inc["captures"],[str(photo)])

    def test_camera_finishing_after_two_seconds_is_bundled(self):
        a = self.make_agent()
        a.config.update(capture_webcam=True,capture_on_alarm=True)
        files=[sc.SENTINEL_DIR/(kind+".jpg") for kind in ("screen","webcam")]
        for p in files:
            p.write_bytes(b"fixture")
        def collect(*args,**kwargs):
            time.sleep(.12)
            return {"ok":True,"path":str(files[1])}
        with patch.object(core.capture,"start_webcam",return_value={"ok":True, "started_at":time.time()-2.48}), \
             patch.object(core.capture,"capture_screen",return_value={"ok":True,"path":str(files[0])}), \
             patch.object(core.capture,"collect_webcam",collect),patch.object(core.notify,"notify_incident",return_value={}) as send:
            inc = a.open_incident("R1","S2","test",immediate=False)
            a._notification_threads[-1].join(3)
        send.assert_called_once()
        self.assertEqual(send.call_args.kwargs["attachments"],files)
        self.assertEqual(inc["captures"],[str(p) for p in files])

    def test_new_pin_protection(self):
        self.assertTrue(auth.usable("8062"))
        # 公开版不预置通用口令：用户设置前远程应答保持关闭。
        self.assertEqual(sc.load_config()["reply_code"],"")
        self.assertFalse(auth.usable(sc.load_config()["reply_code"]))
        self.assertFalse(auth.usable("１２３４"))
        raw = {"reply_code":PIN}
        auth.store_pin(raw,PIN)
        self.assertNotIn("reply_code",raw)
        self.assertEqual(auth.decode(raw.copy())["reply_code"],PIN)
        self.assertFalse(auth.decode(dict(raw,reply_protected="bad"))["reply_code"])

    def test_scope_and_single_use(self):
        a,t = self.setup_request()
        other = auth.ticket("B",a.session,time.time()+20)
        auth.remember(other,"default","<b@x>",delivered=True)
        def decide(body,parent=""):
            return auth.decide(dict(uid=1,in_reply_to=parent),body,[t,other],"default",PIN)
        self.assertIsNone(decide(PIN))
        self.assertIsNone(decide(PIN,"<old@x>"))
        self.assertIsNone(decide(f"确认 {other['ref']} {PIN}"))
        self.assertIsNone(decide(f"取消关机 {other['ref']} {PIN}","<orig@x>"))
        self.assertIsNone(decide("锁屏","<b@x>"))
        token,ans=decide(PIN,"<orig@x>")
        self.assertEqual(token,t["token"])
        self.assertEqual(auth.accept(other,ans,{}),"unbound")
        self.assertEqual(auth.accept(t,ans,{}),"allow")
        self.assertEqual(auth.accept(t,ans,{}),"duplicate")
        self.assertEqual(decide(f"取消关机 {other['ref']} {PIN}")[0],other["token"])

    def test_frozen_and_changed_recipient(self):
        a,t=self.setup_request()
        ans=self._mail_answers[t["token"]][0]
        attempts={}
        for i in range(5):
            self.assertEqual(auth.accept(t,dict(ans,verdict="invalid"),attempts),"invalid" if i<4 else "frozen")
        self.assertEqual(auth.accept(t,ans,attempts),"frozen")
        with patch.object(auth,"targets",return_value={"default":"changed"}):
            self.assertEqual(auth.accept(t,ans,{}),"changed")

    def test_daily_policy(self):
        a,t=self.setup_request()
        cfg=dict(a.config,shutdown_strict=False,remote_cancel=True)
        self.assertTrue(sd.mail_ready(t,cfg,True))
        self.assertFalse(sd.mail_ready(t,cfg,False))
        self.assertFalse(sd.mail_ready(t,dict(cfg,reply_code=""),True))
        self.assertTrue(sd.mail_ready(t,dict(cfg,shutdown_strict=True),False))
        self.assertFalse(sd.belongs(a.state,dict(id=4801,sid="S-1-test",session_id=7)))
        self.assertFalse(sd.belongs(a.state,dict(id=4624,sid="S-1-test",session_id=42)))

    def test_last_scan_deadline(self):
        a,t=self.setup_request()
        t=auth.ticket("B",a.session,time.time())
        auth.remember(t,"default","<last@x>",delivered=True)
        for delta,expected in [(6,"expired"),(1,"allow")]:
            _,ans=auth.decide(dict(uid=1,in_reply_to="<last@x>"),PIN,[t],"default",PIN,t["deadline"]+delta)
            self.assertEqual(auth.accept(t,ans,{}),expected)

    def test_ignore_quotes_and_conflicting_bodies(self):
        msg=EmailMessage()
        msg.set_content("<blockquote>"+PIN+"</blockquote>",subtype="html")
        self.assertFalse(auth.body(msg))
        msg=EmailMessage()
        msg.set_content("hello")
        msg.add_attachment(PIN,filename="pin.txt")
        self.assertNotIn(PIN,auth.body(msg))
        msg=EmailMessage()
        msg.set_content(PIN)
        msg.add_alternative("<b>0000</b>",subtype="html")
        self.assertFalse(auth.body(msg))

    def test_qq_rewrite_and_generation_reset(self):
        a,t=self.setup_request()
        sent=EmailMessage()
        sent["From"]=ADDR
        sent["Message-ID"]="<rewritten@x>"
        sent["X-Sentinel-Request"]=t["nonce"]
        sent["X-Sentinel-Incident"]=t["ref"]
        sent.set_content("alert")
        reply=EmailMessage()
        reply["From"]=ADDR
        reply["In-Reply-To"]="<rewritten@x>"
        reply.set_content(PIN+"\n> ignored")
        def uid(cmd,*args):
            if cmd=="search":
                return "OK",[b"1 2"]
            return "OK",[(b"",[sent,reply][int(args[0])-1].as_bytes())]
        cli=Mock()
        cli.uid.side_effect=uid
        with patch.object(ak,"_imap_login",return_value=(cli,"new")):
            out,pos,valid,note=ak._scan_mail_one(a.config,[t],377,"old")
        self.assertEqual((pos,valid),(2,"new"))
        self.assertFalse(sd.complete(note))
        self.assertEqual(out[t["token"]][0]["verdict"],"allow")

    def test_search_failure_and_backlog(self):
        a,t=self.setup_request()
        cli=Mock()
        with patch.object(ak,"_imap_login",return_value=(cli,"v")):
            cli.uid.return_value=("NO",[])
            out,pos,_,note=ak._scan_mail_one(a.config,[t],3,"v")
            self.assertEqual(pos,3)
            self.assertFalse(sd.complete(note))
            cli.uid.side_effect=lambda cmd,*args: ("OK",[" ".join(str(i) for i in range(1,60)).encode()]) if cmd=="search" else ("OK",[(b"",b"From: ignored@example.invalid\r\n\r\n")])
            out,pos,_,note=ak._scan_mail_one(a.config,[t],3,"v")
            self.assertEqual((pos,note),(53,"backlog"))
