"""Headless regression tests. Only synthetic data, temporary paths and mocked side effects."""
import os, sys, unittest, json, tempfile
from pathlib import Path
from unittest.mock import Mock, patch
from types import SimpleNamespace
import queue
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
_tmp = tempfile.TemporaryDirectory()
os.environ.update(SENTINEL_HOME=_tmp.name, SENTINEL_PROGRAMDATA=_tmp.name, SENTINEL_DRY_RUN='1')
import sentinel_console as c
import sentinel_mail as mail
from sentinel_history import HistoryReader
import sentinel_system_guard as guard

class Values:
    def __init__(self,value=''): self.value=value
    def get(self):return self.value
    def set(self,value):self.value=value

class Quality(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir=Path(tmp.name)
        redirect=patch.object(c.sc,'SENTINEL_DIR',self.dir)
        redirect.start();self.addCleanup(redirect.stop)
        self.file=self.dir/'A'/'events.jsonl'
        self.file.parent.mkdir()
        self.reader=HistoryReader(self.dir)
    def write(self,data):
        with self.file.open('ab') as f:f.write(data)
    def test_append_cost(self):
        self.write(b'{"kind":"hello"}\n'*8102)
        first=self.reader.page('A')
        with patch.object(json.JSONDecoder,'decode',wraps=json.JSONDecoder().decode) as loads:
            self.write(b'{"kind":"world"}\n')
            second=self.reader.page('A')
            self.assertEqual(loads.call_count,1)
        self.assertEqual(len(first['groups'][0]['records']),8102)
        self.assertEqual(len(second['groups'][0]['records']),8103)
    def test_partial_utf8(self):
        row='{"kind":"测试"}\n'.encode()
        self.write(row[:11])
        self.assertEqual(self.reader.page('A')['invalid_lines'],1)
        self.write(row[11:])
        page=self.reader.page('A')
        self.assertEqual(page['invalid_lines'],0)
        self.assertEqual(page['groups'][0]['records'][0]['kind'],'测试')
    def test_replacement(self):
        self.write(b'{"id":3}\n')
        self.reader.page('A')
        new=self.file.with_suffix('.new')
        new.write_bytes(b'{"id":4}\n{"id":5}\n')
        new.replace(self.file)
        self.assertEqual(self.reader.page('A')['groups'][0]['records'],[{'id':4},{'id':5}])
    def test_last_line_no_newline(self):
        self.write(b'{"id":1}')
        self.assertEqual(len(self.reader.page('A')['groups'][0]['records']),1)
        self.write(b'\n{"id":2}')
        self.assertEqual(len(self.reader.page('A')['groups'][0]['records']),2)
    def test_remove_then_recreate(self):
        self.write(b'{"id":1}\n')
        self.reader.page('A')
        version=self.reader.revision
        self.file.unlink()
        self.assertEqual(self.reader.page('A')['groups'][0]['records'],[])
        self.assertGreater(self.reader.revision, version)
    def test_all_pages(self):
        v=object.__new__(c.Console)
        v._page_info,v._older,v._newer=Mock(),Mock(),Mock()
        v._first,v._last=Mock(),Mock()
        data=list(range(8105))
        out=[]
        for i in range((len(data)+49)//50):
            v._event_page=i
            out.extend(v._event_window(data))
        self.assertEqual(out,data)
        v._event_page=40
        self.assertEqual(v._event_window([]),[])
        self.assertEqual(v._event_page,0)
    def test_slow_panel_has_base_result(self):
        v=object.__new__(c.Console)
        v._closed=v._refreshing=False;v._pending=set()
        v.show_all_var=Values(False);v._history_limits={'events':1};v._history_revisions={'events':1}
        v._snapshot_number=0;v._identity_devices=[];v._connected=[];v._identity_at=0;v._results=queue.Queue()
        v._history_reader=self.reader;v._timeline_cache=(None,[]);v._mail_revision=0
        def device():
            self.assertEqual(v._results.get_nowait()[0],"base")
            return []
        with patch.object(c,'snapshot',return_value={'session':'A'}),patch.object(c.inventory,'connected_devices',side_effect=device),patch.object(c.sc,'read_json',return_value={}),patch.object(c,'history_timeline',side_effect=ValueError('fixture')):
            v._request_refresh(events=True)
            name,info=v._results.get(timeout=3)
        self.assertEqual(name,'refresh')
        self.assertEqual(info['panel_error'],'ValueError')
    def test_guard_retry(self):
        state={'_dirty':True}
        with patch.object(guard,'DATA_DIR',self.dir),patch.object(guard,'GUARD_STATE',self.dir/'guard.json'):
            with patch.object(guard.sc,'write_json_atomic',side_effect=OSError('test')):
                self.assertFalse(guard.save_guard_state(state))
                self.assertTrue(state['_dirty'])
            self.assertTrue(guard.save_guard_state(state))
            self.assertFalse(state['_dirty'])
            self.assertFalse(json.loads((self.dir/'guard.json').read_text())['_dirty'])
    def test_message(self):
        s=dict(lock_enabled=False,grace_seconds=65,shutdown_enabled=True,capture_on_alarm=True,alarm_beep_enabled=False)
        msg=c.arm_confirmation(s)
        self.assertIn("65 秒",msg);self.assertIn("未取消可能关机",msg)
        self.assertNotIn("隔离演练",msg)
        self.assertIn("立即进入警戒",c.arm_confirmation(dict(s,grace_seconds=0)))
        self.assertEqual(c.fmt_countdown(90),"1:30")
    def test_addresses(self):
        for bad in ('@','a@','@@','a@b..test','a @b.test','a@-x.test','me@x.test,me@y.test'):
            self.assertFalse(c._email_ok(bad),bad)
        self.assertTrue(c._email_ok('me+tag@example.test'))
    def test_rollback(self):
        mail.save_mail_config(dict(enabled=False,account='a@example.test',sender_name='old'))
        before=mail.profile_snapshot()
        config=mail.load_mail_config()
        config['sender_name']='new'
        with patch.object(mail,'load_secret',return_value={}),patch.object(mail,'set_secret',return_value={'ok':False}):
            self.assertFalse(c.save_mail_settings(config,'fixture')['ok'])
        self.assertEqual(mail.profile_snapshot(),before)
    def test_conflict(self):
        mail.save_mail_config(dict(enabled=False,sender_name='newer'))
        self.assertFalse(mail.restore_profile_if_current(None,{}))
        self.assertEqual(mail.profile_snapshot()['sender_name'],'newer')
    def test_draft(self):
        ident=mail.create_account()
        self.assertTrue(mail.discard_unedited_draft(ident))
        self.assertEqual(len(mail.list_accounts()),1)
        ident=mail.create_account()
        with mail.account_scope(ident):mail.save_mail_config(dict(sender_name='edited'))
        self.assertFalse(mail.discard_unedited_draft(ident))
    def test_summary(self):
        checks=[dict(ok=False,smtp_ok=True,imap_ok=False),dict(ok=False,smtp_ok=False,imap_ok=True)]
        with patch.object(mail,'has_accounts',return_value=True),patch.object(mail,'enabled_accounts',return_value=[dict(id='a'),dict(id='b')]),patch.object(mail,'_account_call',side_effect=checks):
            out=mail.status()
            self.assertFalse(out['ok']);self.assertEqual(out['complete_count'],0)
    def test_stale_result(self):
        d=object.__new__(c.MailSettingsDialog)
        d.winfo_exists=lambda:True;d._results=queue.Queue()
        d.account_id='a';d._edit_revision=2;d._set_busy=Mock();d._test_done=Mock()
        d.status=Mock();d.smtp_result=Mock();d.imap_result=Mock();d.after=Mock()
        d._results.put(('test',(('a',1),{'ok':True})))
        d._poll_results()
        d._test_done.assert_not_called()
    def test_domain(self):
        d=object.__new__(c.MailSettingsDialog)
        d._loading=False;d._suggested={};d.vars={k:Values(str(v)) for k,v in mail.DEFAULT_MAIL_CONFIG.items()}
        d.vars['account'].set('a@qq.com')
        d._autofill_servers();self.assertEqual(d.vars['smtp_host'].get(),'smtp.qq.com')
        d.vars['smtp_host'].set('handmade.example.test')
        d.vars['account'].set('a@163.com')
        d._autofill_servers()
        self.assertEqual(d.vars['smtp_host'].get(),'handmade.example.test')
        self.assertEqual(d.vars['imap_host'].get(),'imap.163.com')
    def test_stale_refresh_failure(self):
        v=object.__new__(c.Console)
        v._closed=False
        v._snapshot_number=3
        v._pending=set()
        v._results=queue.Queue()
        v._render=Mock()
        v._notice=Mock()
        v.root=Mock()
        v.scan_button=Mock()
        v._results.put(("heartbeat_view",(3,{"session":"B"})))
        v._results.put(("refresh_error",(2,"ValueError")))
        v._poll_results()
        v._render.assert_called_once_with({"session":"B"})
        v._notice.assert_not_called()
        self.assertFalse(v._refreshing)
    def test_appended_chunk_boundary(self):
        before=b'{"id":0}\n'
        self.write(before)
        self.reader.page('A')
        self.write(b'{"id":1}\n' * 58253 + '{"id":"设备"}\n'.encode())
        data=self.reader.page('A')
        self.assertEqual(data['invalid_lines'],0)
        self.assertEqual(len(data['groups'][0]['records']),58255)
        self.assertEqual(data['groups'][0]['records'][-1]['id'],'设备')
    def test_sibling_backend_path(self):
        with patch.object(c.paths,'is_frozen',return_value=True), patch.object(sys,'executable',str(self.dir/'SentinelConsole.exe')):
            self.assertEqual(c.paths.exe_dir(),self.dir)
if __name__=='__main__':unittest.main()
