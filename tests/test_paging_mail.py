"""Offline regression checks for activity paging and SMTP error handling."""
import os
import smtplib
from unittest.mock import patch, Mock
from test_sentinel import Base
import sentinel_common as sc
import sentinel_console as ui
import sentinel_mail as mail
import sentinel_notify as notify


class ActivityMailTests(Base):
    def incident(self):
        return dict(session=self.session, incident_id='INC-PAGING', rule_id='R1',
                    severity='S2', token='TEST', created_at=sc.iso(), summary='test')

    def test_pages_at_exact_boundary(self):
        v = object.__new__(ui.Console)
        v._first, v._last, v._newer, v._older, v._page_info = (Mock() for _ in range(5))
        v._event_page = 0
        self.assertEqual(v._event_window(list(range(50))),list(range(50)))
        v._older.configure.assert_called_with(state='disabled')
        v._event_window(list(range(51)))
        v._older.configure.assert_called_with(state='normal')
        v._event_page = 1
        self.assertEqual(v._event_window(list(range(51))),[50])
        self.assertEqual(v._event_window([1]),[1])
        self.assertEqual(v._event_page,0)

    def test_retry_folding_retains_incidents_and_first_last(self):
        data=[dict(kind='mail_failed',ts=sc.iso(),incident_id=k,session=self.session,
                   error='timeout',attempt=i) for i,k in enumerate('ABAAC')]
        entries=ui.build_timeline(data,limit=None,device_names={})
        self.assertEqual(sorted(row['count'] for row in entries),[1,1,3])
        item=next(row for row in entries if row['count']==3)
        self.assertEqual([r['attempt'] for r in item['technical']],[0,3])

    def test_previous_label_load_and_save(self):
        cfg=dict(smtp_encryption='加密方式：SSL/TLS',imap_encryption='加密方式: starttls',other=9)
        with patch.object(mail,'_read_profile',return_value=cfg), patch.object(mail,'_write_profile') as save:
            current=mail.load_mail_config()
            self.assertEqual(current['smtp_encryption'],'SSL/TLS')
            self.assertEqual(current['imap_encryption'],'STARTTLS')
            mail.save_mail_config({})
            save.assert_called_once_with(dict(smtp_encryption='SSL/TLS',imap_encryption='STARTTLS',other=9))
            with self.assertRaises(ValueError):
                mail.save_mail_config(dict(smtp_encryption='NONE'))
            self.assertEqual(save.call_count,1)

    def test_invalid_modes_blocked_before_network_and_save(self):
        with patch.object(mail.smtplib,'SMTP') as plain,patch.object(mail.smtplib,'SMTP_SSL') as secure:
            for mode in ('','off','SSL','PLAINTEXT','加密方式：SSL/TLS\nNONE','STARTTLS off'):
                with self.assertRaises(ValueError):
                    mail._smtp_session(dict(smtp_encryption=mode),'')
                self.assertFalse(ui.save_mail_settings(dict(smtp_encryption=mode))['ok'])
            plain.assert_not_called()
            secure.assert_not_called()

    def test_mail_ssl_and_response_handling(self):
        cfg=dict(account='a@example.invalid',recipient='b@example.invalid',smtp_host='example.invalid',
                 smtp_port=465,smtp_encryption='加密方式：SSL/TLS')
        with patch.dict(os.environ,SENTINEL_DRY_RUN='0'),patch.object(mail,'_read_profile',return_value=cfg), \
             patch.object(mail,'load_secret',return_value=dict(auth_code='fixture')), \
             patch.object(mail.smtplib,'SMTP_SSL') as secure,patch.object(mail.smtplib,'SMTP') as plain:
            client=secure.return_value.__enter__.return_value
            self.assertEqual(mail._send_one('offline','test')['status'],'sent')
            client.send_message.assert_called_once()
            for exc,permanent in [(smtplib.SMTPAuthenticationError(535,b'auth'),True),
                                  (smtplib.SMTPRecipientsRefused({'a':(550,b'unknown')}),True),
                                  (smtplib.SMTPDataError(451,b'later'),False),(TimeoutError(),False)]:
                client.send_message.side_effect=exc
                res=mail._send_one('offline','test')
                self.assertEqual(res['status'],'failed')
                self.assertEqual(bool(res.get('permanent')),permanent)
            plain.assert_not_called()

    def test_bad_encryption_is_visible_and_held_across_repeats(self):
        inc=self.incident()
        cfg=dict(account='a@example.invalid',recipient='b@example.invalid',smtp_host='example.invalid',
                 smtp_port=465,smtp_encryption='not-tls')
        with patch.dict(os.environ,SENTINEL_DRY_RUN='0'),patch.object(mail,'_raw_accounts',return_value=cfg), \
             patch.object(mail,'load_secret',return_value=dict(auth_code='fixture')),patch.object(mail,'_smtp_session') as send:
            self.assertIn('SMTP',mail.status()['configuration_error'])
            self.assertTrue(notify.send_mail_alert(inc,{})['held'])
            self.assertEqual(notify.retry_undelivered({}),[])
            self.assertEqual(notify.send_mail_alert(inc,{})['status'],'held')
            send.assert_not_called()

    def test_partial_retries_only_transient_account(self):
        inc=self.incident()
        image=self.tmp/'test.jpg'
        image.write_bytes(b'test')
        refused=dict(status='failed',error='535',permanent=True,account_id='bad')
        delayed=dict(status='failed',error='timeout',account_id='slow')
        done=dict(status='sent',account_id='done')
        result=dict(status='sent',partial=True,accounts=[done,refused,delayed])
        success=dict(status='sent',accounts=[dict(status='sent',account_id='slow')])
        with patch.dict(os.environ,SENTINEL_DRY_RUN='0'),patch.object(mail,'send_mail',side_effect=[result,success]) as send:
            notify.send_mail_alert(inc,{},attachments=[image])
            self.assertEqual(notify.send_mail_alert(inc,{})['status'],'queued')
            p=sc.undelivered_dir(self.session)/'INC-PAGING.json'
            rec=sc.read_json(p)
            self.assertEqual(rec['pending_account_ids'],['slow'])
            self.assertEqual(rec['held_account_ids'],['bad'])
            rec['next_attempt_at']=0
            sc.write_json_atomic(p,rec)
            self.assertTrue(notify.retry_undelivered({})[0]['held'])
            self.assertEqual(send.call_args.kwargs['account_ids'],['slow'])
            self.assertEqual(send.call_args.kwargs['attachments'],[image])
            self.assertEqual(notify.retry_undelivered({}),[])
            self.assertEqual(send.call_count,2)
            held=sc.read_json(p.parent/'held'/p.name)
            self.assertEqual(len(held['receipts']),2)
