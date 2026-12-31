"""Multi-account transports and incremental cursors, isolated from real mail."""
import sys
from pathlib import Path
from unittest import mock
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from test_sentinel import Base
import sentinel_mail as mail
import sentinel_ack as ack
import sentinel_console as console
import sentinel_notify as notify


class MultiMailTests(Base):
    def configure(self, ident, address, enabled=True):
        with mail.account_scope(ident):
            mail.save_mail_config(dict(account=address, ack_account='in-' + address,
                                      smtp_host='smtp.example.com', imap_host='imap.example.com',
                                      recipient='owner@example.com', enabled=enabled))
            result = mail.set_secret('smtp-' + ident, 'imap-' + ident)
            self.assertTrue(result['ok'])

    def accounts(self):
        self.configure('default', 'one@example.com')
        ident = mail.create_account()
        self.configure(ident, 'two@example.com')
        return ident

    def test_migration_preserves_default_and_each_secret_is_independent(self):
        ident = self.accounts()
        self.assertEqual(len(mail.list_accounts()), 2)
        for key in ('default', ident):
            with mail.account_scope(key):
                self.assertEqual(mail.load_secret()['auth_code'], 'smtp-' + key)
                self.assertEqual(mail.load_secret()['imap_auth_code'], 'imap-' + key)
        mail.set_account_enabled('default', False)
        self.assertEqual(mail.current_account_id(), ident)
        self.assertEqual([r['id'] for r in mail.enabled_accounts()], [ident])

    def test_new_mailbox_is_disabled_until_saved(self):
        ident = mail.create_account()
        with mail.account_scope(ident):
            self.assertFalse(mail.load_mail_config()['enabled'])
            self.assertFalse(console.save_mail_settings({'enabled': True, 'smtp_port': 465,
                                                        'imap_port': 993}, 'placeholder')['ok'])
            self.assertFalse(mail.load_mail_config()['enabled'])

    def test_smtp_dispatches_all_enabled_profiles_and_isolates_failure(self):
        ident = self.accounts()
        def send(*args, **kwargs):
            selected = mail.scoped_account()
            if selected == ident:
                raise OSError('private detail should not leak')
            return {'status': 'sent', 'message_id': selected}
        with mock.patch.object(mail, '_send_one', side_effect=send):
            result = mail.send_mail('test', 'body')
            self.assertEqual(result['sent_count'], 1)
            self.assertTrue(result['partial'])
            self.assertEqual({a['account_id'] for a in result['accounts']}, {'default', ident})
            self.assertNotIn('private detail', str(result))
            mail.set_account_enabled(ident, False)
            result = mail.send_mail('test', 'body')
            self.assertFalse(result['partial'])
            self.assertEqual(len(result['accounts']), 1)

    def test_imap_only_secret_update_keeps_smtp_secret(self):
        ident = self.accounts()
        with mail.account_scope(ident):
            result = console.save_mail_settings(mail.load_mail_config(), '', 'new-imap')
            self.assertTrue(result['ok'])
            self.assertEqual(mail.load_secret()['auth_code'], 'smtp-' + ident)
            self.assertEqual(mail.load_secret()['imap_auth_code'], 'new-imap')

    def test_delete_account_removes_only_that_profile_and_secret(self):
        ident = self.accounts()
        result = mail.delete_account('default')
        self.assertTrue(result['ok'])
        self.assertEqual([row['id'] for row in mail.list_accounts()], [ident])
        secrets = mail.config_path().parent
        self.assertFalse((secrets / 'sentinel_mail.secret.json').exists())
        self.assertTrue((secrets / ('sentinel_mail.secret.%s.json' % ident)).exists())

    def test_delete_last_account_is_refused_and_clear_resets_it(self):
        ident = self.accounts()
        self.assertTrue(mail.delete_account('default')['ok'])
        refused = mail.delete_account(ident)
        self.assertFalse(refused['ok'])
        self.assertIn('至少保留一个', refused['error'])
        self.assertTrue(mail.clear_account_data(ident)['ok'])
        with mail.account_scope(ident):
            cfg = mail.load_mail_config()
            self.assertFalse(cfg['enabled'])
            self.assertEqual(cfg['account'], '')
            self.assertEqual(mail.load_secret(), {})
        self.assertFalse((mail.config_path().parent / ('sentinel_mail.secret.%s.json' % ident)).exists())

    def test_delete_unknown_account_is_rejected(self):
        self.accounts()
        self.assertFalse(mail.delete_account('missing')['ok'])
        self.assertEqual(len(mail.list_accounts()), 2)

    def test_uid_cursors_are_independent_and_added_profile_only_baselines(self):
        ident = self.accounts()
        def watermark(config):
            key = mail.scoped_account()
            return dict(ok=True, max_uid=10 if key == 'default' else 200, uidvalidity=key)
        with mock.patch.object(ack, '_inbox_watermark_one', side_effect=watermark):
            baseline = ack.inbox_watermark({})
        seen = {}
        def scan(config, incidents, uid, valid):
            key = mail.scoped_account(); seen[key] = (uid, valid)
            return {'token': [{'verdict': 'allow'}]}, uid + 1, valid, ''
        with mock.patch.object(ack, '_scan_mail_one', side_effect=scan):
            answers, _, cursor, _ = ack.scan_mail({}, [], 0, baseline['uidvalidity'])
        self.assertEqual(seen, {'default': (10, 'default'), ident: (200, ident)})
        self.assertEqual(len(answers['token']), 2)
        self.assertEqual({v['account_id'] for v in answers['token']}, {'default', ident})
        mail.set_account_enabled(ident, False)
        with mock.patch.object(ack, '_scan_mail_one', return_value=({}, 12, 'default', '')) as scanner:
            _, _, disabled_cursor, _ = ack.scan_mail({}, [], 0, cursor)
            self.assertEqual(scanner.call_count, 1)
        mail.set_account_enabled(ident, True)
        seen.clear()
        def reenabled(config, incidents, uid, valid):
            seen[mail.scoped_account()] = uid
            return {}, 13, 'valid', ''
        with mock.patch.object(ack, '_scan_mail_one', side_effect=reenabled):
            ack.scan_mail({}, [], 0, disabled_cursor)
        self.assertEqual(seen['default'], 12)
        self.assertIsNone(seen[ident])

    def test_one_imap_failure_preserves_its_cursor_and_other_mailbox_progress(self):
        ident = self.accounts()
        def watermark(config):
            return dict(ok=True, max_uid=50, uidvalidity='valid')
        with mock.patch.object(ack, '_inbox_watermark_one', side_effect=watermark):
            baseline = ack.inbox_watermark({})
        def scan(config, incidents, uid, valid):
            if mail.scoped_account() == ident: raise TimeoutError('private')
            return {'token': [{'verdict': 'allow'}]}, 51, valid, ''
        with mock.patch.object(ack, '_scan_mail_one', side_effect=scan):
            answers, _, cursor, note = ack.scan_mail({}, [], 0, baseline['uidvalidity'])
        self.assertEqual(len(answers['token']), 1)
        import json
        marks = json.loads(cursor.removeprefix('accounts:'))
        self.assertEqual(marks[ident]['uid'], 50)
        self.assertEqual(marks['default']['uid'], 51)
        self.assertIn('TimeoutError', note)
        self.assertNotIn('private', note)

    def test_partial_alert_is_visible_in_result_and_events(self):
        result = dict(status='sent', partial=True, sent_count=1, enabled_count=2,
                      accounts=[dict(status='sent', account='one', account_id='one'), dict(status='failed', account='two', account_id='two')])
        with mock.patch.dict('os.environ', {'SENTINEL_DRY_RUN': '0'}), \
             mock.patch.object(mail, 'send_mail', return_value=result), \
             mock.patch.object(notify.sc, 'record_event') as events:
            output = notify.send_mail_alert({'session': self.session}, {})
        self.assertTrue(output['partial'])
        self.assertTrue(any(c.args[1] == 'mail_partial' for c in events.call_args_list))
        record = notify.sc.read_json(notify.sc.undelivered_dir(self.session) / 'unknown.json')
        self.assertEqual(record['pending_account_ids'], ['two'])

    def test_retry_sends_only_failed_profile(self):
        ident = self.accounts()
        with mock.patch.object(mail, '_send_one', return_value={'status': 'sent'}) as send:
            result = mail.send_mail('retry', 'body', account_ids=[ident])
        self.assertEqual(send.call_count, 1)
        self.assertEqual([a['account_id'] for a in result['accounts']], [ident])
