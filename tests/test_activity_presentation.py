import json
from test_sentinel import Base
import sentinel_console as c

RAW = r'\\?\HID#VID_8087&PID_1024&MI_03#7&abcdef0&0&0000#{4d1e55b2-f16f-11cf-88cb-001111000030}'


class ActivityPresentationTests(Base):
    def test_visible_type_is_use_not_receiver_transport(self):
        from sentinel_presentation import device_kind
        self.assertEqual(device_kind('USB\\example', '键盘（附带鼠标控制接口）（无线接收器）'), '键盘')
        self.assertEqual(device_kind('USB\\example', '鼠标接收器'), '鼠标')
        self.assertEqual(device_kind('USB\\example', '耳机接收器 / USB 音频'), '耳机')

    def names(self):
        c.sc.write_json_atomic(c.sc.WHITELIST_PATH, {'device_groups': {
            'physical': dict(name='BT67', detected_kind='外置音响 / USB 音频', interfaces=[RAW])}})
        return c.DeviceNames(c.sc.read_json(c.sc.WHITELIST_PATH)['device_groups'])

    def test_concrete_device_path_is_friendly_and_raw_evidence_is_retained(self):
        rec = dict(ts=c.sc.iso(), kind='event', event_kind='device', action='arrival', name=RAW)
        entry = c.translate_event(rec, device_names=self.names())
        self.assertIn('BT67', entry['title'])
        self.assertIn('音响', entry['title'])
        self.assertNotIn('VID_', entry['title'] + entry['detail'])
        self.assertEqual(entry['technical'][0]['name'], RAW)
        self.assertEqual(rec['name'], RAW)

    def test_unknown_hardware_gets_category_without_inventing_product_identity(self):
        entry = c.translate_event(dict(kind='event', event_kind='device', action='arrival',
                                      name=RAW.replace('VID_8087', 'VID_FFFF')), device_names=self.names())
        self.assertNotIn('BT67', entry['title'])
        self.assertIn('输入设备', entry['title'])
        self.assertNotIn('VID_', entry['title'])

    def test_internal_reasons_and_error_messages_are_not_default_copy(self):
        for kind, field, value, expected in (
            ('core_stopping', 'why', 'owner_unlocked', '解锁'),
            ('shutdown_cancelled', 'reason', 'email_code', '口令'),
            ('shutdown_suppressed', 'reason', 'failed_logons=4', '4'),
            ('webcam_capture_failed', 'reason', 'timeout', '超时'),
            ('mail_failed', 'error', 'ValueError: Header values may not contain linefeed or carriage return characters', '邮件'),
        ):
            rec = dict(kind=kind, **{field: value})
            entry = c.translate_event(rec)
            text = entry['title'] + entry['detail']
            self.assertNotIn(value, text)
            self.assertIn(expected, text)
            self.assertEqual(entry['technical'][0][field], value)

    def test_rule_summary_and_internal_records_cannot_leak_identifiers(self):
        for rec in (dict(kind='rule_hit', rule_id='R3', severity='S2', summary='非白名单设备：' + RAW),
                    dict(kind='lock_snapshot', incident_id='INC-INTERNAL', token='SENT-INTERNAL', severity='S2'),
                    dict(kind='new_internal_kind', detail='pid=1234 path=' + RAW)):
            entry = c.translate_event(rec, include_all=True, device_names=self.names())
            self.assertIsNotNone(entry)
            self.assertNotIn('VID_', entry['title'] + entry['detail'])
            self.assertNotIn('pid=', entry['detail'])
            self.assertNotIn('SENT-INTERNAL', entry['detail'])

    def test_equal_friendly_names_do_not_merge_different_physical_devices(self):
        raw2 = RAW.replace('7&abcdef0', '7&OTHER')
        groups = {'one': dict(name='我的设备', interfaces=[RAW]), 'two': dict(name='我的设备', interfaces=[raw2])}
        rows = [dict(ts=c.sc.iso(), kind='event', event_kind='device', action='arrival', name=p) for p in (RAW, raw2)]
        entries = c.build_timeline(rows, device_names=c.DeviceNames(groups))
        self.assertEqual(len(entries), 2)

    def test_raw_details_are_redacted_and_repeated_errors_keep_all_evidence(self):
        rows = [dict(ts=c.sc.iso(), kind='mail_failed', error='timeout', auth_code='private',
                     reply_code='9876', nested={'password': 'hidden'}) for _ in range(3)]
        entry = c.build_timeline(rows)[0]
        self.assertEqual(entry['count'], 3)
        self.assertEqual(len(entry['technical']), 3)
        serialized = json.dumps(entry['technical'])
        for secret in ('private', '9876', 'hidden'):
            self.assertNotIn(secret, serialized)

    def test_saved_alias_wins_and_hardware_identity_is_not_guessed_by_vendor(self):
        connected = [dict(id='one', name='Windows 设备名', kind='USB 音频设备', interfaces=[RAW])]
        names = c.DeviceNames({'one': dict(name='桌面音响', interfaces=[RAW])}, connected)
        self.assertIn('桌面音响', names.describe(RAW.lower()))
        self.assertNotIn('Windows 设备名', names.describe(RAW))
        other = RAW.replace('7&abcdef0', '7&DIFFERENT')
        self.assertNotIn('桌面音响', names.describe(other))

    def test_failed_repeat_and_lock_are_not_reported_as_successful(self):
        repeat = c.translate_event(dict(kind='mail_repeat', status='failed'))
        locked = c.translate_event(dict(kind='locked', ok=False))
        self.assertIn('未能', repeat['title'])
        self.assertNotEqual(repeat['level'], 'ok')
        self.assertIn('未能', locked['title'])

    def test_unknown_device_action_does_not_claim_arrival(self):
        entry = c.translate_event(dict(kind='event', event_kind='device', action='query', name=RAW), device_names=self.names())
        self.assertNotIn('已接入', entry['title'])
