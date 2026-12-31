import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import sentinel_device_inventory as d


class DeviceInventoryTests(unittest.TestCase):
    def node(self, ident, caps=4, name='device'):
        return dict(id=ident, capabilities=caps, name=name)

    def test_excludes_internal_and_root_hub_even_if_other_nodes_are_removable(self):
        for ident in ['ACPI\\keyboard', 'PCI\\controller', 'ROOT\\virtual', 'USB\\ROOT_HUB30']:
            self.assertIsNone(d.removable_parent([self.node(ident)]))
        self.assertIsNone(d.removable_parent([self.node('USB\\VID_1234\\internal', 128)]))

    def test_nearest_physical_usb_does_not_select_external_hub(self):
        nodes = [self.node('HID\\collection', 0), self.node('USB\\VID_1234&MI_01\\function', 128),
                 self.node('USB\\VID_1234\\keyboard'), self.node('USB\\VID_9876\\hub')]
        self.assertEqual(d.removable_parent(nodes)['id'], 'USB\\VID_1234\\keyboard')

    def test_groups_interfaces_of_one_device_but_keeps_neighbors_separate(self):
        nodes_a = [self.node('HID\\A', 0), self.node('USB\\VID_1234\\A'), self.node('USB\\VID_9876\\hub')]
        nodes_b = [self.node('HID\\B', 0), self.node('USB\\VID_5678\\B'), self.node('USB\\VID_9876\\hub')]
        class API:
            def interfaces(self, guid):
                if guid != d.INTERFACES[1][0]:
                    return []
                return [(r'\\?\hid#a', nodes_a), (r'\\?\hid#a2\kbd', nodes_a), (r'\\?\hid#b', nodes_b)]
        rows = d.connected_devices(API())
        self.assertEqual(len(rows), 2)
        self.assertEqual(sorted(len(r['interfaces']) for r in rows), [1, 2])
        self.assertFalse(any(p.endswith('\\kbd') for r in rows for p in r['interfaces']))

    def test_supported_removable_storage_and_bluetooth_are_eligible(self):
        for ident in ['USBSTOR\\disk', 'BTHENUM\\keyboard', 'SCSI\\Disk&Ven_USB', 'SD\\card']:
            self.assertIsNotNone(d.removable_parent([self.node(ident)]))

    def test_audio_sibling_and_phone_friendly_name_override_hid_and_model_code(self):
        speaker = self.node('USB\\VID_1234\\speaker', name='BT67')
        phone = self.node('USB\\VID_5678\\phone', name='PKM110')
        class API:
            def class_nodes(self, guid):
                return [[dict(speaker, id='USB\\VID_1234&MI_00\\audio'), speaker]]
            def interfaces(self, guid):
                if guid == d.INTERFACES[1][0]:
                    return [('hid-speaker', [dict(speaker, id='HID\\control', capabilities=0), speaker])]
                if guid == d.INTERFACES[2][0]:
                    return [('wpd-phone', [dict(phone, id='USB\\VID_5678&MI_00\\mtp', name='OPPO Reno13'), phone])]
                return []
        rows = {r['name']: r for r in d.connected_devices(API())}
        self.assertIn('音频', rows['BT67']['kind'])
        self.assertIn('手机', rows['OPPO Reno13']['kind'])
        self.assertEqual(rows['BT67']['interfaces'], ['hid-speaker'])

    def test_volume_mapping_includes_external_d_and_e_without_internal_c(self):
        a = dict(self.node('USB\\VID_1234\\disk-a', name='PS2000'), disk_name='Fanxiang PS2000',
                 mounts=[dict(drive='D:', label='PS2000', bytes=500e9)])
        b = dict(self.node('USB\\VID_5678\\disk-b', name='Kingston'), disk_name='Kingston DataTraveler Max',
                 mounts=[dict(drive='E:', label='KINGSTON', bytes=256e9)])
        class API:
            def storage_mapping(self): return {'vol-d': a, 'vol-e': b}
            def interfaces(self, guid):
                if guid != d.INTERFACES[0][0]: return []
                return [(p, [dict(id='STORAGE\\Volume', capabilities=0)]) for p in ('vol-c', 'vol-d', 'vol-e')]
        rows = d.connected_devices(API())
        self.assertEqual(len(rows), 2)
        self.assertEqual({r['connection'].split()[0] for r in rows}, {'D:', 'E:'})
        self.assertTrue(all(r['kind'] == '外置 USB 存储' for r in rows))

    def test_network_sharing_includes_usb_phone_but_excludes_onboard_network(self):
        phone = self.node('USB\\VID_22D9&PID_2766\\serial', name='PKM110')
        class API:
            def interfaces(self, guid):
                if guid != d.INTERFACES[3][0]: return []
                return [('usb-net', [dict(phone, id='USB\\VID_22D9&PID_2766&MI_00\\net',
                                         name='Remote NDIS based Internet Sharing Device'), phone]),
                        ('wifi', [dict(id='PCI\\wifi', name='Wi-Fi', capabilities=0)])]
        rows = d.connected_devices(API())
        self.assertEqual(len(rows), 1)
        self.assertIn('手机网络共享', rows[0]['kind'])
        self.assertEqual(rows[0]['interfaces'], ['usb-net'])

    def test_network_sharing_model_code_uses_cached_mtp_friendly_name(self):
        phone = self.node('USB\\VID_22D9&PID_2766\\GY798THQTOZTF67T', name='PKM110')
        class API:
            seen = []
            def interfaces(self, guid):
                if guid != d.INTERFACES[3][0]: return []
                return [('usb-net', [dict(phone, id='USB\\VID_22D9&PID_2766&MI_00\\net',
                                         name='Remote NDIS based Internet Sharing Device'), phone])]
            def cached_mtp_name(self, device_id):
                self.seen.append(device_id)
                return 'OPPO Reno13'
        api = API()
        rows = d.connected_devices(api)
        self.assertEqual(rows[0]['name'], 'OPPO Reno13')
        self.assertEqual(rows[0]['system_name'], 'PKM110')
        self.assertEqual(api.seen, ['USB\\VID_22D9&PID_2766\\GY798THQTOZTF67T'])

    def test_model_code_detection_skips_readable_names(self):
        for code in ('PKM110', 'SM-S9280', 'A1234'):
            self.assertTrue(d.MODEL_CODE.match(code))
        for name in ('OPPO Reno13', 'Remote NDIS based Internet Sharing Device', 'RNDIS'):
            self.assertFalse(d.MODEL_CODE.match(name))

    def test_mouse_primary_interface_is_not_misclassified_by_keyboard_macros(self):
        parent = self.node('USB\\VID_24AE&PID_1412\\mouse', name='Rapoo Gaming Device')
        class API:
            def interfaces(self, guid):
                if guid != d.INTERFACES[1][0]: return []
                return [('hid#vid_24ae&mi_00', [dict(parent, id='HID\\mouse', device_class='Mouse'), parent]),
                        ('hid#vid_24ae&mi_01', [dict(parent, id='HID\\macro', device_class='Keyboard'), parent])]
        row = d.connected_devices(API())[0]
        self.assertTrue(row['kind'].startswith('鼠标'))
        self.assertEqual(set(row['detected_functions']), {'键盘', '鼠标'})

    def test_keyboard_primary_interface_does_not_become_a_mouse_due_to_macros(self):
        parent = self.node('USB\\VID_UNKNOWN\\receiver', name='Wireless Receiver')
        class API:
            def interfaces(self, guid):
                if guid != d.INTERFACES[1][0]: return []
                return [('hid#vid_test&mi_00', [dict(parent, id='HID\\keyboard', device_class='Keyboard'), parent]),
                        ('hid#vid_test&mi_01', [dict(parent, id='HID\\macro', device_class='Mouse'), parent])]
        self.assertTrue(d.connected_devices(API())[0]['kind'].startswith('键盘'))

    def test_receiver_keeps_transport_in_details_not_in_device_type(self):
        parent = self.node('USB\\VID_TEST\\receiver', name='2.4G Wireless Receiver')
        class API:
            def interfaces(self, guid):
                return [('hid#vid_test&mi_00', [dict(parent, id='HID\\key', device_class='Keyboard'), parent])] if guid == d.INTERFACES[1][0] else []
        row = d.connected_devices(API())[0]
        self.assertEqual(row['kind'], '键盘')
        self.assertEqual(row['name'], '无线键盘')
        self.assertEqual(row['system_name'], '2.4G Wireless Receiver')
        self.assertEqual(row['connection_form'], '无线接收器')

    def test_generic_usb_peripherals_without_hid_are_classified_from_device_tree(self):
        classes = [('MEDIA', 'AudioBox'), ('Camera', 'Webcam'), ('Printer', 'Printer'), ('Ports', 'USB Serial')]
        parents = [self.node('USB\\VID_TEST\\%d' % i, name=name) for i, (cls, name) in enumerate(classes)]
        class API:
            def interfaces(self, guid):
                return [('usb-%d' % i, [parent]) for i, parent in enumerate(parents)] if guid == d.USB_DEVICE_GUID else []
            def all_nodes(self):
                return [[dict(parent, id='FUNCTION', device_class=cls), parent]
                        for (cls, name), parent in zip(classes, parents)]
        rows = d.connected_devices(API())
        kinds = {row['name']: row['kind'] for row in rows}
        self.assertIn('音频', kinds['AudioBox'])
        self.assertIn('摄像头', kinds['Webcam'])
        self.assertIn('打印机', kinds['Printer'])
        self.assertIn('串口', kinds['USB Serial'])

    def test_gamepad_uses_hid_usage_instead_of_vendor_specific_hid_label(self):
        parent = self.node('USB\\VID_UNKNOWN\\pad', name='Controller')
        class API:
            def interfaces(self, guid):
                return [('pad', [dict(parent, id='HID\\pad', device_class='HIDClass'), parent])] if guid == d.INTERFACES[1][0] else []
            def hid_metadata(self, path): return dict(usage_page=1, usage=5)
        self.assertIn('游戏控制器', d.connected_devices(API())[0]['kind'])

    def test_uncovered_usb_poll_excludes_devices_already_handled_by_hid(self):
        keyboard = self.node('USB\\VID_TEST\\keyboard')
        audio = self.node('USB\\VID_TEST\\audio')
        internal = self.node('USB\\VID_TEST\\internal', caps=128)
        class API:
            def storage_mapping(self): return {}
            def interfaces(self, guid):
                if guid == d.INTERFACES[1][0]: return [('hid', [keyboard])]
                if guid == d.USB_DEVICE_GUID: return [('usb-keyboard', [keyboard]), ('usb-audio', [audio]), ('internal', [internal])]
                return []
        self.assertEqual(d.uncovered_usb_interfaces(API()), ['usb-audio'])

    def test_uncovered_usb_poll_excludes_audio_devices(self):
        audio = self.node('USB\\VID_TEST\\audio')
        class API:
            def storage_mapping(self): return {}
            def interfaces(self, guid):
                return [('usb-audio', [audio])] if guid == d.USB_DEVICE_GUID else []
            def class_nodes(self, guid):
                return [[audio]] if guid == '4d36e96c-e325-11ce-bfc1-08002be10318' else []
        self.assertEqual(d.uncovered_usb_interfaces(API()), [])


class DeviceMonitorTests(unittest.TestCase):
    def test_uncovered_usb_arrival_uses_existing_alarm_and_exemption_path(self):
        from unittest import mock
        import sentinel_core as core
        from test_sentinel import Base
        fixture = Base(); fixture.setUp()
        try:
            agent = fixture.make_agent()
            with mock.patch.object(core, 'list_portable_interfaces', return_value=[]), \
                 mock.patch.object(core, 'list_external_network_interfaces', return_value=[]), \
                 mock.patch.object(core, 'list_uncovered_usb_interfaces', return_value=[]) as scan:
                agent._wpd_next_poll = 0; agent._poll_portable_devices()
                self.assertEqual(agent.events.drain(), [])
                scan.return_value = [r'\\?\usb#unknown-peripheral']
                agent._wpd_next_poll = 0; agent._poll_portable_devices()
                events = agent.events.drain()
                self.assertEqual(len(events), 1)
                self.assertEqual(agent.judge(events[0])[0], 'R2')
                core.sc.write_json_atomic(core.sc.WHITELIST_PATH, {'devices': [events[0]['name']]})
                self.assertIsNone(agent.judge(events[0]))
        finally:
            fixture.tearDown()

    def test_network_poll_baselines_then_detects_and_whitelists_new_arrival(self):
        from unittest import mock
        import sentinel_core as core
        from test_sentinel import Base
        fixture = Base(); fixture.setUp()
        try:
            agent = fixture.make_agent()
            with mock.patch.object(core, 'list_portable_interfaces', return_value=[]), \
                 mock.patch.object(core, 'list_external_network_interfaces', return_value=[]) as scan:
                agent._wpd_next_poll = 0; agent._poll_portable_devices()
                self.assertEqual(agent.events.drain(), [])
                scan.return_value = [r'\\?\usb#phone-network']
                agent._wpd_next_poll = 0; agent._poll_portable_devices()
                events = agent.events.drain()
                self.assertEqual(len(events), 1)
                self.assertEqual(events[0]['name'], r'\\?\usb#phone-network')
                self.assertEqual(agent.judge(events[0])[0], 'R2')
                core.sc.write_json_atomic(core.sc.WHITELIST_PATH, {'devices': [r'\\?\usb#phone-network']})
                self.assertIsNone(agent.judge(events[0]))
                scan.side_effect = OSError('transient')
                agent._wpd_next_poll = 0; agent._poll_portable_devices()
                self.assertEqual(agent.events.drain(), [])
        finally:
            fixture.tearDown()


if __name__ == '__main__':
    unittest.main()
