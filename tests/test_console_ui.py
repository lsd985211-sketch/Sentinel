"""Isolated Tk regression tests: no real state, protection or network actions."""
import os
import sys
import threading
import time
import unittest
from datetime import timedelta
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from test_sentinel import Base
import sentinel_console as c
import sentinel_common as sc
import sentinel_capture as capture


class ConsoleInteractionTests(Base):
    @classmethod
    def setUpClass(cls):
        # Keep one Tcl interpreter for this process, as in the desktop entry.
        # Each case gets a fresh real window, widget tree, state and mocks.
        from tk_fixture import interpreter
        cls.interpreter = interpreter()

    @classmethod
    def tearDownClass(cls):
        cls.interpreter.report_callback_exception = c.tk.Tk.report_callback_exception.__get__(cls.interpreter)

    def setUp(self):
        super().setUp()
        self.mail_patch = mock.patch.object(c, 'mail_summary', return_value={"ok": False})
        self.mail_patch.start()
        self.addCleanup(self.mail_patch.stop)
        self.inventory_patch = mock.patch.object(c.inventory, 'connected_devices', return_value=[])
        self.inventory_patch.start()
        self.addCleanup(self.inventory_patch.stop)
        self.root = c.tk.Toplevel(self.interpreter)
        self.root.withdraw()
        self.errors = []
        self.interpreter.report_callback_exception = lambda *args: self.errors.append(args)
        self.app = c.Console(self.root)
        self.wait_idle()

    def pump(self, seconds=0.15):
        until = time.monotonic() + seconds
        while time.monotonic() < until:
            self.root.update()
            time.sleep(0.005)

    def wait_idle(self):
        until = time.monotonic() + 3
        while self.app._refreshing and time.monotonic() < until:
            self.pump(0.03)
        self.assertFalse(self.app._refreshing)
        self.assertEqual(self.errors, [])

    def tearDown(self):
        self.wait_idle()
        self.app._close()
        self.mail_patch.stop()
        self.inventory_patch.stop()
        super().tearDown()


    def test_new_reply_settings_keep_existing_delay_and_pin(self):
        sc.write_json_atomic(sc.CONFIG_PATH,dict(reply_code="00232985",shutdown_grace_seconds=30,
                                                remote_confirm=True,remote_cancel=True))
        self.app.on_remote_options()
        self.root.update_idletasks()
        win=next(w for w in self.root.winfo_children() if isinstance(w,c.tk.Toplevel) and w.title()=="应答与关机设置")
        def walk(parent):
            for child in parent.winfo_children():
                yield child
                yield from walk(child)
        controls=list(walk(win))
        name=next(w for w in controls if type(w)==c.ttk.Entry)
        save=next(w for w in controls if isinstance(w,c.ttk.Button) and w.cget("text")=="保存")
        delay=next(w for w in controls if isinstance(w,c.ttk.Combobox))
        self.assertEqual(delay.get(),"30")
        self.assertFalse(name.get())
        self.assertLessEqual(win.winfo_reqheight(),win.winfo_screenheight())
        with mock.patch.object(c.messagebox,'showerror') as error:
            name.insert(0,"test@example.invalid")
            save.invoke()
            error.assert_called_once()
        name.delete(0,"end")
        name.insert(0,"书房电脑")
        save.invoke()
        self.wait_idle()
        cfg=sc.load_config()
        self.assertEqual(cfg["mail_device_name"],"书房电脑")
        self.assertEqual(cfg["shutdown_grace_seconds"],30)
        self.assertEqual(cfg["reply_code"],"00232985")
        self.assertNotIn("00232985",sc.CONFIG_PATH.read_text(encoding="utf-8"))

    def test_activity_selection_clear_restore(self):
        folder = c.sc.EVIDENCE_DIR / self.session
        folder.mkdir()
        path = folder / 'events.jsonl'
        rows = [dict(kind='mail_failed',error=str(i),ts=c.sc.iso()) for i in range(52)]
        original = ''.join(c.json.dumps(r)+'\n' for r in rows)
        path.write_text(original,encoding='utf8')
        app = self.app
        app._request_refresh(events=True)
        self.wait_idle()
        self.assertEqual(len(app._event_checks),50)
        app._pick_all.invoke()
        self.assertTrue(all(v.get() for v in app._event_checks.values()))
        app._pick_all.invoke()
        self.assertFalse(any(v.get() for v in app._event_checks.values()))
        next(iter(app._event_checks.values())).set(True)
        app._sync_picks()
        self.assertTrue(app._pick_all.instate(['alternate']))
        with mock.patch.object(c.messagebox,'askyesno',return_value=False) as ask:
            app._remove_selected.invoke()
            self.assertFalse(c.hidden_events())
            ask.return_value=True
            app._remove_selected.invoke()
            self.wait_idle()
            self.assertEqual(len(app._timeline_entries),51)
            app._older.invoke()
            self.assertEqual(len(app._event_checks),1)
            app._clear_events.invoke()
            self.wait_idle()
            self.assertEqual(app._timeline_entries,[])
            self.assertEqual(app._event_page,0)
            self.assertEqual(len(c.hidden_events()),52)
            app._restore_events.invoke()
            self.wait_idle()
            self.assertEqual(len(app._timeline_entries),52)
            app._last_snapshot['armed']=True
            app._clear_events.invoke()
            self.assertFalse(c.hidden_events())
        self.assertEqual(path.read_text(encoding='utf8'),original)

    def test_removed_retries_do_not_hide_future_events(self):
        row = dict(kind='mail_failed',incident_id='x',error='offline',ts=c.sc.iso())
        page = dict(groups=[dict(session=self.session,records=[row,row])])
        entry = c.history_timeline(page,device_names={})[0]
        self.assertEqual(len(set(entry['sources'])),2)
        page['groups'][0]['records'].append(row)
        entries = c.history_timeline(page,device_names={},hidden=set(entry['sources']))
        self.assertEqual(len(entries),1)
        self.assertEqual(entries[0]['count'],1)

    def test_four_pages_and_idle_health(self):
        self.assertEqual([self.app.nb.tab(t, 'text') for t in self.app.nb.tabs()],
                         ['总览', '设备', '设置', '活动记录'])
        self.assertIn('未启用', self.app.state_label.cget('text'))
        self.assertIn('正常使用', self.app.next_step.cget('text'))
        self.assertFalse(hasattr(self.app, 'incident_tree'))
        self.assertFalse(self.app.health_box.winfo_manager())

    def test_armed_controls_and_green_status(self):
        snap = c.snapshot()
        snap.update(armed=True, core_alive=True, core_starting=False, dry_run=False, lock_enabled=True)
        self.app._render(snap)
        self.assertEqual(self.app.header.cget('bg'), '#176344')
        self.assertEqual(str(self.app.lock_check.cget('state')), 'disabled')
        self.assertEqual(str(self.app.shutdown_check.cget('state')), 'disabled')

    def test_refresh_is_nonblocking_and_coalesces(self):
        gate = threading.Event()
        entered = threading.Event()
        original = c.snapshot
        calls = []
        def slow():
            calls.append(threading.get_ident())
            entered.set()
            gate.wait(2)
            return original()
        with mock.patch.object(c, 'snapshot', side_effect=slow):
            self.app.refresh_now()
            self.assertTrue(entered.wait(1))
            for _ in range(10):
                self.app.refresh_now()
            fired = []
            self.root.after(10, lambda: fired.append(True))
            self.pump(0.05)
            self.assertTrue(fired, 'UI timers must run during disk read')
            self.assertEqual(len(calls), 1)
            self.assertNotEqual(calls[0], threading.get_ident())
            gate.set()
            self.wait_idle()
            self.assertEqual(len(calls), 2, 'one current read plus one merged read')

    def test_refresh_failure_is_recoverable(self):
        with mock.patch.object(c, 'snapshot', side_effect=OSError('test read failed')):
            self.app.refresh_now()
            self.wait_idle()
        self.assertIn('F5', self.app.feedback.cget('text'))
        self.app.refresh_now()
        self.wait_idle()
        self.assertIsNotNone(self.app._last_snapshot)

    def test_device_refresh_keeps_selected_identity(self):
        self.app.device_view.set('trusted')
        self.app._display_devices(['USBSTOR\\A', 'HID\\B'], ['USB\\C'])
        self.app.device_tree.selection_set('1')
        self.app._display_devices(['USB\\NEW', 'USBSTOR\\A', 'HID\\B'], ['USB\\C'])
        selected = self.app.device_tree.selection()[0]
        self.assertEqual(self.app._device_rows[selected]['id'], 'HID\\B')
        self.assertEqual(c.device_label('USBSTOR\\A'), 'USB 存储设备')

    def test_duplicate_actions_start_only_once(self):
        gate = threading.Event()
        calls = []
        def action(_args):
            calls.append(True)
            gate.wait(2)
            return {'ok': True}
        done = []
        with mock.patch.object(c, '_run_cli', side_effect=action):
            self.app._bg(['test'], lambda res: done.append(res))
            self.app._bg(['test'], lambda res: done.append(res))
            self.assertTrue(self.app._busy)
            gate.set()
            self.pump(0.2)
            self.assertEqual(len(calls), 1)
            self.assertEqual(len(done), 1)
            self.assertFalse(self.app._busy)

    def test_event_list_starts_at_newest(self):
        rows = [dict(time='12:%02d' % i, level='info', title='事件 %d' % i,
                     detail='', count=1) for i in range(40)]
        self.app._display_events(rows)
        self.assertIn('事件 0', self.app.events_text.get('1.0', '2.0'))
        self.assertLessEqual(self.app.events_text.yview()[0], 0.001)

    def test_old_incidents_are_history_not_an_action_queue(self):
        snap = c.snapshot()
        snap['session'] = 'old-session'
        snap['incidents'] = [dict(token='TOKEN1', rule='R2', state='OPEN', seconds_left=60, summary='USB')]
        self.app._last_snapshot = snap
        self.app._render(snap)
        self.assertIn('历史告警', self.app.review_label.cget('text'))
        self.assertIn('无需逐条处理', self.app.review_label.cget('text'))
        self.assertFalse(hasattr(self.app, 'allow_btn'))

    def test_mail_dialog_constructs_without_saving_or_network(self):
        with mock.patch.object(c.mail, 'load_mail_config', return_value={}), \
             mock.patch.object(c.mail, 'status', return_value={}), \
             mock.patch.object(c.mail, 'save_mail_config') as save, \
             mock.patch.object(c.mail, 'test_connection') as connect:
            dialog = c.MailSettingsDialog(self.root)
            dialog.withdraw()
            self.pump(0.05)
            self.assertEqual(len(dialog._pages), 3)
            self.assertEqual(str(dialog.save_btn.cget('state')), 'normal')
            save.assert_not_called()
            connect.assert_not_called()
            dialog.destroy()
        self.assertEqual(self.errors, [])

    def test_failed_mail_is_never_reported_as_sent(self):
        self.app._on_test_done({'mail': {'status': 'failed', 'error': 'network unavailable'}})
        self.assertIn('未成功', self.app.test_hint.cget('text'))
        self.assertEqual(self.app.test_hint.cget('fg'), '#b42318')
        self.app._on_test_done({'mail': {'status': 'dry_run'}})
        self.assertIn('未发送', self.app.test_hint.cget('text'))

    def test_mail_summary_does_not_claim_connectivity(self):
        self.app._refresh_mail_hint({'ok': True, 'smtp_ok': True, 'imap_ok': True})
        self.assertIn('已配置', self.app.mail_smtp_chip.cget('text'))
        self.assertNotIn('可用', self.app.mail_smtp_chip.cget('text'))

    def test_footer_reserves_text_height_before_tabs(self):
        self.root.attributes('-alpha', 0)
        self.root.deiconify()
        left, right = self.app.feedback, self.app.refresh_status
        footer = left.master
        messages = (None, "无法读取当前状态，请检查文件后按 F5 刷新。" * 3, "已恢复刷新")
        heights = []
        for size, message in zip(('930x770', '700x520', '930x770'), messages):
            if message:
                self.app._notice(message, error=size == '700x520')
            self.root.geometry(size)
            self.pump(0.06)
            heights.append(footer.winfo_height())
            with self.subTest(size=size, message=message):
                for widget in (footer, left, right):
                    self.assertTrue(widget.winfo_ismapped())
                    self.assertGreaterEqual(widget.winfo_height(), widget.winfo_reqheight())
                self.assertLessEqual(left.winfo_x() + left.winfo_width(), right.winfo_x())
                self.assertGreaterEqual(right.winfo_width(), right.winfo_reqwidth())
                self.assertEqual(footer.winfo_y() + footer.winfo_height(), self.root.winfo_height())
                self.assertLessEqual(self.app.nb.winfo_y() + self.app.nb.winfo_height(), footer.winfo_y())
                self.assertTrue(self.app.nb.winfo_ismapped())
        self.assertGreater(heights[1], heights[0])
        self.assertEqual(heights[2], heights[0])

    def test_small_window_layout_keeps_primary_action_reachable(self):
        # Development window with isolated data; no installed-window automation.
        self.root.attributes('-alpha', 0)
        self.root.deiconify()
        self.root.geometry('700x520')
        self.pump(0.15)
        self.assertLess(self.app.btn_arm.winfo_rootx() + self.app.btn_arm.winfo_width(),
                        self.root.winfo_rootx() + self.root.winfo_width())
        self.assertLess(self.app.btn_arm.winfo_rooty() + self.app.btn_arm.winfo_height(),
                        self.root.winfo_rooty() + self.root.winfo_height())
        self.assertLessEqual(self.app.btn_arm.winfo_rootx() + self.app.btn_arm.winfo_width(),
                             self.app.btn_immediate.winfo_rootx())
        self.assertLessEqual(self.app.btn_immediate.winfo_rootx() + self.app.btn_immediate.winfo_width(),
                             self.app.guide_button.winfo_rootx())
        for index in range(4):
            self.app.nb.select(index)
            self.pump(0.05)
        self.wait_idle()
        self.assertEqual(self.errors, [])

    def test_reading_position_survives_new_events(self):
        self.root.attributes('-alpha', 0)
        self.root.deiconify()
        self.app.nb.select(3)
        self.pump(0.1)
        self.wait_idle()
        rows = [dict(time='12:%02d' % i, level='info', title='unique event %d' % i,
                     detail='', count=1) for i in range(80)]
        self.app._display_events(rows)
        self.pump(0.05)
        self.app.events_text.yview_moveto(0.4)
        self.pump(0.05)
        top = self.app.events_text.index('@0,0 linestart')
        before = self.app.events_text.get(top, top + ' lineend')
        self.app._display_events([dict(time='13:00', level='info', title='new event', detail='', count=1)] + rows)
        self.pump(0.05)
        top = self.app.events_text.index('@0,0 linestart')
        self.assertEqual(self.app.events_text.get(top, top + ' lineend'), before)

    def test_camera_collect_releases_source_and_keeps_image_behavior(self):
        from PIL import Image
        state = self.tmp / 'camera-state'
        state.mkdir()
        source = state / 'capture-isolated.jpg'
        with Image.new('RGB', (64, 36), (10, 20, 30)) as image:
            image.save(source, 'JPEG')
        original_open = Image.open
        for max_width in (0, 32):
            opened = []
            def tracked_open(*args, **kwargs):
                image = original_open(*args, **kwargs)
                opened.append(image)
                return image
            with self.subTest(max_width=max_width), \
                 mock.patch.dict(os.environ, {'SENTINEL_DRY_RUN': '0'}), \
                 mock.patch.object(Image, 'open', side_effect=tracked_open):
                result = capture.collect_webcam(self.session, {'ok': True, 'state': str(state),
                            'started_at': time.time() - 0.5, 'timeout': 2}, max_width=max_width)
            self.assertTrue(result['ok'])
            self.assertTrue(all(image.fp is None for image in opened))
            if not max_width:
                self.assertEqual(Path(result['path']).read_bytes(), source.read_bytes())
            else:
                with original_open(result['path']) as image:
                    self.assertEqual(image.size, (32, 18))

    def test_locked_home_directs_windows_unlock_without_local_queue(self):
        snap = c.snapshot()
        snap.update(armed=True, locked=True, lock_enabled=True, lock_on_alarm=True, dry_run=False)
        self.app._render(snap)
        self.assertIn('Windows', self.app.next_step.cget('text'))
        self.assertIn('自动解除', self.app.next_step.cget('text'))
        self.assertFalse(hasattr(self.app, 'incident_tree'))

    def test_policies_distinguish_drill_immediate_and_delayed(self):
        snap = c.snapshot()
        snap.update(dry_run=False, lock_enabled=False, lock_on_alarm=True, grace_seconds=65)
        self.assertIn('不执行真实锁屏', c.protection_policy(snap))
        self.assertNotIn('立即锁屏', c.protection_policy(snap))
        self.assertIn('65 秒', c.arm_confirmation(snap))
        snap['lock_enabled'] = True
        self.assertIn('立即锁屏', c.protection_policy(snap))
        snap.update(lock_on_alarm=False, T2_seconds=45)
        self.assertIn('0:45', c.protection_policy(snap))
        self.assertNotIn('立即锁屏', c.protection_policy(snap))

    def test_home_shows_remaining_leave_time_from_actual_config(self):
        snap = c.snapshot()
        snap.update(armed=True, locked=False, core_alive=True, elapsed=10, grace_seconds=60)
        self.assertIn('50 秒', c.home_presentation(snap)['next'])

    def test_home_shows_blackout_progress_and_failure_reason(self):
        snap = c.snapshot()
        snap.update(armed=True, locked=False, core_alive=True, elapsed=5,
                    grace_seconds=30, blackout_on_arm=True, immediate_arm=False,
                    blackout={'phase': 'waiting', 'reason': 'grace'})
        self.app._render(snap)
        self.assertTrue(self.app.blackout_hint.winfo_manager())
        self.assertIn('25 秒后启动', self.app.blackout_hint.cget('text'))
        snap.update(blackout={'phase': 'active', 'reason': ''}, elapsed=40)
        self.app._render(snap)
        self.assertIn('已生效', self.app.blackout_hint.cget('text'))
        snap.update(blackout={'phase': 'skipped', 'reason': 'desktop_or_hooks_unavailable'})
        self.app._render(snap)
        self.assertIn('未生效', self.app.blackout_hint.cget('text'))
        self.assertIn('键盘鼠标监控', self.app.blackout_hint.cget('text'))
        snap.update(armed=False, blackout={'phase': '', 'reason': ''})
        self.app._render(snap)
        self.assertFalse(self.app.blackout_hint.winfo_manager())

    def test_immediate_arm_confirmation_says_blackout_starts_now(self):
        snap = c.snapshot()
        snap.update(grace_seconds=0, blackout_on_arm=True, immediate_arm=True, dry_run=False)
        text = c.arm_confirmation(snap)
        self.assertIn('立即进入警戒', text)
        self.assertIn('立即启动', text)
        self.assertNotIn('立即启动', c.arm_confirmation(dict(snap,dry_run=True)))

    def test_overview_scrollregion_stays_anchored_to_top(self):
        self.root.attributes('-alpha', 0)
        self.root.deiconify()
        self.root.geometry('1100x900')
        self.pump(0.2)
        canvas = self.app.overview.master
        region = [int(float(v)) for v in str(canvas.cget('scrollregion')).split()]
        self.assertEqual(region[1], 0)
        self.assertLessEqual(canvas.yview()[0], 0.001)

    def test_main_action_stays_outside_tab_content(self):
        self.root.attributes('-alpha', 0)
        self.root.deiconify()
        for index in range(4):
            self.app.nb.select(index)
            self.pump(0.04)
            self.assertTrue(self.app.btn_arm.winfo_viewable())
        self.wait_idle()

    def test_home_only_shows_actionable_configuration_warning(self):
        snap = c.snapshot()
        snap.update(reply_code_default=False, dry_run=False)
        self.assertEqual(c.home_presentation(snap, {'ok': True})['warning'], '')
        self.app._mail_status = {'ok': False}
        self.app._render(snap)
        self.assertTrue(self.app.home_warning.winfo_manager())
        self.app._mail_status = {'ok': True}
        self.app._render(snap)
        self.assertFalse(self.app.home_warning.winfo_manager())

    def test_actual_timeline_builder_returns_latest_first(self):
        now = c.sc.now()
        records = [{'ts': c.sc.iso(now), 'kind': 'armed'},
                   {'ts': c.sc.iso(now + timedelta(seconds=2)), 'kind': 'disarmed'}]
        entries = c.build_timeline(records)
        self.assertEqual(entries[0]['ts'], records[1]['ts'])
        self.assertEqual(entries[1]['ts'], records[0]['ts'])

    def test_incident_history_is_past_tense_not_pending_instruction(self):
        entry = c.translate_event({'ts': c.sc.iso(), 'kind': 'incident_open', 'rule_id': 'R1'})
        self.assertIn('已触发', entry['title'])
        self.assertNotIn('需要你确认', entry['title'])
        self.assertNotIn('是我本人', entry['detail'])

    def test_recent_devices_accepts_real_core_event_shape_and_ignores_removal(self):
        folder = c.sc.session_dir(self.session)
        folder.mkdir(parents=True, exist_ok=True)
        rows = [{'kind': 'event', 'event_kind': 'device', 'action': 'arrival', 'name': 'USB-A'},
                {'kind': 'event', 'event_kind': 'device', 'action': 'removal', 'name': 'USB-B'}]
        (folder / 'events.jsonl').write_text('\n'.join(c.json.dumps(row) for row in rows), encoding='utf-8')
        self.assertEqual(c.recent_devices(self.session), ['USB-A'])
        removed = c.translate_event(dict(rows[1], ts=c.sc.iso()))
        self.assertIn('已移除', removed['title'])

    def test_device_event_details_are_closed_by_default_and_survive_refresh(self):
        path = r'\\?\HID#VID_8087&PID_1024&MI_03#serial#{4d1e55b2-f16f-11cf-88cb-001111000030}'
        names = c.DeviceNames({'speaker': dict(name='BT67', kind='USB 音频设备', interfaces=[path])})
        entries = c.build_timeline([dict(kind='event', event_kind='device', action='arrival', name=path,
                                         ts=c.sc.iso(), auth_code='never-visible')], device_names=names)
        self.app._display_events(entries)
        initial = self.app.events_text.get('1.0', 'end')
        self.assertIn('BT67', initial)
        self.assertIn('技术详情', initial)
        self.assertNotIn('VID_8087', initial)
        self.assertTrue(self.app.events_text.tk.call(self.app.events_text._w, 'tag', 'bind', self.app._detail_tags[0], '<Button-1>'))
        key = entries[0]['key']
        self.app._toggle_event_details(key)
        self.app._display_events(entries)
        expanded = self.app.events_text.get('1.0', 'end')
        self.assertIn('VID_8087', expanded)
        self.assertNotIn('never-visible', expanded)
        self.app._toggle_event_details(key)
        self.assertNotIn('VID_8087', self.app.events_text.get('1.0', 'end'))

    def test_double_click_copies_whole_activity_entry(self):
        entries = [
            dict(time='13:00', level='info', title='第一条记录', detail='说明一', count=1,
                 key='k1', technical={'detail': 'secret'}, evidence=''),
            dict(time='13:01', level='info', title='第二条记录', detail='', count=1),
        ]
        self.app._display_events(entries)
        self.assertTrue(self.app._event_blocks)
        start, _end, text = self.app._event_blocks[0]
        self.assertIn('第一条记录', text)
        self.assertIn('说明一', text)
        self.app._copy_event_at_line(start)
        self.assertEqual(self.root.clipboard_get(), text)
        self.assertEqual(str(self.app.events_text.cget('exportselection')), '0')
        self.assertTrue(self.app.events_text.bind('<Double-Button-1>'))

    def test_selected_device_identifier_is_only_in_technical_dialog(self):
        path = r'\\?\HID#VID_1234&PID_4567#serial#{guid}'
        row = dict(id='USB\\VID_1234&PID_4567\\serial', name='我的鼠标', kind='鼠标', interfaces=[path])
        self.app._display_devices([], [], [row])
        self.app.device_tree.selection_set('0')
        self.app._device_selected()
        self.assertIn('我的鼠标', self.app.device_detail.cget('text'))
        self.assertNotIn('VID_', self.app.device_detail.cget('text'))
        self.app._show_device_details()
        dialog = next(w for w in self.root.winfo_children() if isinstance(w, c.tk.Toplevel))
        text = next(w for w in dialog.winfo_children() if isinstance(w, c.tk.Text))
        self.assertIn('VID_1234', text.get('1.0', 'end'))
        self.assertEqual(text.cget('state'), 'disabled')
        dialog.destroy()

    def _seed_expandable_history(self):
        for i in range(7):
            folder = c.sc.EVIDENCE_DIR / ('ARM-OLDER-%02d' % i)
            folder.mkdir()
            rows = [dict(kind='armed', ts='2026-11-01T12:00:00+08:00')]
            if i in (0, 6):
                rows.extend(dict(kind='event', event_kind='device', action='arrival', name='USB-REPEATED',
                                 ts='2026-11-01T12:00:%02d+08:00' % n) for n in range(2))
            (folder / 'events.jsonl').write_text('\n'.join(c.json.dumps(row) for row in rows), encoding='utf-8')
        folder = c.sc.EVIDENCE_DIR / self.session
        folder.mkdir(exist_ok=True)
        (folder / 'events.jsonl').write_text(c.json.dumps(dict(kind='armed', ts=c.sc.iso())), encoding='utf-8')
        c.sc.save_state(dict(session=self.session, armed=False))
        self.app._request_refresh(events=True, devices=True)
        self.wait_idle()

    def test_device_history_defaults_latest_expands_all_and_collapses(self):
        self._seed_expandable_history()
        self.app.device_view.set('recent')
        self.app._device_view_changed()
        self.wait_idle()
        self.assertEqual(self.app._history_meta['devices']['shown'], 1)
        self.assertEqual(len(self.app._device_rows), 0)
        self.app._expand_history('devices', 'more')
        self.wait_idle()
        self.assertEqual(self.app._history_meta['devices']['shown'], 6)
        self.assertEqual(len(self.app._device_rows), 2)
        self.app._expand_history('devices', 'all')
        self.wait_idle()
        self.assertEqual(self.app._history_meta['devices']['shown'], 8)
        self.assertEqual(len(self.app._device_rows), 4)
        self.assertEqual(len({r['history_id'] for r in self.app._device_rows.values()}), 4)
        self.app._expand_history('devices', 'reset')
        self.wait_idle()
        self.assertEqual(self.app._history_meta['devices']['shown'], 1)
        self.assertEqual(len(self.app._device_rows), 0)

    def test_activity_all_sessions_is_independent_of_device_history(self):
        self._seed_expandable_history()
        self.assertEqual(self.app._history_limits['devices'], 1)
        self.assertEqual(self.app._history_meta['events']['shown'], 8)
        text = self.app.events_text.get('1.0', 'end')
        sessions = {entry.get('session') for entry in self.app._displayed_entries}
        self.assertIn('ARM-OLDER-00', sessions)
        self.assertIn(self.session, sessions)
        self.assertNotIn('ARM-OLDER-00', text)
        self.app.show_all_var.set(True)
        self.app._render_events()
        self.wait_idle()
        self.assertIsNone(self.app._history_limits['events'])
        self.assertEqual(self.app._history_meta['events']['shown'], 8)
        self.assertEqual(self.app._history_limits['devices'], 1)
        self.assertLessEqual(self.app.events_text.yview()[0], 0.001)

    def test_activity_history_does_not_hide_entries_after_80_or_400_records(self):
        folder = c.sc.EVIDENCE_DIR / self.session
        folder.mkdir()
        records = [dict(kind='mail_failed', error='error-%d' % i, ts=c.sc.iso()) for i in range(450)]
        (folder / 'events.jsonl').write_text('\n'.join(c.json.dumps(row) for row in records), encoding='utf-8')
        c.sc.save_state(dict(session=self.session, armed=False))
        self.app._request_refresh(events=True)
        self.wait_idle()
        text = self.app.events_text.get('1.0', 'end')
        app=self.app
        errors=set()
        for page in range(9):
            self.assertEqual(app._event_page,page)
            self.assertEqual(len(app._displayed_entries),50)
            errors.update(entry['technical'][0]['error'] for entry in app._displayed_entries)
            if page < 8:
                app._older.invoke()
        self.assertEqual(errors,{'error-%d' % i for i in range(450)})
        self.assertTrue(app._older.instate(['disabled']))
        app._newer.invoke()
        self.assertEqual(app._event_page,7)
        app._request_refresh(events=True)
        self.wait_idle()
        self.assertEqual(app._event_page,7)
        app._first.invoke()
        self.assertEqual(app._event_page,0)
        self.assertTrue(app._newer.instate(['disabled']))
        app._last.invoke()
        self.assertEqual(app._event_page,8)
        self.assertIn('error-0', errors)
        self.assertIn('error-449', errors)
        self.assertNotIn('error-0', text)
        key = self.app._displayed_entries[-1]['key']
        self.app._toggle_event_details(key)
        self.assertIn('error-0', self.app.events_text.get('1.0', 'end'))
        self.app._toggle_event_details(key)
        self.assertNotIn('error-0', self.app.events_text.get('1.0', 'end'))

    def test_new_arm_cycle_keeps_all_history_but_returns_to_first_page(self):
        self._seed_expandable_history()
        self.app._event_page=3
        self.app._expand_history('devices', 'all')
        self.wait_idle()
        c.sc.save_state(dict(session='ARM-NEW', armed=False))
        self.app._request_refresh(events=True, devices=True)
        self.wait_idle()
        self.assertEqual(self.app._history_limits, {'events': None, 'devices': 1})
        self.assertEqual(self.app._history_meta['events']['sessions'][0], 'ARM-NEW')
        self.assertEqual(self.app._event_page,0)

    def test_history_controls_and_device_actions_fit_minimum_window(self):
        self._seed_expandable_history()
        self.root.attributes('-alpha', 0)
        self.root.deiconify()
        self.root.geometry('700x520')
        self.app.nb.select(1)
        self.app.device_view.set('recent')
        self.app._device_view_changed()
        self.wait_idle()
        self.pump(0.1)
        self.assertGreaterEqual(self.app.device_tree.column('connection', 'width'), 160)
        self.assertGreater(self.app.device_tree.winfo_height(), 40)
        right = self.root.winfo_rootx() + self.root.winfo_width()
        bottom = self.root.winfo_rooty() + self.root.winfo_height()
        for button in self.app._history_controls['devices'][2:]:
            self.assertLessEqual(button.winfo_rootx() + button.winfo_width(), right)
        self.assertLessEqual(self.app.device_add.winfo_rooty() + self.app.device_add.winfo_height(), bottom)

        self.app.nb.select(3)
        self.pump(0.1)
        for button in (self.app._first,self.app._newer,self.app._older,self.app._last):
            self.assertTrue(button.winfo_ismapped())
            self.assertLessEqual(button.winfo_rootx()+button.winfo_width(),right)
            self.assertLessEqual(button.winfo_rooty()+button.winfo_height(),bottom)

    def test_details_can_expand_and_collapse(self):
        self.app._toggle_details()
        self.assertTrue(self.app.health_box.winfo_manager())
        self.app._toggle_details()
        self.assertFalse(self.app.health_box.winfo_manager())

    def test_disarm_remains_credential_gated(self):
        with mock.patch.object(c, 'snapshot', return_value={'armed': True}), \
             mock.patch.object(c.simpledialog, 'askstring', return_value='invalid'), \
             mock.patch.object(c, 'verify_windows_credential', return_value=(False, 'invalid')), \
             mock.patch.object(c.messagebox, 'showerror'), \
             mock.patch.object(self.app, '_bg') as action:
            self.app.on_disarm()
            action.assert_not_called()

    def test_mail_close_preserves_unsaved_edits_on_cancel(self):
        with mock.patch.object(c.mail, 'load_mail_config', return_value={}), \
             mock.patch.object(c.mail, 'status', return_value={}):
            dialog = c.MailSettingsDialog(self.root)
            dialog.withdraw()
            dialog.vars['recipient'].set('new@example.com')
            with mock.patch.object(c.messagebox, 'askyesnocancel', return_value=None) as prompt:
                dialog.on_close()
                prompt.assert_called_once()
                self.assertTrue(dialog.winfo_exists())
            with mock.patch.object(c.messagebox, 'askyesnocancel', return_value=False):
                dialog.on_close()
                self.assertFalse(dialog.winfo_exists())

    def test_mail_save_blocks_unadded_address_and_clean_close_has_no_prompt(self):
        with mock.patch.object(c.mail, 'load_mail_config', return_value={}), \
             mock.patch.object(c.mail, 'status', return_value={}), \
             mock.patch.object(c, 'save_mail_settings') as save:
            dialog = c.MailSettingsDialog(self.root)
            dialog.withdraw()
            dialog.ack_var.set('new@example.com')
            self.assertFalse(dialog.on_save())
            save.assert_not_called()
            dialog.ack_var.set('')
            with mock.patch.object(c.messagebox, 'askyesnocancel') as prompt:
                dialog.on_close()
                prompt.assert_not_called()

    def test_unchanged_code_skips_identity_dialog_and_file_write(self):
        c.sc.write_json_atomic(c.sc.CONFIG_PATH, {'reply_code': '567812'})
        before = c.sc.CONFIG_PATH.read_bytes()
        with mock.patch.object(c.simpledialog, 'askstring') as prompt, \
             mock.patch.object(c, 'verify_windows_credential') as verify, \
             mock.patch.object(c.messagebox, 'showinfo') as feedback:
            self.app._apply_new_code('567812')
            prompt.assert_not_called()
            verify.assert_not_called()
            feedback.assert_called_once()
        self.assertIn('未作修改', self.app.feedback.cget('text'))
        self.assertIn('未作修改', self.app.code_state.cget('text'))
        self.assertEqual(c.sc.CONFIG_PATH.read_bytes(), before)
        self.assertFalse(c.set_reply_code('567812')['changed'])

    def test_changed_code_still_requires_windows_password_and_explains_failure(self):
        c.sc.write_json_atomic(c.sc.CONFIG_PATH, {'reply_code': '567812'})
        with mock.patch.object(c.simpledialog, 'askstring', return_value='incorrect') as prompt, \
             mock.patch.object(c, 'verify_windows_credential', return_value=(False, '凭据不匹配')), \
             mock.patch.object(c.messagebox, 'showerror') as error:
            self.app._apply_new_code('123456')
        self.assertIn('不是远程口令', prompt.call_args.args[1])
        self.assertIn('Windows 账户密码', error.call_args.args[1])
        self.assertEqual(c.sc.load_config()['reply_code'], '567812')

    def test_successful_code_change_persists_only_after_verification(self):
        c.sc.write_json_atomic(c.sc.CONFIG_PATH, {'reply_code': '567812'})
        with mock.patch.object(c.simpledialog, 'askstring', return_value='test-password'), \
             mock.patch.object(c, 'verify_windows_credential', return_value=(True, 'ok')):
            self.app._apply_new_code('123456')
        self.assertEqual(c.sc.load_config()['reply_code'], '123456')
        self.wait_idle()

    def test_connected_device_whitelist_matches_core_interfaces_and_can_be_removed(self):
        paths = [r'\\?\hid#vid_1234&pid_4567#device#{GUID}', r'\\?\hid#vid_1234&pid_4567#device2#{GUID}']
        device = dict(id='USB\\VID_1234&PID_4567\\serial', name='Test keyboard', interfaces=paths)
        self.assertTrue(c.trust_connected_device(device)['ok'])
        from sentinel_core import SentinelCore
        core = SentinelCore.__new__(SentinelCore)
        for path in paths:
            self.assertTrue(core._whitelisted_device(path.upper()))
        self.assertFalse(core._whitelisted_device(r'\\?\hid#vid_9999#other#{GUID}'))
        self.assertTrue(c.trust_connected_device(device)['ok'])
        self.assertEqual(len(c.list_devices()), 2)
        c.untrust_device_paths(paths)
        self.assertEqual(c.list_devices(), [])

    def test_device_wheel_has_single_surface_and_accumulates_small_deltas(self):
        from types import SimpleNamespace
        with mock.patch.object(self.app.device_tree, 'yview_scroll') as scroll:
            for _ in range(3):
                self.assertEqual(self.app._device_wheel(SimpleNamespace(delta=-30)), 'break')
            scroll.assert_not_called()
            self.app._device_wheel(SimpleNamespace(delta=-30))
            scroll.assert_called_once_with(3, 'units')
        self.assertEqual(self.app.device_tree.master.master, self.app.nb.nametowidget(self.app.nb.tabs()[1]))
        self.assertNotIsInstance(self.app.device_tree.master.master, c.tk.Canvas)

    def test_current_device_selection_does_not_require_history_or_protection(self):
        row = dict(id='USB\\VID_TEST\\one', name='Test mouse', categories=['输入设备'], interfaces=[r'\\?\hid#test'])
        self.app._display_devices([], [], [row])
        self.assertEqual(len(self.app.device_tree.get_children()), 1)
        self.app.device_tree.selection_set('0')
        with mock.patch.object(c.inventory, 'connected_devices', return_value=[row]):
            self.app.on_add_connected()
            self.wait_idle()
        self.assertIn(r'\\?\hid#test', c.list_devices())
        self.assertFalse(c.sc.load_state().get('armed'))

    def test_visible_types_are_keyboard_mouse_and_headphones_without_receiver_suffix(self):
        rows = [dict(id='USB\\%d' % i, name=name, kind=kind, interfaces=[r'\\?\hid#%d' % i])
                for i, (name, kind) in enumerate([
                    ('无线键盘', '键盘（附带鼠标控制接口）（无线接收器）'),
                    ('雷柏鼠标', '鼠标接收器'), ('耳机', '耳机接收器 / USB 音频')])]
        self.app._display_devices([], [], rows)
        values = [self.app.device_tree.item(item, 'values') for item in self.app.device_tree.get_children()]
        self.assertEqual([value[1] for value in values], ['键盘', '鼠标', '耳机'])

    def test_device_disconnected_before_add_is_not_whitelisted(self):
        row = dict(id='USB\\VID_TEST\\one', name='Test mouse', categories=['输入设备'], interfaces=[r'\\?\hid#test'])
        self.app._display_devices([], [], [row])
        self.app.device_tree.selection_set('0')
        with mock.patch.object(c.inventory, 'connected_devices', return_value=[]):
            self.app.on_add_connected()
            self.wait_idle()
        self.assertEqual(c.list_devices(), [])

    def test_device_actions_reachable_at_minimum_window(self):
        self.root.attributes('-alpha', 0)
        self.root.deiconify()
        self.root.geometry('700x520')
        self.app.nb.select(1)
        self.pump(0.1)
        self.wait_idle()
        bottom = self.app.device_add.winfo_rooty() + self.app.device_add.winfo_height()
        self.assertLessEqual(bottom, self.root.winfo_rooty() + self.root.winfo_height())
        self.assertGreater(self.app.device_tree.winfo_height(), 40)

    def test_sound_button_uses_only_test_beep(self):
        self.app.siren_check.invoke()
        self.wait_idle()
        with mock.patch.object(self.app, "_bg") as bg:
            self.app.beep_test.invoke()
            bg.assert_called_once_with(["test-beep"], self.app._on_beep_done)
            self.armed_state()
            self.app.on_test_beep()
            self.assertEqual(bg.call_count,1)
        self.app._on_beep_done(dict(ok=False,restored=False))
        self.assertIn("静音", self.app.feedback["text"])

    def test_optional_siren_is_independent_and_persistent(self):
        before = sc.load_config()
        self.assertFalse(self.app.siren_var.get())
        for enabled in (True,False):
            self.app.siren_check.invoke()
            self.wait_idle()
            cfg = sc.load_config()
            self.assertIs(cfg["alarm_beep_enabled"],enabled)
            self.assertEqual(self.app.siren_var.get(),enabled)
            for button in (self.app.beep_btn,self.app.vol_btn,self.app.beep_test):
                self.assertEqual(str(button.cget("state")),"normal" if enabled else "disabled")
            for name in ("lock_on_alarm","capture_on_alarm","shutdown_enabled","remote_cancel","blackout_enabled"):
                self.assertEqual(before.get(name),cfg.get(name))
        self.armed_state()
        self.assertFalse(c.set_beep_enabled(True)["ok"])
        self.assertFalse(sc.load_config()["alarm_beep_enabled"])

    def test_factory_value_is_available_without_interrupting(self):
        snap = c.snapshot()
        snap.update(reply_code_default=True, dry_run=False)
        self.assertEqual(c.home_presentation(snap, {'ok': True})['warning'],'')
        self.app._render(snap)
        self.assertNotIn('默认', self.app.code_state.cget('text'))

    def test_evidence_links_are_bold_clickable_and_preserve_distinct_captures(self):
        capture_dir = c.sc.session_dir(self.session) / 'captures'
        capture_dir.mkdir(parents=True, exist_ok=True)
        paths = [capture_dir / 'screen-1.jpg', capture_dir / 'screen-2.jpg']
        for path in paths:
            path.write_bytes(b'test image')
        rows = [dict(ts=c.sc.iso(), kind='screen_captured', path=str(path)) for path in paths]
        entries = c.build_timeline(rows)
        self.assertEqual(len(entries), 2)
        self.app._display_events(entries)
        self.assertEqual(len(self.app._evidence_tags), 2)
        tag = self.app._evidence_tags[0]
        self.assertIn('bold', self.app.events_text.tag_cget(tag, 'font'))
        self.assertTrue(self.app.events_text.tk.call(self.app.events_text._w, 'tag', 'bind', tag, '<Button-1>'))
        with mock.patch.object(c.os, 'startfile') as open_file:
            self.app._open_evidence_file(entries[0]['evidence'])
            open_file.assert_called_once_with(str(paths[1]))
        self.app._open_evidence_file(str(capture_dir / 'missing.jpg'))
        self.assertIn('不存在', self.app.feedback.cget('text'))

    def test_mail_encryption_not_clipped_and_no_legacy_import(self):
        with mock.patch.object(c.mail, 'load_mail_config', return_value={}), \
             mock.patch.object(c.mail, 'status', return_value={}):
            dialog = c.MailSettingsDialog(self.root)
            dialog.attributes('-alpha', 0)
            dialog.geometry('640x480')
            dialog.update()
            self.assertFalse(hasattr(dialog, 'import_btn'))
            combo = dialog.encryption_combos[0]
            for value in dialog.ENCRYPTIONS:
                dialog.vars['smtp_encryption'].set(value)
                dialog.update_idletasks()
                font = c.tkfont.nametofont('TkTextFont')
                self.assertGreaterEqual(combo.winfo_width(), font.measure(value) + 35)
            dialog.destroy()

    def test_setup_detection_new_incomplete_complete_and_existing(self):
        with mock.patch.object(c, 'mail_summary', return_value={'ok': False}):
            self.assertTrue(c.needs_initial_setup())
            c.sc.write_json_atomic(c.sc.SENTINEL_DIR / 'setup.json', {'completed': False})
            self.assertTrue(c.needs_initial_setup())
            c.sc.write_json_atomic(c.sc.SENTINEL_DIR / 'setup.json', {'completed': True})
            self.assertFalse(c.needs_initial_setup())
            (c.sc.SENTINEL_DIR / 'setup.json').unlink()
            c.sc.save_state({'session': self.session})
            self.assertFalse(c.needs_initial_setup())

    def test_first_run_wizard_saves_email_and_confirmed_code_without_auto_actions(self):
        with mock.patch.object(c.mail, 'load_mail_config', return_value={}), \
             mock.patch.object(c.mail, 'test_connection') as connect, \
             mock.patch.object(c, '_run_cli') as cli, \
             mock.patch.object(c, 'save_mail_settings', return_value={'ok': True}) as save:
            wizard = c.InitialSetupDialog(self.root)
            wizard.withdraw()
            wizard.on_next()
            self.assertEqual(wizard.step, 0)
            wizard.account.set('person@qq.com')
            self.assertEqual(wizard.recipient.get(), 'person@qq.com')
            wizard.auth.set('test-auth-code')
            wizard.on_next()
            self.assertEqual(wizard.step, 1)
            self.assertEqual(save.call_args.args[0]['smtp_host'], 'smtp.qq.com')
            self.assertIn('person@qq.com', save.call_args.args[0]['ack_allowed_from'])
            wizard.code.set('5678')
            wizard.confirm.set('9876')
            wizard.on_next()
            self.assertFalse(wizard.completed)
            wizard.confirm.set('5678')
            self.assertEqual(wizard._local_key_name, 'DELETE')
            wizard.on_next()
            self.assertTrue(wizard.completed)
            self.assertFalse(c.needs_initial_setup())
            self.assertEqual(c.sc.load_config()['reply_code'], '5678')
            self.assertEqual(c.sc.load_config()['local_disarm_key'], 'DELETE')
            connect.assert_not_called()
            cli.assert_not_called()

    def test_setup_exit_leaves_resumable_marker_and_accepts_factory_value(self):
        with mock.patch.object(c.mail, 'load_mail_config', return_value={}):
            wizard = c.InitialSetupDialog(self.root)
            wizard.withdraw()
            with mock.patch.object(c.messagebox, 'askyesno', return_value=True):
                wizard.on_close()
        self.assertTrue(c.needs_initial_setup())
        self.assertFalse(c.validate_setup_code('1234', '1234'))
        self.assertFalse(c.validate_setup_code('8062', '8062'))
        self.assertTrue(c.validate_setup_code('123', '123'))

    def test_reinstall_requires_new_setup_despite_old_session_and_completed_marker(self):
        c.sc.save_state({'session': self.session, 'armed': False})
        c.sc.write_json_atomic(c.sc.SENTINEL_DIR / 'setup.json', {'completed': True, 'installation_id': 'old-install'})
        with mock.patch.object(c, 'installation_id', return_value='new-install'):
            self.assertTrue(c.needs_initial_setup())
            c.sc.write_json_atomic(c.sc.SENTINEL_DIR / 'setup.json', {'completed': True, 'installation_id': 'new-install'})
            self.assertFalse(c.needs_initial_setup())
        with mock.patch.object(c, 'installation_id', return_value='another-install'):
            self.assertTrue(c.needs_initial_setup())

    def test_reinstall_preserves_email_and_existing_code_without_reentry(self):
        c.sc.write_json_atomic(c.sc.CONFIG_PATH, {'reply_code': '5678'})
        with mock.patch.object(c, 'installation_id', return_value='new-install'), \
             mock.patch.object(c, 'mail_summary', return_value={'ok': True}), \
             mock.patch.object(c.mail, 'load_mail_config', return_value={'account': 'user@qq.com', 'recipient': 'user@qq.com'}), \
             mock.patch.object(c, 'save_mail_settings') as save_mail:
            wizard = c.InitialSetupDialog(self.root)
            wizard.withdraw()
            self.assertEqual(wizard.step, 0)
            self.assertEqual(len(wizard.pages.tabs()), 2)
            wizard.on_next()
            self.assertEqual(wizard.step, 1)
            self.assertEqual(wizard.code.get(), '')
            self.assertIn('沿用', wizard.code_hint.cget("text"))
            with mock.patch.object(c.messagebox, 'showinfo') as popup:
                wizard.on_next()
                popup.assert_not_called()
            self.assertTrue(wizard.completed)
            self.assertFalse(c.needs_initial_setup())
            save_mail.assert_not_called()

    def test_setup_cannot_mark_different_installation_complete(self):
        with mock.patch.object(c, 'installation_id', return_value='first'), \
             mock.patch.object(c, 'mail_summary', return_value={'ok': True}), \
             mock.patch.object(c.mail, 'load_mail_config', return_value={}):
            wizard = c.InitialSetupDialog(self.root)
            wizard.withdraw()
        wizard.code.set('5678')
        wizard.confirm.set('5678')
        with mock.patch.object(c, 'installation_id', return_value='second'), \
             mock.patch.object(c, 'set_reply_code') as save_code:
            wizard.on_next()
            self.assertFalse(wizard.completed)
            save_code.assert_not_called()
        wizard.update_idletasks()
        wizard.destroy()

    def test_setup_resumes_saved_code_without_reentering_or_enabling_protection(self):
        with mock.patch.object(c, 'mail_summary', return_value={'ok': True}), \
             mock.patch.object(c.mail, 'load_mail_config', return_value={'account': 'u@qq.com', 'recipient': 'u@qq.com'}):
            wizard = c.InitialSetupDialog(self.root)
            wizard.withdraw()
            wizard.on_next()
            wizard.code.set('5678')
            wizard.confirm.set('5678')
            with mock.patch.object(c, 'set_local_key', return_value={'ok':False, 'error':'retry'}):
                wizard.on_next()
            self.assertFalse(wizard.completed)
            with mock.patch.object(c.messagebox, 'askyesno', return_value=True):
                wizard.on_close()
            resumed = c.InitialSetupDialog(self.root)
            resumed.withdraw()
            self.assertEqual(resumed.step, 1)
            self.assertEqual(resumed.code.get(), '')
            resumed.on_back()
            resumed.on_next()
            resumed.on_next()
            self.assertTrue(resumed.completed)
            self.assertFalse(c.sc.load_state().get('armed'))
            self.assertEqual(c.sc.load_config()['reply_code'], '5678')

    def test_skip_discards_draft_resumes_and_finishes_without_mail(self):
        with mock.patch.object(c, 'save_mail_settings') as save, mock.patch.object(
                c.mail, 'test_connection') as connect, mock.patch.object(c, '_run_cli') as cli:
            wizard = c.InitialSetupDialog(self.root)
            wizard.withdraw()
            wizard.account.set('partial@example.test')
            wizard.auth.set('discard-this')
            wizard.skip_btn.invoke()
            self.assertEqual(wizard.step, 1)
            self.assertFalse(wizard.auth.get())
            self.assertFalse(wizard.account.get())
            wizard.destroy()
            w = c.InitialSetupDialog(self.root)
            w.withdraw()
            self.assertEqual(w.step, 1)
            w.on_back()
            w.on_skip()
            w.code.set('667788')
            w.confirm.set('667788')
            w.on_next()
            self.assertTrue(w.completed)
            self.assertFalse(c.needs_initial_setup())
            self.assertFalse(c.mail.config_path().exists())
            self.assertFalse(c.mail.secret_path().exists())
            self.assertTrue(c.snapshot()['local_only'])
            self.assertFalse(c.sc.load_state().get('armed'))
            self.assertNotIn('discard-this', w.progress_path.read_text(encoding='utf8'))
            save.assert_not_called()
            connect.assert_not_called()
            cli.assert_not_called()

    def test_blank_fields_leave_remote_reply_disabled(self):
        with mock.patch.object(c.mail,'load_mail_config',return_value={}):
            wizard=c.InitialSetupDialog(self.root)
            wizard.withdraw()
            wizard.on_skip()
            self.assertIn("无法远程应答", wizard.code_hint.cget("text"))
            wizard.on_next()
            self.assertTrue(wizard.completed)
            self.assertEqual(sc.load_config()["reply_code"],"")
            self.assertFalse(c.needs_initial_setup())
            self.assertFalse(sc.load_state().get("armed"))
        with mock.patch.object(c.messagebox,"askyesno") as ask, mock.patch.object(c.mail,"config_path") as cfg:
            cfg.return_value.exists.return_value=True
            self.app._on_arm_done({"ok":True,"channels":{"mail":{"ok":False,"initializing":True}}})
            ask.assert_not_called()

    def test_skip_retains_existing_profile_and_real_mail_warnings(self):
        c.sc.write_json_atomic(c.mail.config_path(), {'account': 'u@example.test'})
        before = c.mail.config_path().read_bytes()
        w = c.InitialSetupDialog(self.root)
        w.withdraw()
        w.auth.set('draft')
        w.skip_btn.invoke()
        w.code.set('5867')
        w.confirm.set('5867')
        w.on_next()
        self.assertTrue(w.completed)
        self.assertEqual(before, c.mail.config_path().read_bytes())
        self.assertFalse(c.snapshot()['local_only'])
        with mock.patch.object(c.messagebox, 'askyesno', return_value=True) as ask:
            self.app._on_arm_done({'ok':True}, True)
            ask.assert_called_once()

    def test_no_duplicate_mail_warning_only_for_explicit_local_choice(self):
        snap = dict(c.snapshot(), local_only=True, dry_run=False)
        self.assertIn("仅本机", c.arm_confirmation(snap))
        self.assertFalse(c.home_presentation(snap, {'ok':False})['warning'])
        with mock.patch.object(c.messagebox, 'askyesno', return_value=True) as ask:
            self.app._on_arm_done({'ok':True}, True)
            ask.assert_not_called()
            self.app._on_arm_done({'ok':True})
            ask.assert_called_once()

    def test_both_arm_buttons_and_cancel(self):
        snap = dict(c.snapshot(), grace_seconds=47)
        with mock.patch.object(c,'snapshot',return_value=snap.copy()), mock.patch.object(
                c,'ArmConfirmDialog') as dialog, mock.patch.object(self.app, '_bg') as bg, mock.patch.object(
                c,'mark_console_action') as mark:
            dialog.return_value.result = False
            self.app.btn_immediate.invoke()
            bg.assert_not_called()
            mark.assert_not_called()
            dialog.return_value.result = True
            self.app.btn_immediate.invoke()
            self.assertIn('立即进入警戒', dialog.call_args.args[1])
            self.assertNotIn('47 秒', dialog.call_args.args[1])
            self.assertEqual(bg.call_args.args[0], ['arm', '--immediate'])
            with mock.patch.object(c,'snapshot',return_value=snap):
                self.app.btn_arm.invoke()
            self.assertIn('47 秒', dialog.call_args.args[1])
            self.assertEqual(bg.call_args.args[0], ['arm'])

    def test_primary_buttons_gate_and_restore_together(self):
        for key in ('config_problem', 'armed'):
            self.app._render(dict(c.snapshot(), **{key:True}))
            for button in (self.app.btn_arm,self.app.btn_immediate):
                self.assertEqual(str(button.cget('state')), 'disabled')
                self.assertEqual(bool(button.winfo_manager()), key != 'armed')
        self.app._render(c.snapshot())
        self.assertTrue(self.app.btn_immediate.winfo_manager())
        self.app._refresh_failed()
        self.assertEqual(str(self.app.btn_immediate.cget('state')), 'disabled')
        self.app._busy = True
        self.app._render(c.snapshot())
        self.assertEqual(str(self.app.btn_immediate.cget('state')), 'disabled')
        self.app._busy = False

    def test_stale_immediate_flag_does_not_change_next_normal_countdown(self):
        c.sc.save_state(dict(armed=False, immediate_arm=True))
        c.sc.write_json_atomic(c.sc.CONFIG_PATH, dict(grace_seconds=41))
        self.assertEqual(c.snapshot()['grace_seconds'],41)
        self.assertFalse(c.snapshot()['immediate_arm'])

    def test_small_wizard_footer_and_field_access(self):
        w = c.InitialSetupDialog(self.root)
        w.attributes('-alpha', 0)
        w.geometry('450x390')
        w.update()
        self.assertTrue(w.skip_btn.winfo_viewable())
        self.assertLess(w.skip_btn.winfo_rootx()+w.skip_btn.winfo_width(), w.next_btn.winfo_rootx())
        w.skip_btn.invoke()
        w.update()
        w.confirm_entry.focus_force()
        w.update()
        self.assertLess(w.confirm_entry.winfo_rooty()+w.confirm_entry.winfo_height(), w.next_btn.winfo_rooty())
        self.assertTrue(w.next_btn.winfo_viewable())
        w.destroy()

    def test_readonly_guide_can_be_reopened_while_armed_without_writes_or_actions(self):
        self.armed_state()
        with mock.patch.object(c.sc, 'write_json_atomic') as write, \
             mock.patch.object(c, '_run_cli') as cli, \
             mock.patch.object(c.mail, 'test_connection') as network:
            self.app.on_guide()
            dialog = self.app._guide
            dialog.withdraw()
            self.app.on_guide()
            self.assertIs(dialog, self.app._guide)
            for _ in range(5):
                dialog.next()
            self.assertEqual(dialog.step, 5)
            self.assertIn('关闭窗口不等于解除保护', dialog.body.get('1.0', 'end'))
            dialog.geometry('560x420')
            dialog.deiconify()
            dialog.update()
            for button in (dialog.next_button, dialog.back_button):
                self.assertLess(button.winfo_rooty() + button.winfo_height(),
                                dialog.winfo_rooty() + dialog.winfo_height() + 1)
            dialog.body.focus_force()
            dialog.body.event_generate('<Tab>')
            dialog.update()
            self.assertNotEqual(dialog.focus_get(), dialog.body)
            dialog.back()
            self.assertEqual(dialog.step, 4)
            dialog.destroy()
            self.app.on_guide()
            reopened = self.app._guide
            reopened.withdraw()
            self.assertEqual(reopened.step, 0)
            reopened.destroy()
            write.assert_not_called()
            cli.assert_not_called()
            network.assert_not_called()
        self.assertTrue(c.sc.load_state()['armed'])

    def test_setup_does_not_save_code_if_protection_starts_during_wizard(self):
        with mock.patch.object(c.mail, 'load_mail_config', return_value={}):
            wizard = c.InitialSetupDialog(self.root)
            wizard.withdraw()
            wizard.on_skip()
            wizard.code.set('5678')
            wizard.confirm.set('5678')
            self.armed_state()
            with mock.patch.object(c, 'set_reply_code') as save_code:
                wizard.on_next()
                save_code.assert_not_called()
            self.assertIn('先解除', wizard.feedback.cget('text'))
            wizard.destroy()

    def test_mail_form_entries_accept_click_and_input_in_their_actual_container(self):
        self.root.attributes('-alpha', 1)
        self.root.deiconify()
        self.pump(0.2)
        with mock.patch.object(c.mail, 'load_mail_config', return_value={}), \
             mock.patch.object(c.mail, 'status', return_value={}), \
             mock.patch.object(c, 'save_mail_settings', return_value={'ok': True}) as save:
            dialog = c.MailSettingsDialog(self.root)
            dialog.attributes('-alpha', 1)
            dialog.geometry('760x740+40+40')
            dialog.deiconify()
            dialog.lift()
            self.pump(0.2)
            for key, page_index in [('account', 0), ('sender_name', 0), ('recipient', 1), ('ack_account', 1)]:
                page, canvas = dialog._pages[page_index]
                notebook = canvas.master.master
                notebook.select(page_index)
                canvas.yview_moveto(0)
                self.pump(0.08)
                entry = dialog.form_entries[key]
                self.assertEqual(str(entry.master), str(entry.grid_info()['in']))
                x = entry.winfo_rootx() + entry.winfo_width() // 2
                y = entry.winfo_rooty() + entry.winfo_height() // 2
                # Local geometry is deterministic while the user uses other apps.
                # Global winfo_containing also hit-tests unrelated desktop windows.
                self.assertTrue(entry.winfo_viewable())
                self.assertIn(entry.identify(entry.winfo_width() // 2, entry.winfo_height() // 2),
                              ('textarea', 'field', 'padding'))
                self.assertGreaterEqual(y, canvas.winfo_rooty())
                self.assertLess(y, canvas.winfo_rooty() + canvas.winfo_height())
                entry.event_generate('<Button-1>', x=8, y=8)
                dialog.update()
                entry.delete(0, 'end')
                entry.insert(0, 'imap-test@example.com' if key == 'ack_account' else 'test@example.com')
                self.assertEqual(dialog.vars[key].get(), entry.get())
            self.assertTrue(dialog.on_save())
            self.assertEqual(save.call_args.args[0]['ack_account'], 'imap-test@example.com')
            dialog.destroy()

    def test_mail_accounts_can_be_created_switched_and_disabled_without_losing_fields(self):
        c.mail.save_mail_config({'account': 'one@example.com', 'enabled': False})
        dialog = c.MailSettingsDialog(self.root)
        dialog.withdraw()
        dialog.on_new_account()
        second = dialog.account_id
        self.assertNotEqual(second, 'default')
        self.assertEqual(len(c.mail.list_accounts()), 2)
        dialog.vars['account'].set('two@example.com')
        with mock.patch.object(c.messagebox, 'askyesnocancel', return_value=False):
            dialog.account_choice.current(0)
            dialog._select_account()
        self.assertEqual(dialog.account_id, 'default')
        self.assertEqual(dialog.vars['account'].get(), 'one@example.com')
        dialog.vars['sender_name'].set('pending display name')
        dialog.enabled_var.set(False)
        dialog._toggle_account()
        self.assertEqual(dialog.vars['sender_name'].get(), 'pending display name')
        self.assertFalse(c.mail.list_accounts()[0]['enabled'])
        dialog.destroy()

    def test_mail_save_reports_result_even_when_nothing_changed(self):
        c.mail.save_mail_config({'account': 'one@example.com', 'enabled': False})
        dialog = c.MailSettingsDialog(self.root)
        dialog.withdraw()
        self.assertTrue(dialog.on_save())
        self.assertIn('没有需要保存', dialog.save_banner.cget('text'))
        self.assertTrue(dialog.save_banner.winfo_manager())
        dialog.destroy()

    def test_empty_code_save_reports_instead_of_silence(self):
        with mock.patch.object(c.messagebox, 'showinfo') as info:
            self.app.code_var.set('')
            self.app.on_save_code()
        self.assertTrue(info.called)
        self.assertIn('请输入', self.app.code_state.cget('text'))

    def test_mail_dialog_deletes_and_clears_the_selected_account(self):
        c.mail.save_mail_config({'account': 'one@example.com', 'enabled': False})
        dialog = c.MailSettingsDialog(self.root)
        dialog.withdraw()
        dialog.on_new_account()
        self.assertEqual(len(c.mail.list_accounts()), 2)
        with mock.patch.object(c.messagebox, 'askyesno', return_value=True):
            dialog.on_delete_account()
        self.assertEqual([row['id'] for row in c.mail.list_accounts()], ['default'])
        self.assertEqual(dialog.account_id, 'default')
        self.assertEqual(dialog.vars['account'].get(), 'one@example.com')
        with mock.patch.object(c.messagebox, 'askyesno', return_value=True):
            dialog.on_clear_account()
        self.assertFalse(c.mail.list_accounts()[0]['enabled'])
        self.assertEqual(dialog.vars['account'].get(), '')
        dialog.destroy()


if __name__ == '__main__':
    unittest.main()
