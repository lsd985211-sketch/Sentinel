"""Input hook, alarm ordering and blackout lease regression; no live side effects."""
import ctypes
import os
import threading
import time
from datetime import timedelta
from unittest import mock

from test_sentinel import Base
import sentinel_core as core
import sentinel_common as sc
import sentinel_console as console
import sentinel_blackout as blackout


class BlackoutTests(Base):
    def test_cli_to_input_rule_and_blackout_for_both_buttons(self):
        import sentinel_cli as cli
        import sentinel_ack as ack
        from contextlib import redirect_stdout
        import io
        sc.write_json_atomic(sc.CONFIG_PATH, dict(grace_seconds=30))
        event = dict(kind="input", device="mouse", action="click", fg="untrusted.exe")
        with mock.patch.object(ack, "inbox_watermark", return_value={"ok":False}), \
             mock.patch.object(cli.subprocess, "Popen") as spawn, \
             mock.patch.object(cli.time, "sleep"), redirect_stdout(io.StringIO()):
            spawn.return_value.pid = 23456
            spawn.return_value.poll.return_value = None
            for immediate in (True, False):
                sc.save_state({"armed":False})
                self.assertEqual(cli.do_arm(["--immediate"] if immediate else []), 0)
                state = sc.load_state()
                self.assertEqual(state["immediate_arm"], immediate)
                agent = core.SentinelCore()
                agent.config = sc.load_config()
                agent.state = state
                self.assertEqual(blackout.grace_seconds(state, agent.config), 0 if immediate else 30)
                with mock.patch.object(agent, "_on_lock_screen", return_value=False):
                    outcome = agent.judge(dict(event, ts=sc.iso()))
                if immediate:
                    self.assertEqual(outcome[0], "R1")
                else:
                    self.assertIsNone(outcome)
                self.assertEqual(sc.load_config()["grace_seconds"], 30)

    def test_grace_input_processed_after_deadline_is_still_exempt(self):
        agent = self.make_agent()
        agent.config['grace_seconds'] = 30
        agent.state['armed_at'] = sc.iso(sc.now() - timedelta(seconds=35))
        event = dict(kind='input',device='mouse',action='click',fg='untrusted.exe',
                     ts=sc.iso(sc.now() - timedelta(seconds=10)))
        self.assertIsNone(agent.judge(event))
        self.assertEqual(agent.judge(dict(event,ts=sc.iso()))[0], 'R1')

    def test_default_off_and_setting_rejects_armed_changes(self):
        self.assertFalse(sc.DEFAULT_CONFIG['blackout_on_arm'])
        sc.write_json_atomic(sc.CONFIG_PATH, {'custom': 123})
        self.assertTrue(console.set_blackout_enabled(True)['ok'])
        self.assertEqual(sc.read_json(sc.CONFIG_PATH), {'custom': 123, 'blackout_on_arm': True})
        self.armed_state()
        self.assertFalse(console.set_blackout_enabled(False)['ok'])
        self.assertTrue(sc.read_json(sc.CONFIG_PATH)['blackout_on_arm'])

    def test_every_mouse_button_reaches_actual_hook_and_r1(self):
        agent = self.make_agent()
        cases = [(0x201, 0, 'left'), (0x202, 0, 'left'), (0x204, 0, 'right'),
                 (0x205, 0, 'right'), (0x207, 0, 'middle'), (0x208, 0, 'middle'),
                 (0x20B, 1 << 16, 'x1'), (0x20C, 1 << 16, 'x1'),
                 (0x20B, 2 << 16, 'x2'), (0x20C, 2 << 16, 'x2'),
                 (0x20A, 120 << 16, 'vertical'), (0x20E, 120 << 16, 'horizontal')]
        with mock.patch.object(core.user32, 'SetWindowsHookExW', return_value=123), \
             mock.patch.object(core.user32, 'CallNextHookEx', return_value=0), \
             mock.patch.object(core, 'foreground_process', return_value=('untrusted.exe', 987654)):
            agent._install_hooks()
            for message, data, expected in cases:
                with self.subTest(message=message, expected=expected):
                    value = core.MSLLHOOKSTRUCT()
                    value.mouseData = data
                    agent._hookproc_ref(0, message, ctypes.addressof(value))
                    events = agent.events.drain()
                    self.assertEqual(len(events), 1)
                    event = events[0]
                    self.assertEqual(event.get('button') or event.get('axis'), expected)
                    self.assertEqual(agent.judge(event)[:2], ('R1', 'S2'))
                    value.flags = core.LLMHF_INJECTED
                    agent._hookproc_ref(0, message, ctypes.addressof(value))
                    self.assertIsNone(agent.judge(agent.events.drain()[0]))

    def test_shell_flyout_detection_and_dismiss_budget(self):
        self.assertTrue(blackout.is_shell_flyout('SearchHost.exe'))
        self.assertTrue(blackout.is_shell_flyout('StartMenuExperienceHost.exe'))
        self.assertTrue(blackout.is_shell_flyout('ShellExperienceHost.exe'))
        self.assertTrue(blackout.is_shell_flyout('explorer.exe', 'XamlExplorerHostIslandWindow'))
        self.assertFalse(blackout.is_shell_flyout('explorer.exe', 'CabinetWClass'))
        self.assertFalse(blackout.is_shell_flyout('notepad.exe'))
        agent = self.make_agent()
        with mock.patch.object(agent.blackout, '_shell_flyout_foreground', return_value=True), \
             mock.patch.object(agent, 'send_escape') as send:
            for _ in range(6):
                agent.blackout._dismiss_at = 0.0
                agent.blackout._dismiss_shell_flyout()
        self.assertEqual(send.call_count, 4)

    def test_blackout_input_never_whitelisted_but_motion_and_injected_stay_exempt(self):
        agent = self.make_agent()
        event = dict(kind='input', device='mouse', action='click', fg='python.exe', blackout_input=True)
        self.assertEqual(agent.judge(event)[:2], ('R1', 'S2'))
        self.assertIsNone(agent.judge(dict(event, action='move')))
        self.assertIsNone(agent.judge(dict(event, injected=True)))
        agent.state['locked'] = True
        self.assertIsNone(agent.judge(event))

    def test_only_controlled_foreground_is_exempt(self):
        agent = self.make_agent()
        agent.blackout.pid = 1234
        agent.blackout.proc = mock.Mock()
        agent.blackout.proc.poll.return_value = None
        self.assertIsNone(agent.judge(dict(kind='foreground', fg='SentinelBlackout.exe', fg_pid=1234)))
        self.assertEqual(agent.judge(dict(kind='foreground', fg='SentinelBlackout.exe', fg_pid=5678))[0], 'R5')
        self.assertEqual(agent.judge(dict(kind='input', fg='SentinelBlackout.exe', fg_pid=1234, device='keyboard'))[0], 'R1')

    def test_removal_precedes_capture_and_lock(self):
        agent = self.make_agent()
        agent.config.update(capture_on_alarm=True, lock_on_alarm=True)
        order = []
        with mock.patch.object(agent.blackout, 'stop', side_effect=lambda reason: order.append('clear') or True), \
             mock.patch.object(core.capture, 'capture_screen', side_effect=lambda *a, **kw: order.append('capture') or {'ok': False}), \
             mock.patch.object(agent, '_lock', side_effect=lambda *a, **kw: order.append('lock')):
            agent.open_incident('R1', 'S2', 'test')
        self.assertEqual(order, ['clear', 'capture', 'lock'])

    def test_queued_overlay_transitions_remain_exempt_after_exit(self):
        agent = self.make_agent()
        agent.blackout.pid = 1234
        agent.blackout.previous_pid = 4321
        agent.blackout.proc = mock.Mock()
        agent.blackout.proc.poll.return_value = None
        agent._push_foreground('SentinelBlackout.exe', 1234)
        agent._push_foreground('untrusted.exe', 4321)
        agent.blackout.proc.poll.return_value = 0
        agent.blackout.return_until = 0
        for event in agent.events.drain():
            self.assertIsNone(agent.judge(event))
        agent._push_foreground('another.exe', 9999)
        self.assertEqual(agent.judge(agent.events.drain()[0])[0], 'R5')

    def test_failed_removal_skips_black_capture_without_blocking_lock(self):
        agent = self.make_agent()
        agent.config.update(capture_on_alarm=True, lock_on_alarm=True)
        with mock.patch.object(agent.blackout, 'stop', return_value=False), \
             mock.patch.object(core.capture, 'capture_screen') as capture, \
             mock.patch.object(agent, '_lock') as lock:
            agent.open_incident('R1', 'S2', 'test')
        capture.assert_not_called()
        lock.assert_called_once()

    def test_dry_run_never_launches_helper(self):
        agent = self.make_agent()
        agent.config['blackout_on_arm'] = True
        with mock.patch.object(blackout.subprocess, 'Popen') as popen:
            agent.blackout.start()
        popen.assert_not_called()
        self.assertEqual(blackout.status(agent.session)['reason'], 'dry_run')

    def test_restart_does_not_repeat_blackout_in_same_arm(self):
        agent = self.make_agent()
        sc.write_json_atomic(sc.SENTINEL_DIR / 'blackout-status.json', dict(session=agent.session, attempted=True))
        with mock.patch.object(blackout.subprocess, 'Popen') as popen:
            agent.blackout._run()
        popen.assert_not_called()

    def test_stopping_without_child_never_touches_standalone(self):
        agent = self.make_agent()
        with mock.patch.object(blackout.subprocess, 'Popen') as popen:
            self.assertTrue(agent.blackout.stop('disarm'))
            agent.blackout._launch()
        popen.assert_not_called()

    def test_stop_only_kills_owned_handle_when_unresponsive(self):
        agent = self.make_agent()
        proc = agent.blackout.proc = mock.Mock()
        proc.poll.return_value = None
        proc.wait.side_effect = [blackout.subprocess.TimeoutExpired('helper', .35), 0]
        self.assertTrue(agent.blackout.stop('alarm'))
        proc.kill.assert_called_once()
        proc.stdin.write.assert_called_once_with('STOP\n')

    def test_waiting_disarm_never_launches(self):
        agent = self.make_agent()
        sc.save_state(dict(agent.state, armed=False))
        with mock.patch.object(blackout.subprocess, 'Popen') as popen:
            agent.blackout._run()
        popen.assert_not_called()

    def test_confirmation_explains_blackout(self):
        text = console.arm_confirmation({'blackout_on_arm': True, 'grace_seconds': 30})
        self.assertIn('30 秒', text)
        self.assertIn('黑屏', text)
        self.assertIn('点击', text)

    def test_blackout_grace_respects_immediate_arm(self):
        self.assertEqual(blackout.grace_seconds({'immediate_arm': True}, {'grace_seconds': 30}), 0)
        self.assertEqual(blackout.grace_seconds({}, {'grace_seconds': 30}), 30)
        self.assertEqual(blackout.grace_seconds({'immediate_arm': False}, {'grace_seconds': 0}), 0)

    def test_immediate_arm_launches_blackout_without_waiting_for_leave_time(self):
        agent = self.make_agent()
        agent.config.update(blackout_on_arm=True, grace_seconds=30)
        # 刚启用 1 秒：如果不是立即警备，黑屏必须继续等 30 秒。
        self.armed_state(minutes_ago=0, immediate_arm=True)
        agent._hooks = [mock.Mock(), mock.Mock()]
        launched = []
        def launch():
            launched.append(time.monotonic())
            agent.blackout.disabled.set()
        with mock.patch.object(agent, '_probe_locked', return_value=False), \
             mock.patch.object(agent.blackout, '_launch', side_effect=launch):
            worker = threading.Thread(target=agent.blackout._run, daemon=True)
            worker.start()
            self.assertTrue(self.wait_for(lambda: bool(launched), timeout=2.0))
            worker.join(timeout=1.0)
        self.assertTrue(launched)

    def test_leave_countdown_still_delays_blackout(self):
        agent = self.make_agent()
        agent.config.update(blackout_on_arm=True, grace_seconds=30)
        self.armed_state(minutes_ago=0)
        agent._hooks = [mock.Mock(), mock.Mock()]
        launched = []
        with mock.patch.object(agent, '_probe_locked', return_value=False), \
             mock.patch.object(agent.blackout, '_launch',
                               side_effect=lambda: launched.append(True)):
            worker = threading.Thread(target=agent.blackout._run, daemon=True)
            worker.start()
            self.wait_for(lambda: False, timeout=0.5)
            agent.blackout.disabled.set()
            worker.join(timeout=1.0)
        self.assertFalse(launched)

    def test_wake_input_and_matching_release_do_not_reach_underlying_app(self):
        agent = self.make_agent()
        for down, up, data in [(0x201,0x202,0),(0x204,0x205,0),(0x207,0x208,0),
                               (0x20B,0x20C,1<<16),(0x20B,0x20C,2<<16)]:
            agent.blackout.visible = True
            self.assertTrue(agent._blackout_swallow(down, data=data))
            self.assertTrue(agent.blackout.wake.is_set())
            agent.blackout.visible = False
            self.assertTrue(agent._blackout_swallow(up, data=data))
            self.assertFalse(agent._blackout_swallow(down, data=data))
        agent.blackout.visible = True
        self.assertFalse(agent._blackout_swallow(0x200))
        self.assertTrue(agent._blackout_swallow(0x100, key=65))
        agent.blackout.visible = False
        self.assertTrue(agent._blackout_swallow(0x101, key=65))
        self.assertFalse(agent._blackout_swallow(0x100, key=65))
