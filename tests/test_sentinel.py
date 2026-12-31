#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""哨兵自检：白名单/合成输入、R1–R6 判定、双面 OR 结算、超时锁屏、幂等、应答解析。

全程 SENTINEL_DRY_RUN=1：**绝不真锁屏、绝不动计划任务**；
所有路径重定向到临时目录：**不碰真实的 state/evidence**；
notify 与 ack 的网络面被替换为桩，**不会发真实邮件**。
"""
from __future__ import annotations

import os
import json
import hashlib
import io
import contextlib
import shutil
import sys
import tempfile
import time
import unittest
from datetime import timedelta
from pathlib import Path
from unittest import mock

os.environ["SENTINEL_DRY_RUN"] = "1"

HERE = Path(__file__).resolve().parent
SENT = HERE.parent
sys.path.insert(0, str(SENT))

import sentinel_common as sc  # noqa: E402
import sentinel_mail as mail  # noqa: E402
import sentinel_ack as ak  # noqa: E402
import sentinel_notify as notify  # noqa: E402
import sentinel_core as core  # noqa: E402
import sentinel_lock as lk  # noqa: E402
import sentinel_console as console  # noqa: E402
import sentinel_watchdog as wd  # noqa: E402
import sentinel_cli as cli  # noqa: E402
import sentinel_system_guard as guard  # noqa: E402
import sentinel_beep as beepmod  # noqa: E402
import sentinel_paths as paths  # noqa: E402
import sentinel_deps as deps  # noqa: E402
import sentinel_launch as launch  # noqa: E402
import sentinel_logging as logmod  # noqa: E402
import sentinel_camsetup as camsetup  # noqa: E402


class Base(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="sentinel-test-"))
        sc.SENTINEL_DIR = self.tmp
        sc.EVIDENCE_DIR = self.tmp / "evidence"
        sc.EVIDENCE_DIR.mkdir()
        sc.STATE_PATH = self.tmp / "state.json"
        sc.CONFIG_PATH = self.tmp / "sentinel_config.json"
        sc.WHITELIST_PATH = self.tmp / "whitelist.json"
        sc.HEARTBEAT_PATH = self.tmp / "core-heartbeat.json"
        core.SECURITY_FEED_DIR = self.tmp / "programdata"
        self.session = "ARM-TEST-0001"
        # 测试会替换模块级函数做桩；必须逐个测试复原，否则补丁会泄漏到后续用例
        self._orig = {
            "scan_mail": ak.scan_mail,
            "_imap_login": ak._imap_login,
            "notify_incident": core.notify.notify_incident,
            "send_plain_mail": core.notify.send_plain_mail,
            "capture_screen": core.capture.capture_screen,
            "capture_webcam": core.capture.capture_webcam,
            "start_webcam": core.capture.start_webcam,
            "collect_webcam": core.capture.collect_webcam,
            "list_uncovered_usb_interfaces": core.list_uncovered_usb_interfaces,
            "connected_devices": core.device_inventory.connected_devices,
        }

    def tearDown(self) -> None:
        ak.scan_mail = self._orig["scan_mail"]
        ak._imap_login = self._orig["_imap_login"]
        core.notify.notify_incident = self._orig["notify_incident"]
        core.notify.send_plain_mail = self._orig["send_plain_mail"]
        core.capture.capture_screen = self._orig["capture_screen"]
        core.capture.capture_webcam = self._orig["capture_webcam"]
        core.capture.start_webcam = self._orig["start_webcam"]
        core.capture.collect_webcam = self._orig["collect_webcam"]
        core.list_uncovered_usb_interfaces = self._orig["list_uncovered_usb_interfaces"]
        core.device_inventory.connected_devices = self._orig["connected_devices"]
        shutil.rmtree(self.tmp, ignore_errors=True)

    # ---- 帮助器
    def wait_for(self, pred, timeout: float = 5.0) -> bool:
        end = time.time() + timeout
        while time.time() < end:
            if pred():
                return True
            time.sleep(0.02)
        return False

    def armed_state(self, minutes_ago: int = 5, **extra):
        st = {"armed": True, "session": self.session,
              "armed_at": sc.iso(sc.now() - timedelta(minutes=minutes_ago)),
              "config_hash": "", "locked": False, "unsettled": 0, "last_alert": {},
              "paused_tasks": {}}
        st.update(extra)
        sc.save_state(st)
        return st

    def make_agent(self):
        self.armed_state()
        a = core.SentinelCore()
        a.config = sc.load_config()
        a.state.update(owner_sid="S-1-test",windows_session=42,owner_user=os.environ["USERNAME"],
                       last_lock={"at":sc.iso(), "reason":"session_lock","ok":True})
        a.config["grace_seconds"] = 60
        a.config["security_log_enabled"] = False   # 测试不跑 PowerShell
        # 测试绝不真的拉起 MSIX 抓拍器/截屏；需要的用例显式打开并打桩
        a.config["capture_on_alarm"] = False
        a.config["capture_webcam"] = False
        # 桩：应答面不进行网络/子进程访问；告警与补发不真发
        self._mail_answers = {}
        ak.scan_mail = lambda cfg, incs, since, uidv="": (dict(self._mail_answers), since, uidv, "")
        core.notify.notify_incident = lambda inc, cfg, **k: {"mail": {"status": "stub"}}
        core.notify.send_plain_mail = lambda *a, **k: {"status": "sent", "message_id": "stub"}
        core.list_uncovered_usb_interfaces = lambda api=None: []
        core.device_inventory.connected_devices = lambda: []
        return a


    def bind_reply(self, a, inc=None):
        mail.save_mail_config(dict(account="test@example.invalid",recipient="test@example.invalid",enabled=True))
        sc.write_json_atomic(sc.CONFIG_PATH, {"reply_code":"00456789"})
        a.config["reply_code"]="00456789"
        t = inc.get("ticket") if inc else a._ticket
        if not t:
            t = inc["ticket"] = core.auth.ticket("A",self.session,time.time()+100,inc["token"])
        t["routes"] = core.auth.targets()
        core.auth.remember(t,"default","<orig@x>",delivered=True)
        self._mail_answers = {t["token"]:[dict(face="mail",verdict="allow",ref=t["ref"],account_id="default",
            source="default/1/9",received=min(t["deadline"],time.time()))]}
        return t


class TestJudge(Base):
    def test_synthetic_input_exempt(self):
        a = self.make_agent()
        self.assertIsNone(a.judge({"kind": "input", "injected": True, "fg": "notepad.exe"}))

    def test_whitelisted_process_exempt(self):
        a = self.make_agent()
        a.config["whitelist_processes"] = ["demo.exe"]
        self.assertIsNone(a.judge({"kind": "input", "injected": False, "fg": "demo.exe"}))

    def test_human_input_hits_R1(self):
        a = self.make_agent()
        v = a.judge({"kind": "input", "injected": False, "fg": "chrome.exe"})
        self.assertIsNotNone(v)
        self.assertEqual(v[0], "R1")
        self.assertEqual(v[1], "S2")

    def test_grace_period_suppresses(self):
        a = self.make_agent()
        st = sc.load_state()
        st["armed_at"] = sc.iso(sc.now())
        sc.save_state(st)
        a.state = sc.load_state()
        self.assertIsNone(a.judge({"kind": "input", "injected": False, "fg": "chrome.exe"}))

    def test_mouse_move_is_not_intrusion(self):
        """单纯鼠标移动（桌面振动/光电抖动）不应触发锁屏。"""
        a = self.make_agent()
        v = a.judge({"kind": "input", "device": "mouse", "action": "move",
                     "injected": False, "fg": "chrome.exe"})
        self.assertIsNone(v)

    def test_mouse_click_is_intrusion(self):
        a = self.make_agent()
        v = a.judge({"kind": "input", "device": "mouse", "action": "click",
                     "injected": False, "fg": "chrome.exe"})
        self.assertEqual(v[0], "R1")

    def test_lock_screen_click_is_not_intrusion(self):
        """锁屏界面的点击 = 主人输密码解锁，不能判 R1（2026-10-27 二次报警回归）。"""
        a = self.make_agent()
        for fg in ("LockApp.exe", r"C:\Windows\System32\LogonUI.exe"):
            self.assertIsNone(a.judge({"kind": "input", "device": "mouse", "action": "click",
                                       "injected": False, "fg": fg, "fg_pid": 24652}))

    def test_keyboard_while_locked_is_not_intrusion(self):
        """已锁定（含刚解锁、解锁事件还没采到）时，输入不能被判 R1 再锁一次。"""
        a = self.make_agent()
        st = sc.load_state()
        st["locked"] = True
        sc.save_state(st)
        a.state = sc.load_state()
        self.assertIsNone(a.judge({"kind": "input", "device": "keyboard", "action": "key",
                                   "injected": False, "fg": "explorer.exe", "fg_pid": 11808}))

    def test_unlocked_keyboard_still_hits_R1(self):
        """未锁定时桌面键盘输入仍必须命中 R1（豁免范围不能扩大）。"""
        a = self.make_agent()
        v = a.judge({"kind": "input", "device": "keyboard", "action": "key",
                     "injected": False, "fg": "explorer.exe", "fg_pid": 11808})
        self.assertEqual((v[0], v[1]), ("R1", "S2"))

    def test_lock_screen_foreground_is_not_R5(self):
        a = self.make_agent()
        self.assertIsNone(a.judge({"kind": "foreground", "injected": False,
                                   "fg": "LockApp.exe", "fg_pid": 24652}))

    def test_device_rules(self):
        a = self.make_agent()
        v = a.judge({"kind": "device", "action": "arrival", "cls": "volume", "name": "USBSTOR\\Disk"})
        self.assertEqual(v[0], "R2")
        v = a.judge({"kind": "device", "action": "arrival", "cls": "hid", "name": "HID\\kbd"})
        self.assertEqual(v[0], "R3")
        # 手机(MTP/PTP)/相机/便携播放器走 WPD 接口类，必须和 U 盘一样按可移动设备判 R2，
        # 否则只订阅卷/HID 时插拔手机完全不会产生事件（2026-10-26 实测事故）。
        v = a.judge({"kind": "device", "action": "arrival", "cls": "portable",
                     "name": "\\\\?\\USB#VID_2717&PID_FF40#{6bdd1fc6-810f-11d0-bec7-08002be2092f}"})
        self.assertIsNotNone(v)
        self.assertEqual((v[0], v[1]), ("R2", "S2"))
        self.assertIsNone(a.judge({"kind": "device", "action": "removal", "cls": "volume", "name": "x"}))

    def test_portable_device_whitelist(self):
        a = self.make_agent()
        sc.write_json_atomic(sc.WHITELIST_PATH, {"devices": ["vid_2717&pid_ff40"]})
        self.assertIsNone(a.judge({"kind": "device", "action": "arrival", "cls": "portable",
                                   "name": "\\\\?\\USB#VID_2717&PID_FF40#{6bdd1fc6-810f-11d0-bec7-08002be2092f}"}))

    def test_device_whitelist(self):
        a = self.make_agent()
        sc.write_json_atomic(sc.WHITELIST_PATH, {"devices": ["my-usb-serial"]})
        self.assertIsNone(a.judge({"kind": "device", "action": "arrival", "cls": "volume",
                                   "name": "USBSTOR\\my-usb-serial"}))

    def test_audio_hid_refresh_does_not_raise_r3(self):
        """BT67 等音频设备的 HID 控制接口重连/刷新不是外接键鼠（2026-12-02 误报）。"""
        a = self.make_agent()
        raw = r'\\?\HID#VID_8087&PID_1024&MI_03#7&feed123&0&0000#{4d1e55b2-f16f-11cf-88cb-001111000030}'
        a._device_names = core.presentation.DeviceNames({}, [dict(
            id='USB\\VID_8087&PID_1024\\TESTSERIAL0001', name='BT67',
            kind='USB 音频设备', interfaces=[raw])])
        a._device_catalog_at = time.time()
        self.assertIsNone(a.judge({"kind": "device", "action": "arrival",
                                   "cls": "hid", "name": raw}))

    def test_device_summary_uses_inventory_label_not_raw_path(self):
        """非音频 HID 仍按 R3 报警，但文案必须是设备清单里的可读名称。"""
        a = self.make_agent()
        raw = r'\\?\hid#vid_24ae&pid_1412&mi_00#7&123abcde&0&0000#{4d1e55b2-f16f-11cf-88cb-001111000030}'
        a._device_names = core.presentation.DeviceNames({}, [dict(
            id='USB\\VID_24AE&PID_1412\\2607-54L', name='雷柏鼠标',
            kind='键盘＋鼠标复合设备', interfaces=[raw])])
        a._device_catalog_at = time.time()
        v = a.judge({"kind": "device", "action": "arrival", "cls": "hid", "name": raw})
        self.assertEqual((v[0], v[1]), ("R3", "S2"))
        self.assertIn("雷柏鼠标", v[2])
        self.assertNotIn("VID_", v[2])

    def test_unlock_is_notice_not_incident(self):
        """解锁必然已通过 Windows 凭据；判 S3 会让"锁屏超时后自己回来"的人 10 分钟后被反锁。"""
        a = self.make_agent()
        v = a.judge({"kind": "session", "event": "unlock"})
        self.assertEqual((v[0], v[1]), ("R4", "S1"))
        a.events.push("session", event="unlock")
        a.brain_once()
        self.assertEqual([i for i in a.incidents.values() if i["state"] == "OPEN"], [])

    def test_security_event_maps_to_R4(self):
        a = self.make_agent()
        # 4625 失败登录本身不触发锁屏（只用于锁屏期间的关机计数），
        # 否则 UAC 输错密码或后台服务失败会把正在用电脑的人锁在外面。
        self.assertIsNone(a.judge({"kind": "session", "event": "security",
                                   "eid": "4625", "summary": "登录失败"}))
        # 交互式登录（LogonType=2）同样是本人，通知级，不进 INCIDENT_OPEN
        v = a.judge({"kind": "session", "event": "security", "eid": "4624",
                     "logon_type": "2", "summary": "新登录"})
        self.assertEqual((v[0], v[1]), ("R4", "S1"))
        # 远程登录（LogonType=10）才是异常
        v = a.judge({"kind": "session", "event": "security", "eid": "4624",
                     "logon_type": "10", "summary": "远程登录"})
        self.assertEqual((v[0], v[1]), ("R4", "S3"))
        # 服务/网络/批处理登录（5/3/4）是后台活动，绝不能触发报警——
        # 采集器自己每分钟就是 LogonType=5，误判会导致每分钟锁屏一次。
        for lt in ("5", "3", "4", "8", "9", ""):
            self.assertIsNone(a.judge({"kind": "session", "event": "security", "eid": "4624",
                                       "logon_type": lt, "summary": "后台登录"}))
        # 4800（工作站被锁定）本身不是异常
        self.assertIsNone(a.judge({"kind": "session", "event": "security",
                                   "eid": "4800", "summary": "锁定"}))

    def test_S1_notice_only_no_incident(self):
        a = self.make_agent()
        v = a.judge({"kind": "foreground", "fg": "chrome.exe"})
        self.assertEqual(v[0], "R5")
        self.assertEqual(v[1], "S1")
        a.events.push("foreground", fg="chrome.exe")
        a.brain_once()
        # S1 只通知、不进 INCIDENT_OPEN
        self.assertEqual([i for i in a.incidents.values() if i["state"] == "OPEN"], [])


class TestPortableDevicePoll(Base):
    """手机/相机（WPD）：WM_DEVICECHANGE 不可靠，必须靠接口集合对账。"""

    def test_baseline_does_not_false_alarm(self):
        a = self.make_agent()
        orig = core.list_portable_interfaces
        try:
            core.list_portable_interfaces = lambda: ["dev-a"]
            a._wpd_next_poll = 0
            a._poll_portable_devices()            # 首轮只建基线
            self.assertEqual(a.events.drain(), [])
        finally:
            core.list_portable_interfaces = orig

    def test_arrival_after_baseline(self):
        a = self.make_agent()
        orig = core.list_portable_interfaces
        state = {"devs": ["dev-a"]}
        try:
            core.list_portable_interfaces = lambda: list(state["devs"])
            a._wpd_next_poll = 0
            a._poll_portable_devices()
            state["devs"] = ["dev-a", "dev-phone"]
            a._wpd_next_poll = 0
            a._poll_portable_devices()
            evs = a.events.drain()
            self.assertEqual(len(evs), 1)
            self.assertEqual((evs[0]["action"], evs[0]["cls"]), ("arrival", "portable"))
            self.assertEqual(evs[0]["source"], "wpd_poll")
            self.assertEqual(evs[0]["name"], "dev-phone")
        finally:
            core.list_portable_interfaces = orig

    def test_removal_is_recorded_but_not_intrusion(self):
        a = self.make_agent()
        orig = core.list_portable_interfaces
        state = {"devs": ["dev-a", "dev-phone"]}
        try:
            core.list_portable_interfaces = lambda: list(state["devs"])
            a._wpd_next_poll = 0
            a._poll_portable_devices()
            state["devs"] = ["dev-a"]
            a._wpd_next_poll = 0
            a._poll_portable_devices()
            evs = a.events.drain()
            self.assertEqual(len(evs), 1)
            self.assertEqual(evs[0]["action"], "removal")
            self.assertIsNone(a.judge(evs[0]))
        finally:
            core.list_portable_interfaces = orig

    def test_real_wpd_enumeration_shape(self):
        xs = core.list_portable_interfaces()
        self.assertIsInstance(xs, list)
        for x in xs:
            self.assertIsInstance(x, str)


class TestSettlement(Base):
    def test_or_allow_no_lock(self):
        a = self.make_agent()
        inc = {"incident_id": "INC-1", "token": "SENT-1", "rule_id": "R1", "severity": "S2",
               "summary": "x", "session": self.session, "created_at": sc.iso(), "state": "OPEN",
               "answers": []}
        a.incidents[inc["token"]] = inc
        a.settle(inc, ak.ALLOW, "mail", "回复即允许")
        self.assertEqual(inc["state"], "ALLOWED")
        self.assertFalse(sc.load_state().get("locked"))

    def test_deny_locks(self):
        a = self.make_agent()
        inc = {"incident_id": "INC-2", "token": "SENT-2", "rule_id": "R1", "severity": "S2",
               "summary": "x", "session": self.session, "created_at": sc.iso(), "state": "OPEN",
               "answers": []}
        a.incidents[inc["token"]] = inc
        a.settle(inc, ak.DENY, "local", "显式 L")
        # 计划状态机：DENIED ─▶ LOCK ─▶ LOCKED，终态即 LOCKED（拒绝信息另记）
        self.assertEqual(inc["state"], "LOCKED")
        self.assertEqual(inc.get("settled_by", {}).get("face"), "local")
        self.assertTrue(sc.load_state().get("locked"))
        ev = sc.EVIDENCE_DIR / self.session / "events.jsonl"
        self.assertIn("lock_dry_run", ev.read_text(encoding="utf-8"))

    def test_idempotent_single_settle(self):
        a = self.make_agent()
        inc = {"incident_id": "INC-3", "token": "SENT-3", "rule_id": "R1", "severity": "S2",
               "summary": "x", "session": self.session, "created_at": sc.iso(), "state": "OPEN",
               "answers": []}
        a.incidents[inc["token"]] = inc
        a.settle(inc, ak.ALLOW, "mail", "a")
        a.settle(inc, ak.DENY, "local", "b")  # 第二次应被幂等挡下
        self.assertEqual(inc["state"], "ALLOWED")
        self.assertFalse(sc.load_state().get("locked"))

    def test_lock_disabled_is_suppressed(self):
        """演练开关：lock_enabled=false 时绝不调用 LockWorkStation。"""
        orig_env = os.environ.pop("SENTINEL_DRY_RUN", None)
        orig_lock = lk.lock_workstation
        lk.lock_workstation = lambda: self.fail("lock_enabled=false 时不应调用锁屏")
        try:
            res = lk.do_lock(self.session, {"incident_id": "INC-X"},
                             {"lock_enabled": False, "pause_tasks_on_lock": []})
        finally:
            lk.lock_workstation = orig_lock
            if orig_env is not None:
                os.environ["SENTINEL_DRY_RUN"] = orig_env
        self.assertTrue(res.get("suppressed"))
        self.assertFalse(res.get("locked"))
        self.assertEqual(res.get("paused"), [])

    def test_core_suppressed_lock_does_not_mark_locked(self):
        a = self.make_agent()
        inc = {"incident_id": "INC-S", "token": "SENT-S", "rule_id": "R1", "severity": "S2",
               "summary": "x", "session": self.session, "created_at": sc.iso(), "state": "OPEN",
               "answers": []}
        a.incidents[inc["token"]] = inc
        orig = lk.do_lock
        lk.do_lock = lambda *args, **kwargs: {"locked": False, "suppressed": True}
        try:
            a._lock(inc, "timeout_no_allow")
        finally:
            lk.do_lock = orig
        self.assertFalse(sc.load_state().get("locked"))
        self.assertTrue((sc.load_state().get("last_lock") or {}).get("suppressed"))
        self.assertEqual(sc.load_state().get("unsettled"), 1)

    def test_own_window_exemption_requires_incident_or_action(self):
        """实机缺陷：控制台在前台时，整段键鼠输入被 PID 豁免静默吃掉。

        现在只有在"有工单要处理"或"刚点过控制台按钮的 60s 内"才豁免。
        """
        a = self.make_agent()

        class FakeProc:
            pid = 12345

        a.responder_proc = FakeProc()
        ev = {"kind": "input", "device": "keyboard", "injected": False,
              "fg": "pythonw.exe", "fg_pid": 12345}
        # 没有工单：应答器前台也不再豁免
        self.assertEqual(a.judge(ev)[0], "R1")
        inc = {"incident_id": "INC-O", "token": "SENT-O", "rule_id": "R1", "severity": "S2",
               "summary": "x", "session": self.session, "created_at": sc.iso(), "state": "OPEN",
               "answers": []}
        a.incidents[inc["token"]] = inc
        self.assertIsNone(a.judge(ev))          # 工单处理期间豁免（输密码）
        a.incidents = {}
        # 控制台 PID：没有"刚点按钮"标记时仍然触发
        (sc.SENTINEL_DIR / "console.pid").write_text(str(os.getpid()), encoding="utf-8")
        cev = dict(ev, fg_pid=os.getpid())
        self.assertEqual(a.judge(cev)[0], "R1")
        console.mark_console_action()
        self.assertIsNone(a.judge(cev))         # 点过按钮后的 60s 内豁免
        # 打包态控制台映像是 SentinelConsole.exe：同样必须命中豁免
        a._pid_image_name = lambda pid: "sentinelconsole.exe"
        self.assertTrue(a._is_own_window(os.getpid()))

    def test_allow_clears_rule_throttle(self):
        """回应过一次后，下一条输入应重新触发，而不是被 5 分钟节流静默吃掉。"""
        a = self.make_agent()
        a.state["last_alert"] = {"R1": sc.iso()}
        inc = {"incident_id": "INC-T", "token": "SENT-T", "rule_id": "R1", "severity": "S2",
               "summary": "x", "session": self.session, "created_at": sc.iso(), "state": "OPEN",
               "answers": []}
        a.incidents[inc["token"]] = inc
        a.settle(inc, ak.ALLOW, "mail", "ok")
        self.assertFalse(a._recently_alerted("R1"))

    def test_shutdown_keyword(self):
        self.assertIsNone(ak._verdict_from_text("关机","8062"))
        self.assertIsNone(ak._verdict_from_text("关闭电脑","8062"))
        self.assertIsNone(ak._verdict_from_text("关机吧", "8062"))

    def test_alarm_locks_immediately(self):
        """新路线：S2/S3 工单创建后立即锁屏，不再等 T1/T2。"""
        a = self.make_agent()
        a.config["lock_on_alarm"] = True
        called = []
        orig = lk.do_lock
        lk.do_lock = lambda session, inc, cfg, **kwargs: (called.append(1), {"locked": True})[1]
        try:
            inc = a.open_incident("R1", "S2", "x")
        finally:
            lk.do_lock = orig
        self.assertEqual(inc["state"], "LOCKED")
        self.assertEqual(len(called), 1)

    def test_shutdown_suppressed_by_default(self):
        a = self.make_agent()
        a._shutdown("test")
        kinds = [json.loads(l).get("kind") for l in
                 sc.events_path(self.session).read_text(encoding="utf-8").splitlines() if l.strip()]
        self.assertIn("shutdown_suppressed", kinds)

    def test_no_zero_second_shutdown(self):
        a = self.make_agent()
        a.config.update(shutdown_enabled=True,shutdown_delay_seconds=0)
        a.state["locked"] = True
        with mock.patch.object(lk,"shutdown_workstation") as call:
            a._shutdown("failed_logons=3", delay=0)
            self.assertGreater(a._pending_shutdown_at,time.time()+29)
            call.assert_not_called()

    def test_failed_logons_trigger_shutdown(self):
        a = self.make_agent()
        a.state["locked"] = True
        a.config["shutdown_after_failed_logons"] = 2
        calls = []
        orig = a._shutdown
        a._shutdown = lambda r, **kw: calls.append(r)
        try:
            a._note_failed_logon("2", os.environ["USERNAME"], "rid-1", sc.iso())
            a._note_failed_logon("2", os.environ["USERNAME"], "rid-2", sc.iso())
        finally:
            a._shutdown = orig
        self.assertEqual(len(calls), 1)
        self.assertTrue(calls[0].startswith("failed_logons="))

    def test_service_failed_logon_does_not_count(self):
        a = self.make_agent()
        a.state["locked"] = True
        a.config["shutdown_after_failed_logons"] = 1
        calls = []
        orig = a._shutdown
        a._shutdown = lambda r, **kw: calls.append(r)
        try:
            a._note_failed_logon("5")   # 服务登录失败，不是有人在试密码
            a._note_failed_logon("3")   # 网络登录失败
        finally:
            a._shutdown = orig
        self.assertEqual(calls, [])

    def test_startup_r6_does_not_lock(self):
        """核心重启/看门狗拉回触发的 R6 只告警，不能报警即锁屏（否则每次重启都锁人）。"""
        a = self.make_agent()
        a.config["lock_on_alarm"] = True
        sc.write_json_atomic(sc.HEARTBEAT_PATH, {
            "ts": sc.iso(sc.now() - timedelta(minutes=10)),
            "session": self.session, "pid": 1})
        called = []
        orig = lk.do_lock
        lk.do_lock = lambda *args, **kwargs: (called.append(1), {"locked": False})[1]
        try:
            a.check_integrity_startup()
        finally:
            lk.do_lock = orig
        self.assertEqual(called, [])

    def test_pending_shutdown_cancelled_when_unlocked(self):
        a = self.make_agent()
        a.config["shutdown_enabled"] = True
        a.config["shutdown_delay_seconds"] = 30
        a.state["locked"] = True
        a._shutdown("failed_logons=5")
        self.assertGreater(a._pending_shutdown_at, 0)
        a.state["locked"] = False
        a._shutdown_tick()
        self.assertEqual(a._pending_shutdown_at, 0.0)

    def test_warn_threshold_notifies(self):
        a = self.make_agent()
        a.state["locked"] = True
        a.config["shutdown_warn_logons"] = 1
        a.config["shutdown_after_failed_logons"] = 5
        a._note_failed_logon("2", os.environ["USERNAME"], "warn-rid", sc.iso())
        self.assertTrue(a._shutdown_warned)

    def test_email_shutdown_with_open_incident(self):
        a = self.make_agent()
        a.config.update(shutdown_enabled=True)
        a.state["locked"] = True
        inc = a.open_incident("R1","S2","test")
        self.bind_reply(a,inc)
        self._mail_answers[inc["token"]][0]["verdict"]="shutdown"
        a.settle_pass()
        self.assertFalse(a._pending_shutdown_at)
        self.assertNotEqual(inc["state"],"ALLOWED")

    def test_email_shutdown_without_incidents(self):
        a = self.make_agent()
        a.config.update(shutdown_enabled=True)
        a.state["locked"] = True
        self._mail_answers = {"SHUTDOWN-CMD":[dict(face="mail",verdict="shutdown")]}
        a.settle_pass()
        self.assertFalse(a._pending_shutdown_at)

    def test_three_failures_enter_grace_then_correct_logon_cancels(self):
        a = self.make_agent()
        a.state["locked"] = True
        a.config.update(shutdown_enabled=True, shutdown_after_failed_logons=3,
                        shutdown_grace_seconds=30)
        executed = []
        orig = a._execute_shutdown
        a._execute_shutdown = lambda r: executed.append(r)
        try:
            for rid in ("grace-1", "grace-2", "grace-3"):
                a._note_failed_logon("2", os.environ["USERNAME"], rid, sc.iso())
        finally:
            a._execute_shutdown = orig
        self.assertEqual(executed, [])
        self.assertGreater(a._pending_shutdown_at, time.time() + 20)
        # 正确密码成功登录 → 立刻取消待关机
        a.events.push("session", event="security", eid="4801", sid="S-1-test", session_id=42, at=sc.iso())
        a.brain_once()
        self.assertEqual(a._pending_shutdown_at, 0.0)

    def test_email_code_cancels_pending(self):
        a = self.make_agent()
        a.state["locked"] = True
        a.config["shutdown_enabled"] = True
        a._shutdown("failed_logons=3", delay=30)
        self.assertGreater(a._pending_shutdown_at, 0)
        self.bind_reply(a)
        a.settle_pass()
        self.assertEqual(a._pending_shutdown_at, 0.0)
        self.assertNotIn("last_exempt_at",sc.load_state())

    def test_target_user_mismatch_ignored(self):
        a = self.make_agent()
        a.state["locked"] = True
        a.config.update(shutdown_enabled=True, shutdown_after_failed_logons=1)
        other = (os.environ.get("USERNAME") or "nobody") + "-other"
        for rid in ("u1", "u2", "u3"):
            a._note_failed_logon("11", other, rid)
        self.assertEqual(a._failed_logon_ts, [])
        self.assertEqual(a._pending_shutdown_at, 0.0)

    def test_rid_dedup(self):
        a = self.make_agent()
        a.state["locked"] = True
        a.config.update(shutdown_enabled=True, shutdown_after_failed_logons=2)
        a._note_failed_logon("2", os.environ["USERNAME"], "same-rid", sc.iso())
        a._note_failed_logon("2", os.environ["USERNAME"], "same-rid", sc.iso())
        self.assertEqual(len(a._failed_logon_ts), 1)
        self.assertEqual(a._pending_shutdown_at, 0.0)

    def test_shutdown_gate_ignores_probe_when_feed_says_locked(self):
        """实机缺陷：锁屏时 OpenInputDesktop 误报未锁，导致关机被取消。

        feed 里已有 4800、之后没有 4801 → 必须以 feed 为准判 locked。
        """
        a = self.make_agent()
        a._last_lock_event_at = time.time() - 30
        a._last_unlock_event_at = 0.0
        a._probe_locked = lambda: False
        self.assertEqual(a._shutdown_gate(), "locked")

    def test_shutdown_gate_unlocked_requires_feed_event(self):
        a = self.make_agent()
        a._last_lock_event_at = time.time() - 30
        a._last_unlock_event_at = time.time() - 5
        a._probe_locked = lambda: True
        self.assertEqual(a._shutdown_gate(), "unlocked")

    def test_shutdown_tick_cancels_if_desktop_unlocked(self):
        a = self.make_agent()
        a.config["shutdown_enabled"] = True
        a.state["locked"] = True
        a._pending_shutdown_at = time.time() - 1
        a._shutdown_reason = "failed_logons=3"
        executed = []
        orig_exec, orig_gate = a._execute_shutdown, a._shutdown_gate
        a._execute_shutdown = lambda r: executed.append(r)
        a._shutdown_gate = lambda: "unlocked"
        try:
            a._shutdown_tick()
        finally:
            a._execute_shutdown, a._shutdown_gate = orig_exec, orig_gate
        self.assertEqual(executed, [])
        self.assertEqual(a._pending_shutdown_at, 0.0)

    def due(self):
        a = self.make_agent()
        a.config.update(shutdown_enabled=True,shutdown_strict=True)
        a.state["locked"] = True
        sc.write_json_atomic(sc.CONFIG_PATH,dict(shutdown_enabled=True,shutdown_strict=True))
        a.state["config_hash"] = sc.config_hash()
        a._shutdown("failed_logons=4",30)
        a._ticket["deadline"] = a._pending_shutdown_at = time.time()-1
        a.save_state()
        a._shutdown_gate=lambda:"locked"
        return a

    def test_shutdown_tick_final_email_exemption(self):
        a = self.due()
        self.bind_reply(a)
        with mock.patch.object(lk,"shutdown_workstation") as call:
            a._shutdown_tick()
            call.assert_not_called()
        self.assertEqual(sc.load_state()["shutdown_outcome"]["reason"],"email_code")

    def test_execute_shutdown_aborts_on_last_second_disarm(self):
        a = self.due()
        sc.save_state(dict(a.state, armed=False))
        with mock.patch.object(core.sd,"session_status",return_value="locked"), mock.patch.object(lk,"shutdown_workstation") as call:
            a._execute_shutdown("failed_logons=4")
            call.assert_not_called()

    def test_execute_shutdown_aborts_if_unlocked_during_final_scan(self):
        a = self.due()
        def scan(*args):
            a._unlock_signal = True
            return {},0,"",""
        with mock.patch.object(ak,"scan_mail",side_effect=scan), mock.patch.object(lk,"shutdown_workstation") as call:
            a._shutdown_tick()
            call.assert_not_called()
            self.assertEqual(a._pending_shutdown_at,0)

    def test_shutdown_tick_executes_after_grace(self):
        a = self.due()
        with mock.patch.object(core.sd,"session_status",return_value="locked"), mock.patch.object(lk,"shutdown_workstation",return_value={"shutdown":True}) as call:
            a._shutdown_tick()
            a._shutdown_tick()
            call.assert_called_once()
        self.assertTrue(sc.load_state()["shutdown_commit"])

    def test_shutdown_no_blind_retry_on_unknown_result(self):
        a = self.due()
        with mock.patch.object(core.sd,"session_status",return_value="locked"), mock.patch.object(lk,"shutdown_workstation",return_value={"error":"timeout"}) as call:
            a._shutdown_tick()
            a._shutdown_tick()
            call.assert_called_once()
        self.assertFalse(a._pending_shutdown_at)

    def test_shutdown_requested_blocks_second_trigger(self):
        """关机只执行一次：已请求后再次触发不重新进入待关机窗口。"""
        a = self.make_agent()
        a.config["shutdown_enabled"] = True
        a.state["locked"] = True
        a._shutdown_requested = True
        a._shutdown("again", delay=30)
        self.assertEqual(a._pending_shutdown_at, 0.0)

    def test_shutdown_recheck_aborts_if_unlocked(self):
        a = self.due()
        with mock.patch.object(core.sd,"session_status",side_effect=["locked","unlocked"]), mock.patch.object(lk,"shutdown_workstation") as call:
            a._shutdown_tick()
            call.assert_not_called()
        self.assertEqual(a.state["shutdown_outcome"]["status"],"paused")

    def test_manual_lock_event_starts_failed_logon_count(self):
        """手动 Win+L / 系统自动锁屏只发 WTS lock 事件；不落 locked 就永远不会计数。"""
        a = self.make_agent()
        a.config.update(shutdown_enabled=True, shutdown_after_failed_logons=3,
                        shutdown_grace_seconds=30)
        a.events.push("session", event="lock")
        for rid in ("lock-1", "lock-2", "lock-3"):
            a.events.push("session", event="security", eid="4625", logon_type="7",
                          user=os.environ["USERNAME"], sid="S-1-test",at=sc.iso(), rid=rid)
        a.brain_once()
        self.assertTrue(a.state.get("locked"))
        self.assertGreater(a._pending_shutdown_at, time.time() + 20)

    def test_without_lock_failures_do_not_count(self):
        """未进入锁屏界面的失败（例如 UAC/后台尝试）绝不能触发关机。"""
        a = self.make_agent()
        a.config.update(shutdown_enabled=True, shutdown_after_failed_logons=3)
        for rid in ("nolock-1", "nolock-2", "nolock-3"):
            a.events.push("session", event="security", eid="4625", logon_type="7",
                          user=os.environ["USERNAME"], sid="S-1-test",at=sc.iso(), rid=rid)
        a.brain_once()
        self.assertFalse(a.state.get("locked"))
        self.assertEqual(a._pending_shutdown_at, 0.0)

    def test_success_in_middle_of_batch_resets_count(self):
        """同一批事件里先失败、后成功、再失败：计数必须从成功之后重新算。"""
        a = self.make_agent()
        a.state["locked"] = True
        a.config.update(shutdown_enabled=True, shutdown_after_failed_logons=3)
        a.events.push("session", event="security", eid="4625", logon_type="2",
                      user=os.environ["USERNAME"], sid="S-1-test",at=sc.iso(), rid="mid-1")
        a.events.push("session", event="security", eid="4625", logon_type="2",
                      user=os.environ["USERNAME"], sid="S-1-test",at=sc.iso(), rid="mid-2")
        a.events.push("session", event="security", eid="4801", sid="S-1-test", session_id=42, at=sc.iso())
        a.events.push("session", event="security", eid="4625", logon_type="2",
                      user=os.environ["USERNAME"], sid="S-1-test",at=sc.iso(), rid="mid-3")
        a.brain_once()
        self.assertEqual(a._pending_shutdown_at, 0.0)
        self.assertEqual(len(a._failed_logon_ts), 1)

    def test_stale_failures_do_not_trigger(self):
        """停机/断网后迟到的一批旧事件不能被当成刚刚连续失败。"""
        a = self.make_agent()
        a.state["locked"] = True
        a.config.update(shutdown_enabled=True, shutdown_after_failed_logons=3,
                        shutdown_failed_window_seconds=600)
        old = sc.iso(sc.now() - timedelta(minutes=30))
        for rid in ("old-1", "old-2", "old-3"):
            a._note_failed_logon("2", "", rid, old)
        self.assertEqual(a._pending_shutdown_at, 0.0)
        self.assertEqual(a._failed_logon_ts, [])

    def test_failed_logon_rid_dedup_survives_restart(self):
        """核心重启后同一 RID 不能重复计数。"""
        a = self.make_agent()
        a.state["locked"] = True
        a.config.update(shutdown_enabled=True, shutdown_after_failed_logons=3)
        a._note_failed_logon("2", os.environ["USERNAME"], "persist-1", sc.iso())
        a.save_state()
        b = core.SentinelCore()
        b.state["locked"] = True
        b.config.update(shutdown_enabled=True, shutdown_after_failed_logons=3)
        b._note_failed_logon("2", os.environ["USERNAME"], "persist-1", sc.iso())
        self.assertEqual(len(b._failed_logon_ts), 1)

    def test_max_arm_zero_never_expires(self):
        a = self.make_agent()
        a.state["armed_at"] = sc.iso(sc.now() - timedelta(days=30))
        a.config["max_arm_seconds"] = 0
        self.assertFalse(a.max_arm_exceeded())
        a.config["max_arm_seconds"] = 14400
        self.assertTrue(a.max_arm_exceeded())

    def test_run_at_logon_disarms(self):
        """重启后登录成功 = 主人回来了：核心启动即解除，绝不再锁人。"""
        self.armed_state()
        a = core.SentinelCore()
        self.assertEqual(a.run(at_logon=True), 0)
        st = sc.load_state()
        self.assertFalse(st["armed"])
        self.assertEqual(st.get("disarm_reason"), "owner_logged_in")

    def test_reboot_boot_marker_disarms(self):
        """重启后（开机标识变化）核心被任何方式拉起：登录已发生 → 自然解除。"""
        self.armed_state()
        st = sc.load_state()
        st["armed_boot"] = 1000.0
        sc.save_state(st)
        old = core.BOOT_MARKER_PATH
        core.BOOT_MARKER_PATH = self.tmp / "boot.json"
        core.BOOT_MARKER_PATH.write_text(json.dumps({"marker": 2000.0}),
                                         encoding="utf-8")
        try:
            a = core.SentinelCore()
            self.assertEqual(a.run(), 0)
        finally:
            core.BOOT_MARKER_PATH = old
        st = sc.load_state()
        self.assertFalse(st["armed"])
        self.assertEqual(st.get("disarm_reason"), "owner_logged_in_after_reboot")

    def test_unlock_disarms(self):
        a = self.make_agent()
        a.events.push("session", event="unlock")
        a.brain_once()
        self.assertFalse(sc.load_state()["armed"])

    def test_lock_loop_guard_keeps_monitoring(self):
        a = self.make_agent()
        a._lock_times = [time.time() - 3, time.time() - 2, time.time() - 1]
        inc = {"incident_id": "INC-L", "token": "SENT-L", "rule_id": "R1", "severity": "S2",
               "summary": "x", "session": self.session, "created_at": sc.iso(),
               "state": "OPEN", "answers": []}
        called = []
        orig = lk.do_lock
        lk.do_lock = lambda *args, **kwargs: (called.append(1), {"locked": True})[1]
        try:
            a._lock(inc, "test")
        finally:
            lk.do_lock = orig
        self.assertEqual(called, [])                    # 第 3 次不再调用锁屏
        self.assertTrue(sc.load_state()["armed"])      # 保持监控

    def test_unlock_not_detected_disarms(self):
        """WTS 解锁事件漏收：实际桌面已解锁时自动解除，避免下一条输入再次上锁。"""
        a = self.make_agent()
        a.state["locked"] = True
        a.state["last_lock"] = {"at": sc.iso(sc.now() - timedelta(seconds=30)),
                                "reason": "lock_on_alarm", "suppressed": False, "ok": True}
        sc.save_state(a.state)
        orig = a._workstation_locked
        a._workstation_locked = lambda: False
        try:
            a.brain_once()
            a.brain_once()          # 连续 2 次探测才解除
        finally:
            a._workstation_locked = orig
        self.assertFalse(sc.load_state()["armed"])

    def test_recent_lock_probe_false_does_not_disarm(self):
        """锁屏后 6 秒的探测可能是安全桌面切换中的误判：绝不能据此解除。"""
        a = self.make_agent()
        a.state["locked"] = True
        a.state["last_lock"] = {"at": sc.iso(sc.now() - timedelta(seconds=6)),
                                "reason": "lock_on_alarm", "suppressed": False, "ok": True}
        sc.save_state(a.state)
        orig = a._workstation_locked
        a._workstation_locked = lambda: False
        try:
            a.brain_once()
            a.brain_once()
        finally:
            a._workstation_locked = orig
        self.assertTrue(sc.load_state()["armed"])

    def test_lock_event_blocks_probe_disarm(self):
        """feed 最近一次仍是 4800（锁定）→ 探测结果不得用于解除。"""
        a = self.make_agent()
        a.state["locked"] = True
        a.state["last_lock"] = {"at": sc.iso(sc.now() - timedelta(seconds=30)),
                                "reason": "lock_on_alarm", "suppressed": False, "ok": True}
        a._last_lock_event_at = time.time() - 10
        a._last_unlock_event_at = 0.0
        sc.save_state(a.state)
        orig = a._workstation_locked
        a._workstation_locked = lambda: False
        try:
            a.brain_once()
            a.brain_once()
        finally:
            a._workstation_locked = orig
        self.assertTrue(sc.load_state()["armed"])

    def test_unlock_event_enables_probe_disarm(self):
        """feed 看到 4801/4624 解锁后，连续 2 次探测确认才解除。"""
        a = self.make_agent()
        a.state["locked"] = True
        a.state["last_lock"] = {"at": sc.iso(sc.now() - timedelta(seconds=30)),
                                "reason": "lock_on_alarm", "suppressed": False, "ok": True}
        a._last_lock_event_at = time.time() - 20
        a._last_unlock_event_at = time.time() - 5
        sc.save_state(a.state)
        orig = a._workstation_locked
        a._workstation_locked = lambda: False
        try:
            a.brain_once()
            a.brain_once()
        finally:
            a._workstation_locked = orig
        self.assertFalse(sc.load_state()["armed"])

    def test_locked_and_actually_locked_stays_armed(self):
        a = self.make_agent()
        a.state["locked"] = True
        a.state["last_lock"] = {"at": sc.iso(sc.now() - timedelta(seconds=30)),
                                "reason": "lock_on_alarm", "suppressed": False, "ok": True}
        sc.save_state(a.state)
        orig = a._workstation_locked
        a._workstation_locked = lambda: True
        try:
            a.brain_once()
        finally:
            a._workstation_locked = orig
        self.assertTrue(sc.load_state()["armed"])

    def test_timeout_locks(self):
        a = self.make_agent()
        a.config["T2_seconds"] = 600
        inc = {"incident_id": "INC-4", "token": "SENT-4", "rule_id": "R1", "severity": "S2",
               "summary": "x", "session": self.session,
               "created_at": sc.iso(sc.now() - timedelta(seconds=700)), "state": "OPEN", "answers": []}
        a.incidents[inc["token"]] = inc
        a.timeout_pass()
        self.assertEqual(inc["state"], "LOCKED")
        self.assertTrue(sc.load_state().get("locked"))

    def test_escalate_before_t2(self):
        a = self.make_agent()
        a.config["T1_seconds"] = 180
        a.config["T2_seconds"] = 600
        inc = {"incident_id": "INC-5", "token": "SENT-5", "rule_id": "R1", "severity": "S2",
               "summary": "x", "session": self.session,
               "created_at": sc.iso(sc.now() - timedelta(seconds=200)), "state": "OPEN", "answers": []}
        a.incidents[inc["token"]] = inc
        a.timeout_pass()
        self.assertEqual(inc["state"], "ESCALATED")

    def test_brain_or_settlement_end_to_end(self):
        a = self.make_agent()
        a.events.push("input", device="keyboard", injected=False, fg="chrome.exe")
        a.brain_once()   # 应开一条工单
        opens = [i for i in a.incidents.values() if i["state"] == "OPEN"]
        self.assertEqual(len(opens), 1)
        token = opens[0]["token"]
        self.bind_reply(a,opens[0])
        a._next_poll["mail"] = 0.0     # 跨过下一轮邮件轮询的节流窗，模拟"15s 后读到了回复"
        a.brain_once()   # 应结算为 ALLOWED
        self.assertEqual(a.incidents[token]["state"], "ALLOWED")
        self.assertFalse(sc.load_state().get("locked"))


class TestAckParsing(Base):
    def setUp(self):
        super().setUp()

    def test_verdict_text_exact(self):
        self.assertEqual(ak._verdict_from_text("8062", "8062")[0], ak.ALLOW)
        self.assertEqual(ak._verdict_from_text("  8062  ", "8062")[0], ak.ALLOW)
        self.assertEqual(ak._verdict_from_text("锁屏", "8062")[0], ak.DENY)
        # 以下是"精确匹配"的核心：不再是回复即允许，也不能夹带别的字
        self.assertIsNone(ak._verdict_from_text("好的，我在", "8062"))
        self.assertIsNone(ak._verdict_from_text("8062 在吗", "8062"))
        self.assertIsNone(ak._verdict_from_text("口令 8062", "8062"))
        self.assertIsNone(ak._verdict_from_text("> 8062", "8062"))   # 引用原文不算
        self.assertIsNone(ak._verdict_from_text("8062", ""))         # 未配置口令 → 不作数

    def test_mail_code_match(self):
        inc = {"token": "SENT-9", "message_id": "<mid@x>"}
        allowed = ["reader@example.invalid"]
        m = {"subject": "随便什么主题", "from": "reader@example.invalid",
             "in_reply_to": "", "references": "",
             "auto_submitted": "", "x_autoreply": "", "body": "8062"}
        m["in_reply_to"]="<mid@x>"
        self.assertEqual(ak.match_mail_answer(m, inc, "8062", allowed)[0], ak.ALLOW)
        self.assertIsNone(ak.match_mail_answer(dict(m, body="好的，我在"), inc, "8062", allowed))
        self.assertIsNone(ak.match_mail_answer(
            dict(m, **{"from": "attacker@evil.example"}), inc, "8062", allowed))

    def test_mail_new_message_without_reply_headers(self):
        inc = {"token": "SENT-9", "message_id": "<mid@x>"}
        m = {"subject": "8062", "from": "reader@example.invalid", "in_reply_to": "", "references": "",
             "auto_submitted": "", "x_autoreply": "", "body": "8062"}
        self.assertIsNone(ak.match_mail_answer(m, inc, "8062", ["reader@example.invalid"]))

    def test_mail_autoreply_ignored(self):
        inc = {"token": "SENT-9", "message_id": "<mid@x>"}
        m = {"subject": "[哨兵] SENT-9", "in_reply_to": "<mid@x>", "references": "",
             "auto_submitted": "auto-replied", "x_autoreply": "", "body": "8062"}
        self.assertIsNone(ak.match_mail_answer(m, inc, "8062"))

    def test_alert_itself_is_not_a_reply(self):
        """发给自己时，告警原文也落在同一 INBOX：主题含令牌、正文含"锁定"。
        必须按 Message-ID 排除，否则它会被判成"回复"→ DENY → 立刻锁屏。"""
        inc = {"token": "SENT-9", "message_id": "<mid@x>"}
        alert = {"uid": 1, "message_id": "<mid@x>",
                 "subject": "[哨兵] S2 输入 SENT-9 @ 2026-10-16 22:00:00",
                 "from": "reader@example.invalid", "in_reply_to": "", "references": "",
                 "auto_submitted": "", "x_autoreply": ""}
        self.assertEqual(ak.mail_trigger_status(alert, inc, ["reader@example.invalid"]), "ignored")

    def test_mail_from_whitelist(self):
        inc = {"token": "SENT-9", "message_id": "<mid@x>"}
        allowed = ["reader@example.invalid"]
        ok = {"uid": 2, "message_id": "<r1>", "subject": "Re: [哨兵] SENT-9",
              "from": "Reader <reader@example.invalid>", "in_reply_to": "<mid@x>", "references": "",
              "auto_submitted": "", "x_autoreply": ""}
        bad = dict(ok, **{"uid": 3, "message_id": "<r2>", "from": "attacker@evil.example"})
        self.assertEqual(ak.mail_trigger_status(ok, inc, allowed), "match")
        self.assertEqual(ak.mail_trigger_status(bad, inc, allowed), "ignored")

    def test_recipient_requires_explicit_configuration(self):
        import sentinel_notify as nt
        cfg = sc.load_config()
        self.assertEqual(cfg["notify_recipient_identity"], "")
        with mock.patch.object(mail, "load_mail_config", return_value={}):
            self.assertEqual(nt._resolve_recipient(cfg), "")
            cfg["notify_recipient_identity"] = "legacy@example.com"
            self.assertEqual(nt._resolve_recipient(cfg), "legacy@example.com")
        with mock.patch.object(mail, "load_mail_config", return_value={"recipient":"active@example.com"}):
            self.assertEqual(nt._resolve_recipient(cfg), "active@example.com")

    def test_local_answer_requires_credential(self):
        inc = {"token": "SENT-7", "incident_id": "I", "session": self.session}
        d = sc.answers_dir(self.session)
        sc.write_json_atomic(d / "local-1.json", {"token": "SENT-7", "verdict": "allow",
                                                  "credential_ok": False, "at": sc.iso()})
        self.assertEqual(ak.collect_local_answers(inc, self.session), [])
        sc.write_json_atomic(d / "local-2.json", {"token": "SENT-7", "verdict": "allow",
                                                  "credential_ok": True, "at": sc.iso()})
        ans = ak.collect_local_answers(inc, self.session)
        self.assertEqual(len(ans), 1)
        self.assertEqual(ans[0]["verdict"], ak.ALLOW)


class TestLockDryRun(Base):
    def test_dry_run_does_not_lock(self):
        out = lk.do_lock(self.session, {"token": "SENT-1", "incident_id": "I"}, sc.load_config())
        self.assertTrue(out.get("dry_run"))
        self.assertFalse(out.get("locked"))
        self.assertEqual(out.get("paused"), [])


class TestLoopback(Base):
    def test_accept_local_answer_gates_credential(self):
        a = self.make_agent()
        bad = a.accept_local_answer({"token": "SENT-8", "verdict": "allow", "credential_ok": False})
        self.assertFalse(bad.get("ok"))
        ok = a.accept_local_answer({"token": "SENT-8", "verdict": "allow", "credential_ok": True})
        self.assertTrue(ok.get("ok"))
        ans = ak.collect_local_answers({"token": "SENT-8", "incident_id": "I"}, self.session)
        self.assertEqual(len(ans), 1)
        self.assertEqual(ans[0]["verdict"], ak.ALLOW)
        deny = a.accept_local_answer({"token": "SENT-8", "verdict": "deny"})
        self.assertTrue(deny.get("ok"))

    def test_missing_credential_field_is_rejected(self):
        """① fail-closed：漏填 credential_ok 不得被当成"已通过凭据"。"""
        a = self.make_agent()
        r = a.accept_local_answer({"token": "SENT-8", "verdict": "allow"})
        self.assertFalse(r.get("ok"))
        self.assertEqual(r.get("error"), "credential not verified")
        # 且不得留下任何裁决文件
        self.assertEqual(ak.collect_local_answers({"token": "SENT-8", "incident_id": "I"}, self.session), [])

    def test_loopback_key_is_per_instance_and_not_persisted(self):
        """② 每武装周期一把、只在内存：两个周期密钥不同，且不再落盘 loopback.secret。"""
        a1 = core.SentinelCore()
        a2 = core.SentinelCore()
        self.assertNotEqual(a1.loop_key, a2.loop_key)
        self.assertEqual(len(a1.loop_key), 32)
        self.assertFalse((self.tmp / "loopback.secret").exists())


class TestWatermark(Base):
    def test_mail_scan_degrades_gracefully(self):
        """IMAP 不可用时不得抛异常；水位保持不变。"""
        def boom(cfg):
            raise RuntimeError("offline")
        ak._imap_login = boom
        out, new_since, valid, note = ak.scan_mail(sc.load_config(), [{"token": "SENT-1"}], 42)
        self.assertEqual(out, {})
        self.assertEqual(new_since, 42)
        self.assertTrue(note)

    def test_mail_fetch_failure_keeps_watermark_for_retry(self):
        """某封读不到时水位不能越过它，否则这条应答会被永久跳过。"""
        class FakeClient:
            def uid(self, cmd, *args):
                if cmd == "search":
                    return "OK", [b"1 2"]
                if cmd == "fetch":
                    u = int(args[0])
                    if u == 1:
                        raw = (b"From: reader@example.invalid\r\nSubject: x\r\n"
                               b"Message-ID: <1@x>\r\n\r\n")
                        return "OK", [(b"HEADER", raw)]
                    return "OK", []
                return "OK", []
            def logout(self):
                pass
        ak._imap_login = lambda cfg: (FakeClient(), "uv")
        out, since, valid, note = ak.scan_mail(
            sc.load_config(), [{"token": "SENT-1", "message_id": ""}], 0, uidvalidity="uv")
        self.assertEqual(since, 1)          # 卡在失败那封（uid=2）之前
        self.assertIn("retry_from_uid=2", note)
        self.assertEqual(out, {})


class TestIntegrityR6(Base):
    """R6：核心 被强杀/崩溃后必须能在下次启动时被察觉（验收 #7 / #14）。"""

    def _stale_beat(self, minutes: int = 5) -> None:
        sc.write_json_atomic(sc.HEARTBEAT_PATH, {
            "ts": sc.iso(sc.now() - timedelta(minutes=minutes)),
            "session": self.session, "pid": 999999, "armed": True,
        })

    def test_stale_heartbeat_after_kill_opens_R6(self):
        self.armed_state()
        self._stale_beat()
        a = self.make_agent()
        a.check_integrity_startup()
        self.assertEqual([i["rule_id"] for i in a.incidents.values()], ["R6"])
        ev = [json.loads(l) for l in
              sc.events_path(self.session).read_text(encoding="utf-8").splitlines() if l.strip()]
        self.assertEqual(len([e for e in ev if e.get("kind") == "sentinel_down_detected"]), 1)

    def test_fresh_heartbeat_is_not_R6(self):
        self.armed_state()
        self._stale_beat(minutes=0)
        a = self.make_agent()
        a.check_integrity_startup()
        self.assertEqual(a.incidents, {})

    def test_first_arm_without_heartbeat_is_not_R6(self):
        self.armed_state()
        a = self.make_agent()
        a.check_integrity_startup()
        self.assertEqual(a.incidents, {})

    def test_stale_heartbeat_when_disarmed_is_ignored(self):
        self.armed_state()
        a = self.make_agent()
        self._stale_beat()
        st = sc.load_state()
        st["armed"] = False
        sc.save_state(st)
        a.state = sc.load_state()
        a.check_integrity_startup()
        self.assertEqual(a.incidents, {})

    def test_config_change_during_arm_opens_R6(self):
        sc.write_json_atomic(sc.CONFIG_PATH, {"T1_seconds": 180})
        a = self.make_agent()
        a.state["config_hash"] = "deadbeef"     # 与当前配置哈希不一致
        a.save_state()
        a.brain_once()
        self.assertEqual([i["rule_id"] for i in a.incidents.values()], ["R6"])


class TestAutoDisarmOnLocalVerify(Base):
    """本机凭据通过 = 人已回到桌面 → 默认自动解除武装。"""

    def _incident(self, a):
        return a.open_incident("R1", "S2", "测试用事件")

    def test_verified_allow_disarms(self):
        a = self.make_agent()
        inc = self._incident(a)
        r = a.accept_local_answer({"token": inc["token"], "verdict": "allow", "credential_ok": True})
        self.assertTrue(r["ok"])
        a.brain_once()
        st = sc.load_state()
        self.assertFalse(st["armed"])
        self.assertEqual(st["disarm_reason"], "local_verified")
        self.assertTrue(a._stop.is_set())
        self.assertEqual(a.incidents[inc["token"]]["state"], "ALLOWED")

    def test_unverified_allow_does_not_disarm(self):
        a = self.make_agent()
        inc = self._incident(a)
        r = a.accept_local_answer({"token": inc["token"], "verdict": "allow", "credential_ok": False})
        self.assertFalse(r["ok"])
        a.brain_once()
        self.assertTrue(a.state["armed"])
        self.assertFalse(a._stop.is_set())

    def test_disarm_can_be_disabled_by_config(self):
        a = self.make_agent()
        a.config["disarm_on_local_verify"] = False
        inc = self._incident(a)
        a.accept_local_answer({"token": inc["token"], "verdict": "allow", "credential_ok": True})
        a.brain_once()
        self.assertTrue(a.state["armed"])
        self.assertFalse(a._stop.is_set())
        self.assertEqual(a.incidents[inc["token"]]["state"], "ALLOWED")

    def test_deny_does_not_disarm(self):
        a = self.make_agent()
        inc = self._incident(a)
        a.accept_local_answer({"token": inc["token"], "verdict": "deny", "credential_ok": False})
        a.brain_once()
        self.assertTrue(a.state["armed"])
        self.assertEqual(a.incidents[inc["token"]]["state"], "LOCKED")


class TestResponderSelfExit(Base):
    """核心 不在时，应答窗必须能察觉（连续 miss）以便自动关窗，不留孤儿窗口。"""

    def test_miss_counter_increments_when_agent_gone(self):
        import sentinel_responder as rp
        r = rp.Responder()
        r.url = "http://127.0.0.1:1"      # 必然连不上的端口
        r.refresh()
        r.refresh()
        self.assertEqual(r._misses, 2)
        self.assertEqual(r.incidents, [])


class TestBrainLoopSurvival(Base):
    """大脑循环不得因单轮异常而退出：任何一次轮询失败都必须被记账并继续下一轮。"""

    def test_loop_survives_repeated_exceptions(self):
        import threading
        import time
        a = self.make_agent()
        calls = {"n": 0}

        def boom():
            calls["n"] += 1
            raise RuntimeError("poll blew up")

        a.brain_once = boom
        t = threading.Thread(target=a._brain_loop, daemon=True)
        t.start()
        deadline = time.time() + 6.0
        while calls["n"] < 2 and time.time() < deadline and t.is_alive():
            time.sleep(0.1)
        a._stop.set()
        t.join(timeout=3.0)
        self.assertFalse(t.is_alive(), "loop did not stop")
        self.assertGreaterEqual(calls["n"], 2, "loop exited after the first exception")
        ev = [json.loads(l) for l in
              sc.events_path(self.session).read_text(encoding="utf-8").splitlines() if l.strip()]
        self.assertGreaterEqual(len([e for e in ev if e.get("kind") == "brain_error"]), 2)


class TestImapHardening(Base):
    """IMAP 必须有界：否则"大脑"线程会被半开连接永久挂住（超时/锁屏全部停摆）。"""

    def _configure_mail(self, host: str, port: int) -> None:
        mail.save_mail_config({
            "account": "me@x", "imap_host": host, "imap_port": port,
            "ack_account": "me@x", "smtp_host": "smtp.x", "recipient": "a@b",
        })
        orig = mail.load_secret
        mail.load_secret = lambda: {"auth_code": "x"}
        self.addCleanup(lambda: setattr(mail, "load_secret", orig))

    def test_imap_login_passes_configured_timeout(self):
        import imaplib
        seen = {}

        class FakeClient:
            sock = None

            def login(self, *a, **k):
                pass

            def select(self, *a, **k):
                return ("OK", [b""])

            def response(self, *a):
                return ("UIDVALIDITY", [b"7"])

        def fake_ssl(host, port, timeout=None, ssl_context=None):
            self.assertTrue(ssl_context.check_hostname)
            seen["timeout"] = timeout
            return FakeClient()

        orig = imaplib.IMAP4_SSL
        imaplib.IMAP4_SSL = fake_ssl
        self.addCleanup(lambda: setattr(imaplib, "IMAP4_SSL", orig))
        self._configure_mail("127.0.0.1", 993)
        client, valid = ak._imap_login({"imap_timeout_seconds": 7})
        self.assertEqual(seen["timeout"], 7.0)
        self.assertEqual(valid, "7")

    def test_silent_imap_server_is_bounded(self):
        """只接受 TCP、不回任何字节的服务器：必须在超时上限内失败，而不是永久挂住。"""
        import socket
        import time
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        self.addCleanup(srv.close)
        self._configure_mail("127.0.0.1", srv.getsockname()[1])
        t0 = time.time()
        with self.assertRaises(Exception):
            ak._imap_login({"imap_timeout_seconds": 1})
        self.assertLess(time.time() - t0, 5.0)


class TestMailSettings(Base):
    """独立邮箱：本地配置 + DPAPI 授权码 + 失败分类。"""

    def test_dpapi_roundtrip_and_not_plaintext(self):
        res = mail.set_secret("AUTH-123456")
        self.assertTrue(res.get("ok"), res)
        self.assertEqual(mail.load_secret().get("auth_code"), "AUTH-123456")
        raw = mail.secret_path().read_text(encoding="utf-8")
        self.assertNotIn("AUTH-123456", raw)
        self.assertTrue(mail.has_secret())

    def test_config_normalizes_and_keeps_unknown(self):
        sc.write_json_atomic(mail.config_path(), {"note": "keep"})
        mail.save_mail_config({"smtp_port": "465", "imap_port": 993,
                               "ack_allowed_from": [" a@b ", ""]})
        cfg = mail.load_mail_config()
        self.assertEqual(cfg["smtp_port"], 465)
        self.assertEqual(cfg["imap_port"], 993)
        self.assertEqual(cfg["ack_allowed_from"], ["a@b"])
        self.assertEqual(cfg["note"], "keep")

    def test_status_lists_missing_without_secret(self):
        st = mail.status()
        self.assertFalse(st["ok"])
        self.assertIn("授权码", st["detail"])
        self.assertNotIn("auth_code", json.dumps(st))

    def test_send_fails_without_config(self):
        old = os.environ.pop("SENTINEL_DRY_RUN", None)
        try:
            res = mail.send_mail("s", "b")
        finally:
            if old is not None:
                os.environ["SENTINEL_DRY_RUN"] = old
        self.assertEqual(res["status"], "failed")
        self.assertIn("not_configured", res["error"])

    def test_allowed_from_falls_back_to_recipient(self):
        mail.save_mail_config({"recipient": "me@x"})
        self.assertEqual(ak.resolve_allowed_from({}), ["me@x"])

    def test_console_save_requires_secret_first_time(self):
        res = console.save_mail_settings({"smtp_port": 465, "imap_port": 993,
                                          "recipient": "a@b"})
        self.assertFalse(res["ok"])
        self.assertIn("授权码", res["error"])

    def test_console_save_rejects_bad_port(self):
        res = console.save_mail_settings({"smtp_port": "abc", "imap_port": 993})
        self.assertFalse(res["ok"])

    def test_console_save_accepts_valid_settings(self):
        res = console.save_mail_settings({
            "account": "me@x", "sender_name": "哨兵",
            "smtp_host": "smtp.x", "smtp_port": "465", "smtp_encryption": "SSL/TLS",
            "imap_host": "imap.x", "imap_port": "993", "imap_encryption": "SSL/TLS",
            "recipient": "me@x", "ack_allowed_from": ["me@x"], "ack_account": "me@x",
        }, "AUTH-OK")
        self.assertTrue(res.get("ok"), res)
        self.assertTrue((res.get("status") or {}).get("ok"))


class TestConsumeResend(Base):
    def test_consume_local_answer_moves_file(self):
        d = sc.answers_dir(self.session)
        p = d / "local-1.json"
        sc.write_json_atomic(p, {"token": "SENT-1", "verdict": "allow", "credential_ok": True})
        ak.consume_local_answer({"path": str(p), "face": "local"})
        self.assertFalse(p.exists())
        self.assertTrue((d / "processed" / "local-1.json").exists())

    def test_resend_pass_moves_undelivered_on_success(self):
        a = self.make_agent()
        d = sc.undelivered_dir(self.session)
        sc.write_json_atomic(d / "INC-1.json",
                             {"ts": sc.iso(), "subject": "[哨兵] S2 x", "body": "b"})
        a.resend_pass()
        if a._resend_thread is not None:
            a._resend_thread.join(5)
        self.assertFalse((d / "INC-1.json").exists())
        self.assertTrue((d / "sent" / "INC-1.json").exists())

    def test_resend_pass_keeps_file_when_channel_down(self):
        a = self.make_agent()
        core.notify.send_plain_mail = lambda *args, **k: {"status": "failed"}
        d = sc.undelivered_dir(self.session)
        sc.write_json_atomic(d / "INC-2.json", {"ts": sc.iso(), "subject": "s", "body": "b"})
        a.resend_pass()
        if a._resend_thread is not None:
            a._resend_thread.join(5)
        self.assertTrue((d / "INC-2.json").exists())

    def test_undelivered_keeps_capture_attachments(self):
        """首封断网失败时，截图路径必须落盘，供恢复后补发。"""
        shot = self.tmp / "shot.jpg"
        shot.write_bytes(b"jpg")
        inc = {"session": self.session, "incident_id": "INC-U", "token": "SENT-U",
               "severity": "S2", "summary": "x", "created_at": sc.iso(), "rule_id": "R1"}
        old = os.environ.pop("SENTINEL_DRY_RUN", None)
        orig_send = mail.send_mail
        mail.send_mail = lambda *a, **k: {"status": "failed", "error": "smtp down"}
        try:
            res = notify.send_mail_alert(inc, sc.load_config(), attachments=[Path(shot)])
        finally:
            mail.send_mail = orig_send
            if old is not None:
                os.environ["SENTINEL_DRY_RUN"] = old
        self.assertEqual(res["status"], "failed")
        rec = sc.read_json(sc.undelivered_dir(self.session) / "INC-U.json", default={})
        self.assertEqual(rec.get("attachments"), [str(shot)])

    def test_resend_passes_capture_attachments(self):
        a = self.make_agent()
        shot = self.tmp / "shot.jpg"
        shot.write_bytes(b"jpg")
        d = sc.undelivered_dir(self.session)
        sc.write_json_atomic(d / "INC-3.json", {"ts": sc.iso(), "subject": "s", "body": "b",
                                                "attachments": [str(shot)]})
        got: dict = {}
        core.notify.send_plain_mail = lambda *args, **k: (got.update(k), {"status": "sent"})[1]
        a.resend_pass()
        if a._resend_thread is not None:
            a._resend_thread.join(5)
        self.assertEqual(got.get("attachments"), [shot])


class TestForegroundDebounce(Base):
    def test_dedupe_same_process(self):
        a = self.make_agent()
        a._push_foreground("chrome.exe")
        a._push_foreground("chrome.exe")
        a._push_foreground("explorer.exe")
        self.assertEqual([i["fg"] for i in a.events.drain()], ["chrome.exe", "explorer.exe"])

    def test_lock_marks_incident_terminal(self):
        """锁屏后工单必须落到终态，否则 timeout_pass 每轮空转、应答器窗口永远挂着它。"""
        a = self.make_agent()
        inc = {"incident_id": "INC-9", "token": "SENT-9", "rule_id": "R1", "severity": "S2",
               "summary": "x", "session": self.session, "state": "OPEN",
               "created_at": sc.iso(sc.now() - timedelta(seconds=5000)), "answers": []}
        a.incidents[inc["token"]] = inc
        a.config["T1_seconds"] = 180
        a.config["T2_seconds"] = 600
        a.timeout_pass()
        self.assertEqual(inc["state"], "LOCKED")
        a.timeout_pass()          # 再跑一次不得改变状态
        self.assertEqual(inc["state"], "LOCKED")


class TestBeep(Base):
    """S2/S3 工单触发时的 5 秒蜂鸣：异步、可配置、dry-run 静音。"""

    def test_tone_wav_is_generated(self):
        p = beepmod._ensure_tone(30, self.tmp / "tone.wav")
        import wave
        with wave.open(str(p), "rb") as w:
            self.assertEqual(w.getnchannels(), 1)
            self.assertEqual(w.getsampwidth(), 2)
            self.assertEqual(w.getframerate(), 8000)
            self.assertGreater(w.getnframes(), 3000)
            self.assertLess(w.getnframes(), 4000)

    def test_pcm_frames_length(self):
        frames = beepmod._pcm_frames(5, 30)
        self.assertEqual(len(frames), beepmod.SAMPLE_RATE * 5 * beepmod.BLOCK_ALIGN)

    def test_default_device_prefers_builtin_speaker(self):
        devs = [{"index": 0, "name": "扬声器 (MCHOSE G9 Pro)"},
                {"index": 1, "name": "Speaker (Realtek(R) Audio)"},
                {"index": 2, "name": "Virtual Speakers (Virtual Speakers for AudioRelay)"}]
        self.assertEqual(beepmod.default_device_name(devs), "Speaker (Realtek(R) Audio)")

    def test_resolve_device_falls_back_to_builtin(self):
        devs = [{"index": 0, "name": "扬声器 (Shanling Audio Device)"},
                {"index": 1, "name": "Speaker (Realtek(R) Audio)"}]
        self.assertEqual(beepmod.resolve_device_name("不存在", devs),
                         "Speaker (Realtek(R) Audio)")
        self.assertEqual(beepmod.resolve_device_name("Shanling", devs),
                         "扬声器 (Shanling Audio Device)")

    def test_device_list_shape(self):
        for d in beepmod.list_devices():
            self.assertIn("index", d)
            self.assertIn("name", d)

    def test_norm_volume_bounds(self):
        self.assertEqual(beepmod._norm_volume(30), 30)
        self.assertEqual(beepmod._norm_volume(1), 5)
        self.assertEqual(beepmod._norm_volume(200), 100)
        self.assertEqual(beepmod._norm_volume("x"), 30)

    def test_wave_device_ids_independent_of_truncated_names(self):
        import ctypes
        def message(index, msg, ptr, size):
            if msg == 0x812:
                ptr._obj.value = 64
            elif msg == 0x811:
                ptr.value = "unique-%d" % index
            else:
                raise AssertionError(msg)
            return 0
        with mock.patch.object(beepmod, "_winmm") as api:
            api.waveOutMessage.side_effect = message
            self.assertEqual(beepmod._wave_endpoint(1), "unique-1")
            self.assertEqual(beepmod._wave_endpoint(2), "unique-2")

    def test_volume_override_falls_back_without_endpoint(self):
        with mock.patch.object(beepmod, "_open_endpoint_volume",return_value=None):
            info = {}
            with beepmod._volume_override(1, 30, info) as applied:
                self.assertFalse(applied)
            self.assertIn("volume_error", info)

    def test_alarm_uses_selected_percent_and_full_pcm(self):
        """端点已接管：PCM 满幅、百分比只用于端点音量；不再是 PCM×设备音量。"""
        import contextlib
        os.environ.pop("SENTINEL_DRY_RUN", None)
        captured = {}
        orig = (beepmod._volume_override, beepmod._play_pcm, beepmod.list_devices)

        @contextlib.contextmanager
        def fake_override(name, percent, info):
            captured["percent"] = percent
            yield True

        beepmod._volume_override = fake_override
        beepmod._play_pcm = lambda idx, frames: (captured.setdefault("frames", frames), True)[1]
        beepmod.list_devices = lambda: [{"index": 0, "name": "Speaker (Realtek(R) Audio)"}]
        try:
            self.assertEqual(beepmod.alarm({"alarm_beep_enabled":True,"alarm_beep_volume": 40,
                                            "alarm_beep_seconds": 1}), "started")
            end = time.time() + 5
            while beepmod._LOCK.locked() and time.time() < end:
                time.sleep(0.02)
        finally:
            beepmod._volume_override, beepmod._play_pcm, beepmod.list_devices = orig
            os.environ["SENTINEL_DRY_RUN"] = "1"
        self.assertEqual(captured["percent"], 40)
        peak = max(abs(int.from_bytes(captured["frames"][i:i + 2], "little", signed=True))
                   for i in range(0, len(captured["frames"]), 2))
        self.assertGreater(peak, 20000)   # 满幅（0.9 × 32767 ≈ 29490）

    def test_alarm_dry_run_is_silent(self):
        self.assertEqual(beepmod.alarm({}), "dry_run")

    def test_alarm_disabled(self):
        os.environ.pop("SENTINEL_DRY_RUN", None)
        try:
            self.assertEqual(beepmod.alarm({"alarm_beep_enabled": False}), "disabled")
        finally:
            os.environ["SENTINEL_DRY_RUN"] = "1"

    def test_incident_starts_alarm(self):
        a = self.make_agent()
        a.config["alarm_beep_enabled"]=True
        calls = []
        orig = core.beepmod.alarm
        core.beepmod.alarm = lambda cfg, report=None: (calls.append(1), "started")[1]
        try:
            a.open_incident("R1", "S2", "x")
        finally:
            core.beepmod.alarm = orig
        self.assertEqual(len(calls), 1)


class TestCaptures(Base):
    """现场取证：屏幕截图 + MSIX 相机抓拍只作为邮件附件，失败不得拖住告警。"""

    def _hooks(self, screen: dict, start: dict, collect: dict):
        core.capture.capture_screen = lambda *a, **k: dict(screen)
        core.capture.start_webcam = lambda *a, **k: dict(start)
        core.capture.collect_webcam = lambda *a, **k: dict(collect)

    def test_screen_capture_dry_run_is_silent(self):
        res = core.capture.capture_screen(self.session)
        self.assertFalse(res["ok"])
        self.assertEqual(res["reason"], "dry_run")

    def test_webcam_dry_run_is_silent(self):
        res = core.capture.start_webcam()
        self.assertFalse(res["ok"])
        self.assertEqual(res["reason"], "dry_run")

    def test_alarm_attaches_screen_and_survives_webcam_failure(self):
        a = self.make_agent()
        a.config["capture_on_alarm"] = True
        a.config["capture_webcam"] = True
        shot = self.tmp / "screen.jpg"
        shot.write_bytes(b"jpeg")
        self._hooks({"ok": True, "path": str(shot), "bytes": 4},
                    {"ok": True, "state": str(self.tmp), "started_at": 0, "timeout": 2},
                    {"ok": False, "reason": "no_cam"})
        calls: dict = {}
        core.notify.notify_incident = lambda inc, cfg, **k: (
            calls.update(k), {"mail": {"status": "stub", "message_id": "m1"}})[1]
        inc = a.open_incident("R1", "S2", "x")
        self.assertEqual(inc["captures"], [str(shot)])
        self.assertTrue(self.wait_for(lambda: inc.get("notified")))
        self.assertEqual(calls.get("attachments"), [shot])

    def test_webcam_success_is_appended(self):
        a = self.make_agent()
        a.config["capture_on_alarm"] = False
        a.config["capture_webcam"] = True
        cam = self.tmp / "cam.jpg"
        cam.write_bytes(b"jpg")
        screen_calls: list = []
        core.capture.capture_screen = lambda *a, **k: (
            screen_calls.append(1), {"ok": False, "reason": "unused"})[1]
        self._hooks({"ok": False, "reason": "unused"},
                    {"ok": True, "state": str(self.tmp), "started_at": 0, "timeout": 2},
                    {"ok": True, "path": str(cam), "bytes": 3})
        calls: dict = {}
        core.notify.notify_incident = lambda inc, cfg, **k: (
            calls.update(k), {"mail": {"status": "stub"}})[1]
        inc = a.open_incident("R2", "S2", "y")
        self.assertEqual(screen_calls, [])
        self.assertTrue(self.wait_for(lambda: inc.get("notified")))
        self.assertEqual(inc["captures"], [str(cam)])
        self.assertEqual(calls.get("attachments"), [cam])

    def test_capture_failure_does_not_block_alarm(self):
        a = self.make_agent()
        a.config["capture_on_alarm"] = True
        a.config["capture_webcam"] = True
        self._hooks({"ok": False, "reason": "boom"},
                    {"ok": False, "reason": "boom"},
                    {"ok": False, "reason": "boom"})
        calls: dict = {}
        core.notify.notify_incident = lambda inc, cfg, **k: (
            calls.update(k), {"mail": {"status": "stub"}})[1]
        inc = a.open_incident("R1", "S2", "z")
        self.assertNotIn("captures", inc)
        self.assertTrue(self.wait_for(lambda: inc.get("notified")))
        self.assertIsNone(calls.get("attachments"))

    def test_webcam_missing_package(self):
        old = core.capture.PFN_PATH
        old_dry = os.environ.pop("SENTINEL_DRY_RUN", None)
        core.capture.PFN_PATH = self.tmp / "nope.txt"
        try:
            res = core.capture.start_webcam()
        finally:
            core.capture.PFN_PATH = old
            if old_dry is not None:
                os.environ["SENTINEL_DRY_RUN"] = old_dry
        self.assertFalse(res["ok"])
        self.assertEqual(res["reason"], "package_not_installed")

    def test_webcam_polls_and_copies(self):
        state = self.tmp / "state"
        state.mkdir()
        req = self.tmp / "request.json"
        old_pfn, old_state, old_req = (core.capture.PFN_PATH,
                                       core.capture._local_state, core.capture._request_path)
        old_popen = core.capture.subprocess.Popen
        core.capture.PFN_PATH = self.tmp / "pfn.txt"
        core.capture.PFN_PATH.write_text("FakePFN", encoding="ascii")
        core.capture._local_state = lambda pfn: state
        core.capture._request_path = lambda: req

        class FakeProc:
            pass

        def fake_popen(args, **kw):
            from PIL import Image
            img = Image.new("RGB", (64, 36), (10, 20, 30))
            jpg = state / "capture-99999999-999999-999.jpg"
            img.save(jpg, "JPEG")
            (state / (jpg.name + ".json")).write_text('{"ok":true}', encoding="utf-8")
            return FakeProc()

        core.capture.subprocess.Popen = fake_popen
        old_dry = os.environ.pop("SENTINEL_DRY_RUN", None)
        try:
            res = core.capture.capture_webcam(self.session, timeout=2)
        finally:
            core.capture.PFN_PATH = old_pfn
            core.capture._local_state = old_state
            core.capture._request_path = old_req
            core.capture.subprocess.Popen = old_popen
            if old_dry is not None:
                os.environ["SENTINEL_DRY_RUN"] = old_dry
        self.assertTrue(res["ok"], res)
        self.assertGreater(Path(res["path"]).stat().st_size, 0)
        self.assertTrue(req.exists())


class TestCoreHardening(Base):
    """复查修复：脏检查、同秒安全事件、告警邮件自识别、控制台终态可见。"""

    def test_save_state_skips_unchanged(self):
        a = self.make_agent()
        calls = []
        orig = sc.save_state
        sc.save_state = lambda st: calls.append(1)
        try:
            a.save_state()
            a.save_state()
        finally:
            sc.save_state = orig
        self.assertEqual(len(calls), 1)

    def test_save_state_does_not_overwrite_new_session(self):
        """旧核心退出时的最后一次写盘不能把新一代武装覆盖成未武装。"""
        a = self.make_agent()
        a.session = "ARM-OLD"
        a.state["session"] = "ARM-OLD"
        a.state["armed"] = True
        sc.save_state({"armed": True, "session": "ARM-NEW", "core_pid": 0})
        a._state_blob = ""
        a.state["marker"] = "old-core"
        a.save_state()
        st = sc.load_state()
        self.assertEqual(st.get("session"), "ARM-NEW")
        self.assertTrue(st.get("armed"))
        self.assertNotIn("marker", st)

    def test_brain_stops_on_session_change(self):
        """快速解除→启用：旧核心发现 session 变化必须立即让位。"""
        a = self.make_agent()
        a.session = "ARM-OLD"
        sc.save_state({"armed": True, "session": "ARM-NEW"})
        a.brain_once()
        self.assertTrue(a._stop.is_set())
        self.assertIn("session_superseded",
                      [r.get("kind") for r in console.load_events("ARM-OLD")])

    def test_stale_disarm_does_not_cancel_new_session(self):
        a = self.make_agent()
        a.session = "ARM-OLD"
        sc.save_state({"armed": True, "session": "ARM-NEW"})
        a.disarm_local("test")
        st = sc.load_state()
        self.assertTrue(st.get("armed"))
        self.assertEqual(st.get("session"), "ARM-NEW")
        self.assertTrue(a._stop.is_set())

    def test_save_incidents_skips_unchanged(self):
        a = self.make_agent()
        a.incidents["SENT-X"] = {"token": "SENT-X", "state": "OPEN",
                                 "incident_id": "INC-X", "rule_id": "R1"}
        calls = []
        orig = sc.write_json_atomic
        sc.write_json_atomic = lambda *args, **kw: calls.append(1)
        try:
            a.save_incidents()
            a.save_incidents()
        finally:
            sc.write_json_atomic = orig
        self.assertEqual(len(calls), 1)

    def test_core_refreshes_reply_code_from_disk(self):
        """武装期控制台改了口令：核心下一轮就用新值，不等重启。"""
        a = self.make_agent()
        a.config["reply_code"] = "8062"
        sc.write_json_atomic(sc.CONFIG_PATH, {"reply_code": "654321"})
        a.settle_pass()
        self.assertEqual(a.config.get("reply_code"), "654321")

    def test_security_feed_same_second_not_dropped(self):
        a = self.make_agent()
        a.state["armed_at"] = sc.iso(sc.now() - timedelta(minutes=5))
        feed_dir = core.SECURITY_FEED_DIR
        feed_dir.mkdir(parents=True, exist_ok=True)
        sc.write_json_atomic(feed_dir / "collector-status.json",
                             {"ts": sc.iso(), "count": 2, "error": ""})
        ts = sc.iso(sc.now())
        lines = [
            '{"ts":"%s","id":"4624","logon_type":"7","rid":"101"}' % ts,
            '{"ts":"%s","id":"4801","logon_type":"","rid":"102"}' % ts,
            '{"ts":"%s","id":"4624","logon_type":"7","rid":"103"}' % ts,
        ]
        (feed_dir / "security-events.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
        self.assertTrue(a._consume_security_feed())
        got = [e for e in a.events.drain() if e.get("event") == "security"]
        self.assertEqual(len(got), 3)
        # 同一批再读一次：不得重复计数
        self.assertTrue(a._consume_security_feed())
        self.assertEqual([e for e in a.events.drain() if e.get("event") == "security"], [])

    def test_alarm_mail_ignored_by_custom_header(self):
        h = {"from": "reader@example.invalid", "message_id": "<tencent_rewritten@qq.com>",
             "x_sentinel_incident": "INC-1", "auto_submitted": "", "x_autoreply": ""}
        inc = {"incident_id": "INC-1", "message_id": "<original@qq.com>"}
        self.assertEqual(ak.mail_trigger_status(h, inc, ["reader@example.invalid"]), "ignored")

    def test_html_only_code_is_parsed(self):
        """手机邮件常发 HTML-only；口令不能被 HTML 标签埋掉。"""
        from email.message import EmailMessage
        m = EmailMessage()
        m.set_content("<html><body><p>8062</p></body></html>", subtype="html")
        self.assertIn("8062", ak._message_text(m))

    def test_console_snapshot_shows_locked_incident(self):
        self.armed_state()
        sc.write_json_atomic(sc.incidents_path(self.session), {
            "session": self.session,
            "incidents": {
                "SENT-L": {"token": "SENT-L", "incident_id": "INC-L", "rule_id": "R1",
                           "severity": "S2", "summary": "x", "state": "LOCKED",
                           "lock_reason": "lock_on_alarm",
                           "created_at": sc.iso()},
            },
        })
        snap = console.snapshot()
        self.assertEqual([i["state"] for i in snap["incidents"]], ["LOCKED"])


class TestConsole(Base):
    """桌面控制台的无界面逻辑：状态汇总、裁决落盘、配置守卫、白名单。"""

    def test_snapshot_unarmed(self):
        snap = console.snapshot()
        self.assertFalse(snap["armed"])
        self.assertFalse(snap["core_alive"])
        self.assertTrue(snap["lock_enabled"])
        self.assertEqual(snap["incidents"], [])

    def test_lock_toggle_blocked_while_armed(self):
        self.armed_state()
        res = console.set_lock_enabled(False)
        self.assertFalse(res.get("ok"))
        # 未武装时允许写入，用于演练
        sc.save_state({"armed": False, "session": self.session})
        res2 = console.set_lock_enabled(False)
        self.assertTrue(res2.get("ok"))
        self.assertFalse(sc.load_config()["lock_enabled"])

    def test_shutdown_toggle_blocked_while_armed(self):
        """关机开关同样是武装期禁改：避免中途改配置触发 R6。"""
        self.armed_state()
        res = console.set_shutdown_enabled(False)
        self.assertFalse(res.get("ok"))
        sc.save_state({"armed": False, "session": self.session})
        res2 = console.set_shutdown_enabled(False)
        self.assertTrue(res2.get("ok"))
        self.assertFalse(sc.load_config()["shutdown_enabled"])
        self.assertFalse(console.snapshot()["shutdown_enabled"])
        self.assertTrue(console.set_shutdown_enabled(True)["ok"])
        self.assertTrue(sc.load_config()["shutdown_enabled"])

    def test_set_beep_device_persists_and_syncs_hash(self):
        """武装期也能改蜂鸣设备；必须同步 config_hash，避免误报 R6。"""
        self.armed_state()
        res = console.set_beep_device("Speaker (Realtek(R) Audio)")
        self.assertTrue(res["ok"])
        self.assertEqual(sc.load_config()["alarm_beep_device"],
                         "Speaker (Realtek(R) Audio)")
        self.assertEqual(sc.load_state()["config_hash"], sc.config_hash())

    def test_set_beep_volume_persists_and_syncs_hash(self):
        """音量也是可选配置：武装期修改同样要同步 config_hash。"""
        self.armed_state()
        res = console.set_beep_volume(40)
        self.assertTrue(res["ok"])
        self.assertEqual(res["volume"], 40)
        self.assertEqual(sc.load_config()["alarm_beep_volume"], 40)
        self.assertEqual(sc.load_state()["config_hash"], sc.config_hash())

    def test_set_beep_volume_clamps_and_rejects_text(self):
        self.assertTrue(console.set_beep_volume(1)["ok"])
        self.assertEqual(sc.load_config()["alarm_beep_volume"], 5)
        self.assertTrue(console.set_beep_volume(999)["ok"])
        self.assertEqual(sc.load_config()["alarm_beep_volume"], 100)
        self.assertFalse(console.set_beep_volume("很大")["ok"])

    def test_snapshot_lists_open_incidents(self):
        a = self.make_agent()
        a.events.push("input", device="keyboard", injected=False, fg="chrome.exe")
        a.brain_once()
        snap = console.snapshot()
        self.assertTrue(snap["armed"])
        self.assertEqual(len(snap["incidents"]), 1)
        self.assertIn("seconds_left", snap["incidents"][0])
        self.assertGreaterEqual(snap["incidents"][0]["seconds_left"], 0)

    def test_allow_requires_credential(self):
        res = console.submit_answer("SENT-1", "allow", credential_ok=False)
        self.assertFalse(res["ok"])
        self.assertEqual(list(sc.answers_dir(self.session).glob("local-console-*.json")), [])

    def test_allow_with_credential_is_collectable(self):
        self.armed_state()
        res = console.submit_answer("SENT-1", "allow", credential_ok=True)
        self.assertTrue(res["ok"])
        got = ak.collect_local_answers({"token": "SENT-1"}, self.session)
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]["verdict"], ak.ALLOW)
        self.assertEqual(got[0]["face"], "local")

    def test_deny_without_credential_is_collectable(self):
        self.armed_state()
        res = console.submit_answer("SENT-1", "deny")
        self.assertTrue(res["ok"])
        got = ak.collect_local_answers({"token": "SENT-1"}, self.session)
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]["verdict"], ak.DENY)

    def test_reply_code_guard(self):
        self.armed_state()
        self.assertFalse(console.set_reply_code("2468")["ok"])   # 武装期拒绝（会触发 R6）
        st = sc.load_state()
        st["armed"] = False
        sc.save_state(st)
        self.assertFalse(console.set_reply_code("12a4")["ok"])
        self.assertFalse(console.set_reply_code("123")["ok"])
        self.assertTrue(console.set_reply_code("2468")["ok"])
        self.assertEqual(sc.load_config()["reply_code"], "2468")

    def test_reply_code_armed_change_requires_verified_credential(self):
        """武装期改口令：无凭据拒绝；凭据通过后允许，并同步 config_hash 防 R6。"""
        self.armed_state()
        self.assertFalse(console.set_reply_code("864200")["ok"])
        res = console.set_reply_code("864200", verified=True)
        self.assertTrue(res["ok"])
        self.assertEqual(sc.load_config()["reply_code"], "864200")
        st = sc.load_state()
        self.assertEqual(st.get("config_hash"), sc.config_hash())

    def test_snapshot_does_not_expose_reply_code(self):
        """页面/快照不得出现口令明文，只保留"是否为默认值"的布尔提示。"""
        self.armed_state()
        snap = console.snapshot()
        blob = json.dumps(snap, ensure_ascii=False)
        self.assertNotIn("8062", blob)
        self.assertTrue(snap.get("reply_code_default"))

    def test_saved_pin_is_decoded_for_snapshot(self):
        """密文口令必须解密后再判断可用，首页不能把正常口令误报成读取失败。"""
        self.armed_state()
        raw = {}
        core.auth.store_pin(raw, "8062")
        sc.write_json_atomic(sc.CONFIG_PATH, raw)
        snap = console.snapshot()
        self.assertFalse(snap.get("reply_code_broken"))
        self.assertFalse(snap.get("reply_unavailable"))
        warning = console.home_presentation(snap, {"ok": True})["warning"]
        self.assertNotIn("口令", warning)

    def test_device_whitelist_roundtrip(self):
        self.assertTrue(console.add_device("USBSTOR\\Vid_1234")["ok"])
        self.assertIn("USBSTOR\\Vid_1234", console.list_devices())
        console.remove_device("USBSTOR\\Vid_1234")
        self.assertNotIn("USBSTOR\\Vid_1234", console.list_devices())
        self.assertFalse(console.add_device("  ")["ok"])

    def test_tail_events(self):
        sc.record_event(self.session, "armed", channels={"mail": True})
        recs = console.load_events(self.session)
        self.assertTrue(any(r.get("kind") == "armed" for r in recs))
        self.assertEqual(console.load_events(""), [])


class TestFailClosedChannels(Base):
    """应答面必须 fail-closed：宁可本轮不认，也不能让非本人/未配置状态变成放行。"""

    def _h(self, frm: str) -> dict:
        return {"uid": 1, "message_id": "<m1>", "subject": "x", "from": frm,
                "in_reply_to": "", "references": "", "auto_submitted": "", "x_autoreply": ""}

    def test_spoofed_sender_suffix_is_ignored(self):
        inc = {"token": "SENT-1", "message_id": ""}
        h = self._h("reader@example.invalid.evil.com")
        self.assertEqual(ak.mail_trigger_status(h, inc, ["reader@example.invalid"]), "ignored")

    def test_display_name_sender_matches(self):
        inc = {"token": "SENT-1", "message_id": ""}
        h = self._h("Reader <reader@example.invalid>")
        self.assertEqual(ak.mail_trigger_status(h, inc, ["reader@example.invalid"]), "match")

    def test_empty_allowlist_denies_everything(self):
        inc = {"token": "SENT-1", "message_id": ""}
        h = self._h("reader@example.invalid")
        self.assertEqual(ak.mail_trigger_status(h, inc, []), "ignored")
        self.assertEqual(ak.mail_trigger_status(h, inc, None), "ignored")


class TestAlertRepeat(Base):
    """旧提醒配置不得产生重复邮件，终态和授权分开。"""

    def _inc(self):
        return {"incident_id": "INC-R", "token": "SENT-R", "rule_id": "R1", "severity": "S2",
                "summary": "x", "session": self.session, "created_at": sc.iso(),
                "state": "OPEN", "answers": []}

    def test_legacy_repeat_interval_never_dispatches_again(self):
        a = self.make_agent()
        a.config.update(alert_repeat_seconds=.04, T1_seconds=1, T2_seconds=30)
        with mock.patch.object(notify, "notify_incident",return_value={}) as send, \
             mock.patch.object(a, "_notify_custom_async") as custom:
            inc=a.open_incident("R1","S2","test",immediate=False)
            a._notification_threads[-1].join(2)
            inc["created_at"]=sc.iso(sc.now()-timedelta(seconds=2))
            a.timeout_pass()
            time.sleep(.16)
            self.assertEqual(inc["state"],"ESCALATED")
            send.assert_called_once()
            custom.assert_not_called()

    def test_zero_repeat_still_sends_original(self):
        a = self.make_agent()
        a.config["alert_repeat_seconds"] = 0
        with mock.patch.object(notify, "notify_incident",return_value={}) as send:
            a.open_incident("R1","S2","test",immediate=False)
            a._notification_threads[-1].join(2)
            send.assert_called_once()

    def test_immediate_lock_preserves_confirmation(self):
        a = self.make_agent()
        a.config.update(lock_on_alarm=True, alert_repeat_seconds=.04)
        a.state.update(locked=True,last_lock={"at":sc.iso(),"reason":"session_lock"})
        with mock.patch.object(a,"_notify_async") as first, mock.patch.object(a,"_notify_custom_async") as custom:
            inc=a.open_incident("R1","S2","test")
            self.assertEqual(inc["decision"],"pending")
            self.assertIn(inc["ticket"],a._tickets([inc]))
            first.assert_called_once()
            custom.assert_not_called()

    def test_suppressed_lock_only_changes_main_alert(self):
        a=self.make_agent()
        a.config.update(lock_on_alarm=True,alert_repeat_seconds=.04)
        with mock.patch.object(lk,"do_lock",return_value={"suppressed":True}), \
             mock.patch.object(a,"_notify_async") as first, mock.patch.object(a,"_notify_custom_async") as custom:
            inc=a.open_incident("R1","S2","test")
            self.assertFalse(a.state["locked"])
            self.assertEqual(inc["mail_lock"],"disabled")
            first.assert_called_once()
            custom.assert_not_called()

    def test_disarm_preserves_explicit_decisions(self):
        a=self.make_agent()
        for decision in ("allowed","denied"):
            inc=dict(self._inc(),state=decision.upper(),decision=decision,token=decision)
            a.incidents[decision]=inc
        a._resolve_incidents("owner_unlocked")
        for decision in ("allowed","denied"):
            self.assertEqual(a.incidents[decision]["decision"],decision)

    def test_disarm_resolves_open_incidents(self):
        """本机解锁确认未结事件并撤防。"""
        a = self.make_agent()
        inc = self._inc()
        inc["state"], inc["lock_reason"] = "LOCKED", "lock_on_alarm"
        a.incidents[inc["token"]] = inc
        a.disarm_local("owner_unlocked")
        self.assertEqual(inc["state"], "ALLOWED")
        self.assertEqual(inc["decision"], "allowed")
        self.assertEqual(inc["settled_by"], {"face": "local", "why": "windows_unlock"})
        self.assertFalse(sc.load_state()["armed"])

    def test_alert_body_shows_seconds_without_repeat(self):
        body = notify.alert_body(self._inc(), {
            "T2_seconds": 30, "lock_enabled": True, "alert_repeat_seconds": 5})
        self.assertIn("30 秒", body)
        self.assertNotIn("每 5 秒", body)

    def test_alert_subject_and_body_never_contain_raw_device_path(self):
        raw = r'\\?\HID#VID_8087&PID_1024&MI_03#7&feed123&0&0000#{4d1e55b2-f16f-11cf-88cb-001111000030}'
        inc = dict(self._inc(), summary="非白名单外接输入设备接入：" + raw)
        subject = notify.alert_subject(inc)
        body = notify.alert_body(inc, {})
        self.assertNotIn("VID_", subject + body)
        self.assertIn("非白名单外接输入设备接入", subject)


class TestHotkeyBlock(Base):
    """报警期间吞掉 Win/Alt+Tab/Ctrl+Esc/Alt+F4，防止应答窗被切走。"""

    def test_matrix(self):
        sw = core.SentinelCore._hotkey_swallow
        self.assertTrue(sw(0x5B, False, False))   # Win
        self.assertTrue(sw(0x5C, False, False))   # 右 Win
        self.assertTrue(sw(0x09, True, False))    # Alt+Tab
        self.assertFalse(sw(0x09, False, False))  # 单独 Tab 不拦
        self.assertTrue(sw(0x1B, False, True))    # Ctrl+Esc
        self.assertTrue(sw(0x73, True, False))    # Alt+F4
        self.assertFalse(sw(0x41, False, False))  # A

    def test_only_while_incident_open(self):
        a = self.make_agent()
        self.assertFalse(a._should_swallow_hotkey(0x5B))
        inc = {"incident_id": "INC-H", "token": "SENT-H", "rule_id": "R1", "severity": "S2",
               "summary": "x", "session": self.session, "created_at": sc.iso(),
               "state": "OPEN", "answers": []}
        a.incidents[inc["token"]] = inc
        self.assertTrue(a._should_swallow_hotkey(0x5B))
        inc["state"] = "ALLOWED"
        self.assertFalse(a._should_swallow_hotkey(0x5B))   # 结算后立即恢复
        a.config["block_hotkeys_during_incident"] = False
        inc["state"] = "OPEN"
        self.assertFalse(a._should_swallow_hotkey(0x5B))   # 配置可关闭


class TestLocalDisarmKey(Base):
    """本机静默撤防单键：命中即撤防、不生成 R1；非法键不生效。"""

    def test_parse_matrix(self):
        key = sc.parse_local_key("DELETE")
        self.assertEqual(key["vk"], 0x2E)
        self.assertEqual(key["name"], "DELETE")
        self.assertEqual(sc.parse_local_key("f9")["name"], "F9")
        self.assertEqual(sc.parse_local_key("a")["vk"], 0x41)
        self.assertEqual(sc.parse_local_key("1")["vk"], 0x31)
        self.assertEqual(sc.parse_local_key("")["name"], "DELETE")   # 空值按默认
        self.assertEqual(sc.parse_local_key("46")["name"], "DELETE")  # 数字 VK
        self.assertIsNone(sc.parse_local_key("Ctrl"))
        self.assertIsNone(sc.parse_local_key("Control"))
        self.assertIsNone(sc.parse_local_key("Tab"))
        self.assertIsNone(sc.parse_local_key("Escape"))
        self.assertIsNone(sc.parse_local_key("Ctrl+Alt+F12"))
        self.assertIsNone(sc.parse_local_key("off"))

    def test_keysym_capture(self):
        self.assertEqual(sc.keysym_to_local_key("Delete"), "DELETE")
        self.assertEqual(sc.keysym_to_local_key("F9"), "F9")
        self.assertEqual(sc.keysym_to_local_key("a"), "A")
        self.assertEqual(sc.keysym_to_local_key("5"), "5")
        self.assertEqual(sc.keysym_to_local_key("Prior"), "PAGEUP")
        self.assertIsNone(sc.keysym_to_local_key("Control_L"))
        self.assertIsNone(sc.keysym_to_local_key("Return"))

    def test_match_matrix(self):
        a = self.make_agent()
        a.local_key = sc.parse_local_key("DELETE")
        self.assertTrue(a._local_key_matches(0x2E))
        self.assertFalse(a._local_key_matches(0x2D))
        self.assertFalse(a._local_key_matches(0x11))   # 修饰键永远不匹配

    def test_core_defaults_to_delete(self):
        self.assertEqual(sc.DEFAULT_CONFIG["local_disarm_key"], "DELETE")
        a = self.make_agent()
        self.assertEqual(a.local_key["vk"], 0x2E)

    def test_hook_decision_swallows_configured_key_only(self):
        a = self.make_agent()
        a.state["armed"] = True
        a._local_disarm_until = 0.0
        self.assertTrue(a._local_disarm_key_event(0x2E, False))
        evs = a.events.drain()
        self.assertTrue(any(e.get("kind") == "local_disarm" for e in evs))
        # 命中后的 5 秒窗口内继续吞，但不再重复入队
        self.assertTrue(a._local_disarm_key_event(0x2E, False))
        self.assertFalse(any(e.get("kind") == "local_disarm" for e in a.events.drain()))
        # 注入输入不触发、也不吞
        a._local_disarm_until = 0.0
        self.assertFalse(a._local_disarm_key_event(0x2E, True))
        # 其他键放行，仍会进入普通输入判定
        self.assertFalse(a._local_disarm_key_event(0x2D, False))
        self.assertFalse(a._local_disarm_key_event(0x11, False))

    def test_brain_disarms_and_suppresses_same_batch_input(self):
        a = self.make_agent()
        a.events.push("input", device="keyboard", action="key",
                      fg="intruder.exe", fg_pid=4321)
        a.events.push("local_disarm", event="key", key="DELETE")
        a.brain_once()
        self.assertEqual(a.incidents, {})            # 单键不生成 R1
        self.assertFalse(sc.load_state().get("armed"))
        text = sc.events_path(self.session).read_text(encoding="utf-8")
        self.assertIn("local_key_disarm", text)

    def test_plain_input_still_alarms(self):
        a = self.make_agent()
        a.events.push("input", device="keyboard", action="key",
                      fg="intruder.exe", fg_pid=4321)
        a.brain_once()
        self.assertTrue(any(i.get("rule_id") == "R1" for i in a.incidents.values()))

    def test_recent_local_key_cancels_immediate_lock(self):
        """报警即锁屏的调用若发生在本机口令键刚命中之后，不应把主人锁在门外。"""
        a = self.make_agent()
        inc = {"incident_id": "INC-H", "token": "SENT-H", "rule_id": "R1", "severity": "S2",
               "summary": "x", "session": self.session, "created_at": sc.iso(),
               "state": "OPEN", "answers": []}
        a.incidents[inc["token"]] = inc
        a._local_disarm_until = time.monotonic() + 5.0
        a._lock(inc, reason="lock_on_alarm")
        self.assertEqual(inc["state"], "OPEN")
        self.assertFalse(sc.load_state().get("locked"))


class TestLocalKeyConfig(Base):
    def test_set_and_armed_guard(self):
        # 设置页未验证凭据 → 拒绝
        self.assertFalse(console.set_local_key("F9")["ok"])
        # 首次向导 setup=True → 允许（无需 Windows 密码）
        self.assertTrue(console.set_local_key("F9", setup=True)["ok"])
        self.assertEqual(sc.load_config()["local_disarm_key"], "F9")
        # 设置页验证后 → 允许
        self.assertTrue(console.set_local_key("F10", verified=True)["ok"])
        self.assertEqual(sc.load_config()["local_disarm_key"], "F10")
        # 武装期一律拒绝，避免捕获按键被钩子当入侵
        self.armed_state()
        self.assertFalse(console.set_local_key("F11", verified=True)["ok"])
        self.assertEqual(sc.load_config()["local_disarm_key"], "F10")
        # 修饰键不支持
        self.assertFalse(console.set_local_key("Control", verified=True)["ok"])


class TestSecurityFeed(Base):
    """SYSTEM 采集器的只读 feed：核心不提权也能拿到 4625/4624/4801。"""

    def _write_feed(self) -> None:
        d = core.SECURITY_FEED_DIR
        d.mkdir(parents=True, exist_ok=True)
        sc.write_json_atomic(d / "collector-status.json", {"ts": sc.iso()})
        line = json.dumps({"ts": sc.iso(), "id": "4625", "logon_type": ""})
        (d / "security-events.jsonl").write_text(line + "\n", encoding="utf-8")

    def test_feed_pushes_security_event(self):
        a = self.make_agent()
        self._write_feed()
        a._sec_last = ""
        self.assertTrue(a._consume_security_feed())
        evs = a.events.drain()
        self.assertTrue(any(e.get("eid") == "4625" for e in evs))

    def test_stale_collector_is_not_trusted(self):
        a = self.make_agent()
        d = core.SECURITY_FEED_DIR
        d.mkdir(parents=True, exist_ok=True)
        sc.write_json_atomic(d / "collector-status.json",
                             {"ts": sc.iso(sc.now() - timedelta(minutes=10))})
        self.assertFalse(a._consume_security_feed())

    def test_recent_arm_waits_for_collector(self):
        """刚武装 <60s：采集器 status 还是上一轮的是正常预热，不能回退 PowerShell。"""
        a = self.make_agent()
        a.state["armed_at"] = sc.iso()
        d = core.SECURITY_FEED_DIR
        d.mkdir(parents=True, exist_ok=True)
        sc.write_json_atomic(d / "collector-status.json",
                             {"ts": sc.iso(sc.now() - timedelta(minutes=10))})
        self.assertIsNone(a._consume_security_feed())

    def test_seclog_warmup_does_not_spawn_powershell(self):
        a = self.make_agent()
        a.config["security_log_enabled"] = True
        a._consume_security_feed = lambda: None
        a._next_poll["seclog"] = 0
        with mock.patch.object(core.subprocess, "run") as run:
            a._seclog_pass()
            run.assert_not_called()

    def test_empty_security_log_is_not_unavailable(self):
        """Get-WinEvent 的“无匹配事件”是正常空结果，不能记成采集器不可用并退避 300s。"""
        a = self.make_agent()
        a.config["security_log_enabled"] = True
        a._consume_security_feed = lambda: True
        a._next_poll["seclog"] = 0

        class R:
            stdout = b"NONE|"

        with mock.patch.object(core.subprocess, "run", return_value=R()):
            a._seclog_pass()
        self.assertLess(a._next_poll["seclog"] - time.time(), 12)
        self.assertNotIn("security_log_unavailable",
                         [r.get("kind") for r in console.load_events(self.session)])

    def test_watermark_persists_across_restart(self):
        """安全事件水位必须落盘，否则核心重启会从 armed_at 回放旧 4625。"""
        a = self.make_agent()
        d = core.SECURITY_FEED_DIR
        d.mkdir(parents=True, exist_ok=True)
        sc.write_json_atomic(d / "collector-status.json", {"ts": sc.iso()})
        line = json.dumps({"ts": sc.iso(), "id": "4625", "logon_type": "7",
                           "user": "", "rid": "wm-1"})
        (d / "security-events.jsonl").write_text(line + "\n", encoding="utf-8")
        a._sec_last = ""
        self.assertTrue(a._consume_security_feed())
        self.assertTrue(a._sec_last)
        b = core.SentinelCore()
        self.assertEqual(b._sec_last, a._sec_last)


class TestSystemGuard(Base):
    """SYSTEM 登录界面守护：未登录时计数/豁免/关机；登录后让位。"""

    def setUp(self):
        super().setUp()
        guard.DATA_DIR = self.tmp / "programdata"
        guard.DATA_DIR.mkdir()
        guard.GUARD_STATE = guard.DATA_DIR / "system-guard.json"
        guard.GUARD_EVENTS = guard.DATA_DIR / "system-events.jsonl"
        guard.FEED_FILE = guard.DATA_DIR / "security-events.jsonl"
        guard.BOOT_FILE = guard.DATA_DIR / "boot.json"
        self._guard_orig = {
            "scan_mail": ak.scan_mail,
            "send_alert": guard.send_alert,
            "send_failure": guard.send_failure_alert,
            "execute": guard.execute_shutdown,
        }
        ak.scan_mail = lambda cfg, incs, since, uidv="": ({}, since, uidv, "")
        guard.send_alert = lambda cfg, count, grace: {"status": "stub"}
        guard.send_failure_alert = lambda cfg, attempts: {"status": "stub"}
        guard.execute_shutdown = lambda: {"shutdown": True}

    def tearDown(self):
        ak.scan_mail = self._guard_orig["scan_mail"]
        guard.send_alert = self._guard_orig["send_alert"]
        guard.send_failure_alert = self._guard_orig["send_failure"]
        guard.execute_shutdown = self._guard_orig["execute"]
        super().tearDown()

    def _write_feed(self, events):
        lines = "\n".join(json.dumps(e, ensure_ascii=False) for e in events)
        guard.FEED_FILE.write_text(lines + "\n", encoding="utf-8")

    def test_note_failed_filters_user_type_and_dedups(self):
        st = {"users": ["owner"], "failed_ts": [], "failed_rids": []}
        cfg = {"shutdown_failed_window_seconds": 600}
        now = time.time()
        ev = {"logon_type": "2", "user": "OWNER", "rid": "g1", "ts": sc.iso()}
        self.assertEqual(guard.note_failed(st, ev, cfg, now), 1)
        self.assertEqual(guard.note_failed(st, ev, cfg, now), 1)        # 同 RID
        self.assertEqual(guard.note_failed(
            st, {"logon_type": "5", "user": "owner", "rid": "g2", "ts": sc.iso()},
            cfg, now), 1)                                                # 服务登录
        self.assertEqual(guard.note_failed(
            st, {"logon_type": "2", "user": "other", "rid": "g3", "ts": sc.iso()},
            cfg, now), 1)                                                # 其他账户

    def test_consume_feed_ignores_pre_boot_events(self):
        st = {"armed_at": sc.iso(sc.now() - timedelta(minutes=10)),
              "boot_marker": time.time() - 60, "feed_last": "", "feed_seen": [],
              "failed_ts": [], "failed_rids": [], "users": ["owner"]}
        self._write_feed([
            {"ts": sc.iso(sc.now() - timedelta(minutes=5)), "id": "4625",
             "logon_type": "2", "user": "owner", "rid": "pre"},
            {"ts": sc.iso(sc.now() - timedelta(seconds=10)), "id": "4625",
             "logon_type": "7", "user": "owner", "rid": "post"},
        ])
        actions = guard.consume_feed(st, {"shutdown_failed_window_seconds": 600})
        self.assertIn("failed_login", actions)
        self.assertEqual(len(st["failed_ts"]), 1)

    def test_step_enters_pending_after_three(self):
        state = {"armed": True, "session": "S", "owner_user": "owner",
                 "armed_at": sc.iso(sc.now() - timedelta(minutes=2))}
        cfg = {"shutdown_enabled": True, "shutdown_after_failed_logons": 3,
               "shutdown_failed_window_seconds": 600, "shutdown_grace_seconds": 30,
               "reply_code": "8062"}
        st = {"boot_marker": time.time() - 90, "feed_last": "", "feed_seen": [],
              "failed_ts": [], "failed_rids": [], "pending_at": 0.0, "done": False}
        self._write_feed([
            {"ts": sc.iso(sc.now() - timedelta(seconds=30)), "id": "4625",
             "logon_type": "2", "user": "owner", "rid": "p1"},
            {"ts": sc.iso(sc.now() - timedelta(seconds=20)), "id": "4625",
             "logon_type": "7", "user": "owner", "rid": "p2"},
            {"ts": sc.iso(sc.now() - timedelta(seconds=10)), "id": "4625",
             "logon_type": "11", "user": "owner", "rid": "p3"},
        ])
        actions = guard.step(st, state, cfg, logged_on=False)
        self.assertIn("pending", actions)
        self.assertGreater(st["pending_at"], time.time() + 20)

    def test_step_respects_shutdown_disabled(self):
        state = {"armed": True, "session": "S", "owner_user": "owner",
                 "armed_at": sc.iso(sc.now() - timedelta(minutes=2))}
        cfg = {"shutdown_enabled": False, "shutdown_after_failed_logons": 3,
               "shutdown_failed_window_seconds": 600, "shutdown_grace_seconds": 30}
        st = {"boot_marker": time.time() - 90, "feed_last": "", "feed_seen": [],
              "failed_ts": [], "failed_rids": [], "pending_at": 0.0, "done": False}
        self._write_feed([
            {"ts": sc.iso(sc.now() - timedelta(seconds=i)), "id": "4625",
             "logon_type": "2", "user": "owner", "rid": "d%d" % i}
            for i in (30, 20, 10)
        ])
        actions = guard.step(st, state, cfg, logged_on=False)
        self.assertNotIn("pending", actions)
        self.assertEqual(st["pending_at"], 0.0)

    def test_tick_cancels_on_login(self):
        st = {"pending_at": time.time() + 20, "armed": True}
        self.assertEqual(guard.tick(st, {}, True), "cancelled_login")
        self.assertEqual(st["pending_at"], 0.0)

    def guard_due(self):
        st = dict(armed=True,session="S",owner_sid="sid",pending_at=time.time()-1)
        st["ticket"] = core.auth.ticket("B","S",st["pending_at"])
        return st

    def test_tick_cancels_on_email_code(self):
        st=self.guard_due()
        mail.save_mail_config(dict(account="a@example.invalid",recipient="a@example.invalid",enabled=True))
        t=st["ticket"]
        t["routes"]=core.auth.targets()
        ak.scan_mail=lambda *args:({t["token"]:[dict(source="x",account_id="default",ref=t["ref"],received=t["deadline"],verdict="allow")]},0,"","")
        self.assertEqual(guard.tick(st, {"reply_code":"123456"}, False), "cancelled_email")
        self.assertFalse(st["pending_at"])

    def test_tick_executes_at_deadline(self):
        st=self.guard_due()
        with mock.patch.object(guard.policy,"inputs",return_value=({"armed":True,"session":"S"},{"shutdown_enabled":True,"shutdown_strict":True})),mock.patch.object(guard,"collector_ready",return_value=True):
            self.assertEqual(guard.tick(st, {}, False,logged_on_fn=lambda:False), "shutdown")
        self.assertTrue(st["done"])

    def test_tick_rechecks_login_during_final_scan(self):
        st=self.guard_due()
        self.assertEqual(guard.tick(st, {}, False, logged_on_fn=lambda: True),"cancelled_login")
        self.assertFalse(st["pending_at"])

    def test_tick_no_retry_without_provisioned_policy(self):
        st=self.guard_due()
        with mock.patch.object(guard,"execute_shutdown") as call:
            self.assertEqual(guard.tick(st, {}, False,logged_on_fn=lambda:False),"paused")
            call.assert_not_called()


class TestWatchdog(Base):
    """独立看门狗：另一进程按心跳判定 restart / lock，避免 核心 死了却看似在保护。"""

    def test_decide_matrix(self):
        self.assertEqual(wd.decide(False, None, 0), "reset")
        self.assertEqual(wd.decide(True, 10, 3), "reset")
        self.assertEqual(wd.decide(True, 999, 1), "observe")
        self.assertEqual(wd.decide(True, 999, 2), "restart")
        self.assertEqual(wd.decide(True, 999, 3), "lock")
        self.assertEqual(wd.decide(True, None, 2), "restart")

    def test_unarmed_does_nothing(self):
        sc.save_state({"armed": False, "session": self.session})
        self.assertEqual(wd.run_once(dry_run=True)["action"], "reset")

    def test_start_grace_does_not_restart(self):
        """刚武装、核心 还在启动：没有心跳是正常的，不能马上杀掉重启。"""
        self.armed_state(minutes_ago=0)
        self.assertEqual(wd.run_once(dry_run=True)["action"], "starting")

    def test_resume_after_sleep_does_not_kill_or_lock(self):
        """整机睡眠时 核心 也被挂起；唤醒后不能把"旧心跳"当成 核心 失效。"""
        self.armed_state(minutes_ago=30)
        sc.write_json_atomic(sc.CONFIG_PATH, {
            "watchdog_stale_seconds": 60, "watchdog_start_grace_seconds": 30})
        sc.write_json_atomic(wd.progress_path(), {
            "session": self.session, "misses": 2, "locked": False,
            "last_check": sc.iso(sc.now() - timedelta(minutes=20))})
        res = wd.run_once(dry_run=True)
        self.assertEqual(res["action"], "resume")
        self.assertTrue(res["resumed"])
        self.assertEqual(sc.read_json(wd.progress_path(), default={})["misses"], 0)

    def test_other_session_heartbeat_is_not_trusted(self):
        self.armed_state(minutes_ago=10)
        sc.write_json_atomic(sc.CONFIG_PATH, {
            "watchdog_stale_seconds": 60, "watchdog_start_grace_seconds": 30})
        sc.write_json_atomic(sc.HEARTBEAT_PATH, {
            "ts": sc.iso(), "session": "ARM-OTHER", "pid": 1})
        self.assertEqual(wd.run_once(dry_run=True)["action"], "observe")

    def test_stale_heartbeat_escalates(self):
        self.armed_state(minutes_ago=10)
        sc.write_json_atomic(sc.CONFIG_PATH, {
            "watchdog_stale_seconds": 60, "watchdog_start_grace_seconds": 30,
            "watchdog_max_misses": 3})
        actions = [wd.run_once(dry_run=True)["action"] for _ in range(3)]
        self.assertEqual(actions, ["observe", "restart", "lock"])
        prog = sc.read_json(wd.progress_path(), default={})
        self.assertEqual(prog["misses"], 3)
        self.assertEqual(prog["session"], self.session)

    def test_fresh_heartbeat_resets(self):
        self.armed_state(minutes_ago=10)
        sc.write_json_atomic(sc.HEARTBEAT_PATH, {
            "ts": sc.iso(), "session": self.session, "pid": 1,
            "brain_ts": sc.iso()})
        self.assertEqual(wd.run_once(dry_run=True)["action"], "reset")
        self.assertEqual(sc.read_json(wd.progress_path(), default={})["misses"], 0)

    def test_fresh_heartbeat_but_stalled_brain_is_stale(self):
        """进程活着但大脑卡死 = 哨兵失效；只看心跳会漏掉这种静默失败。"""
        self.armed_state(minutes_ago=10)
        sc.write_json_atomic(sc.CONFIG_PATH, {
            "watchdog_stale_seconds": 60, "watchdog_brain_stale_seconds": 120,
            "watchdog_start_grace_seconds": 30})
        sc.write_json_atomic(sc.HEARTBEAT_PATH, {
            "ts": sc.iso(), "session": self.session, "pid": 1,
            "brain_ts": sc.iso(sc.now() - timedelta(minutes=10))})
        res = wd.run_once(dry_run=True)
        self.assertEqual(res["action"], "observe")
        self.assertLessEqual(res["heartbeat_age"], 5)
        self.assertGreater(res["brain_age"], 120)

    def test_heartbeat_carries_brain_ts(self):
        a = self.make_agent()
        a._last_brain_ts = "2026-10-20T00:00:00+08:00"
        a.heartbeat()
        hb = sc.read_json(sc.HEARTBEAT_PATH, default={})
        self.assertEqual(hb["brain_ts"], "2026-10-20T00:00:00+08:00")
        self.assertEqual(hb["session"], self.session)


class TestPausedTaskRecovery(Base):
    """看门狗锁屏会停用自动化任务；解锁/解除后必须恢复，否则等于"误判导致不能用"。"""

    def test_paused_store_roundtrip(self):
        lk.remember_paused(self.session, ["SentinelDemoTask"])
        self.assertEqual(lk.take_paused(self.session), ["SentinelDemoTask"])
        self.assertEqual(lk.take_paused(self.session), [])
        # 不再写 state.json，避免被 核心 的内存副本覆盖
        self.assertNotIn(self.session, sc.load_state().get("paused_tasks") or {})

    def test_disarm_restores_paused_tasks(self):
        self.armed_state(locked=True)
        lk.remember_paused(self.session, ["SentinelDemoTask"])
        self.assertEqual(cli.do_disarm([]), 0)
        self.assertFalse(sc.load_state()["armed"])
        # 解除后不能残留"已锁屏"，否则控制台会一直显示红标题
        self.assertFalse(sc.load_state()["locked"])
        self.assertEqual(lk.take_paused(self.session), [])
        ev = [json.loads(l) for l in
              sc.events_path(self.session).read_text(encoding="utf-8").splitlines() if l.strip()]
        self.assertIn("auto_restore_dry_run", [e.get("kind") for e in ev])

    def test_unlock_restores_paused_tasks(self):
        """锁屏时暂停的自动化不能等"解除哨兵"才恢复；解锁即恢复。"""
        a = self.make_agent()
        lk.remember_paused(self.session, ["SentinelDemoTask"])
        a.events.push("session", event="unlock")
        a.brain_once()
        time.sleep(0.3)                    # 恢复在后台线程
        self.assertEqual(lk.take_paused(self.session), [])

    def test_answer_backdoor_is_gone(self):
        """本机 `answer --verified` 曾可伪造 credential_ok=True；命令必须不存在。"""
        self.assertNotIn("answer", cli.COMMANDS)


class TestPollBackoff(Base):
    """断网时不能让 IMAP 的阻塞按原间隔无限重试，拖住大脑并触发看门狗误判。"""

    def test_scan_failure_increments_backoff(self):
        a = self.make_agent()
        inc = {"incident_id": "INC-9", "token": "SENT-9", "rule_id": "R1", "severity": "S2",
               "summary": "x", "session": self.session, "created_at": sc.iso(), "state": "OPEN",
               "answers": []}
        a.incidents[inc["token"]] = inc
        ak.scan_mail = lambda cfg, incs, since, uidv="": ({}, since, uidv, "TimeoutError: x")
        a.settle_pass()
        self.assertEqual(a._poll_fail["mail"], 1)
        # 退避必须大于基础轮询间隔（基础值可配置，不写死 20 秒）
        self.assertGreater(a._next_poll["mail"] - time.time(),
                           float(a.config.get("mail_poll_seconds", 10)))
        # baseline 不是失败，不能触发退避
        self.assertFalse(a._is_scan_failure("baseline_established"))
        self.assertFalse(a._is_scan_failure(""))

    def test_ignored_mail_is_not_a_failure(self):
        """非白名单来信只是提示；把它当失败会让应答通道退避到 240 秒。"""
        a = self.make_agent()
        self.assertFalse(a._is_scan_failure("reader@example.invalid: ignored=1(from=x)"))
        self.assertFalse(a._is_scan_failure("ignored=1(from=x)"))
        self.assertTrue(a._is_scan_failure("reader@example.invalid: TimeoutError: x"))
        self.assertTrue(a._is_scan_failure("ignored=1(from=x); retry_from_uid=42"))


class TestArmRollback(Base):
    """拉起失败必须回滚 armed：否则"已武装但没有 核心"会让看门狗把用户锁在外面。"""

    def test_agent_exit_on_start_rolls_back(self):
        orig_popen = cli.subprocess.Popen
        orig_iw = ak.inbox_watermark

        class FakeProc:
            pid = 424242

            def poll(self):
                return 1

        try:
            ak.inbox_watermark = lambda cfg: {"ok": True, "max_uid": 0, "uidvalidity": ""}
            cli.subprocess.Popen = lambda *a, **k: FakeProc()
            cli.do_arm([])
        finally:
            cli.subprocess.Popen = orig_popen
            ak.inbox_watermark = orig_iw
        self.assertFalse(sc.load_state()["armed"])


class TestImmediateArm(Base):
    """--immediate 必须落进 state，核心据此把离开倒计时当 0。"""

    def test_immediate_arm_sets_state_flag(self):
        orig_popen = cli.subprocess.Popen
        orig_iw = ak.inbox_watermark
        orig_sleep = cli.time.sleep

        class FakeProc:
            pid = 424243

            def poll(self):
                return None

        try:
            ak.inbox_watermark = lambda cfg: {"ok": True, "max_uid": 0, "uidvalidity": ""}
            cli.subprocess.Popen = lambda *a, **k: FakeProc()
            cli.time.sleep = lambda _s: None
            cli.do_arm(["--immediate"])
        finally:
            cli.subprocess.Popen = orig_popen
            ak.inbox_watermark = orig_iw
            cli.time.sleep = orig_sleep
        st = sc.load_state()
        self.assertTrue(st["armed"])
        self.assertTrue(st["immediate_arm"])


class TestConsoleWatchdog(Base):
    def test_recent_devices_dedupes(self):
        d = sc.session_dir(self.session)
        lines = [{"kind": "device", "action": "arrival", "name": "USB#A"},
                 {"kind": "device", "action": "arrival", "name": "USB#A"},
                 {"kind": "device", "action": "arrival", "name": "USB#B"},
                 {"kind": "device", "action": "removal", "name": "USB#C"}]
        (d / "events.jsonl").write_text("\n".join(json.dumps(x) for x in lines), encoding="utf-8")
        self.assertEqual(console.recent_devices(self.session), ["USB#A", "USB#B"])

    def test_snapshot_reports_watchdog_age(self):
        self.armed_state()
        sc.write_json_atomic(sc.SENTINEL_DIR / "watchdog.json", {
            "session": self.session, "last_check": sc.iso(), "action": "reset", "misses": 0})
        snap = console.snapshot()
        self.assertIsNotNone(snap["watchdog_age"])
        self.assertLessEqual(snap["watchdog_age"], 5)
        self.assertTrue(snap["watchdog_current"])


class PathTests(unittest.TestCase):
    """sentinel_paths：数据根优先级与资源覆盖（M1.1）。"""

    def setUp(self) -> None:
        self._old_home = os.environ.get("SENTINEL_HOME")
        self._old_pd = os.environ.get("SENTINEL_PROGRAMDATA")

    def tearDown(self) -> None:
        for key, val in (("SENTINEL_HOME", self._old_home),
                         ("SENTINEL_PROGRAMDATA", self._old_pd)):
            if val is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = val

    def test_home_env_wins(self):
        with tempfile.TemporaryDirectory() as d:
            os.environ["SENTINEL_HOME"] = d
            self.assertEqual(paths.data_root(), Path(d))
            self.assertEqual(paths.evidence_dir(), Path(d) / "evidence")
            self.assertEqual(paths.logs_dir(), Path(d) / "logs")

    def test_dev_root_is_script_dir(self):
        os.environ.pop("SENTINEL_HOME", None)
        self.assertFalse(paths.is_frozen())
        self.assertEqual(paths.data_root(), paths.script_dir())

    def test_programdata_override(self):
        with tempfile.TemporaryDirectory() as d:
            os.environ["SENTINEL_PROGRAMDATA"] = d
            self.assertEqual(paths.programdata_root(), Path(d))

    def test_asset_prefers_data_root_copy(self):
        with tempfile.TemporaryDirectory() as d:
            os.environ["SENTINEL_HOME"] = d
            (Path(d) / "version.json").write_text("{}", encoding="utf-8")
            self.assertEqual(paths.asset("version.json"), Path(d) / "version.json")


class LaunchTests(unittest.TestCase):
    """子进程命令：开发态 python+脚本，打包态同级 exe+子命令（M1.6）。"""

    def test_dev_command_uses_script(self):
        cmd = launch.command("core", "run")
        self.assertEqual(cmd[0], sys.executable)
        self.assertTrue(cmd[1].endswith("sentinel_core.py"))
        self.assertEqual(cmd[2:], ["run"])

    def test_frozen_command_uses_sibling_exe(self):
        with mock.patch.object(paths, "is_frozen", return_value=True), \
                mock.patch.object(paths, "exe_dir", return_value=Path(r"C:\App")):
            self.assertEqual(launch.command("core", "run"),
                             [r"C:\App\SentinelTask.exe", "core", "run"])
            self.assertEqual(launch.command("cli", "status"),
                             [r"C:\App\Sentinel.exe", "status"])
            self.assertEqual(launch.command("console"),
                             [r"C:\App\SentinelConsole.exe"])


class DepsTests(unittest.TestCase):
    """外部依赖发现：显式覆盖优先，缺失时降级不抛异常（M1.2）。"""

    def test_python_runtime_env_override(self):
        with tempfile.NamedTemporaryFile(suffix=".exe") as f:
            with mock.patch.dict(os.environ, {"SENTINEL_PYTHON": f.name}):
                self.assertEqual(deps.python_runtime({}), Path(f.name))

    def test_config_value_preferred(self):
        with tempfile.NamedTemporaryFile(suffix=".exe") as f, \
                mock.patch.dict(os.environ, {"SENTINEL_PYTHON": ""}):
            self.assertEqual(deps.python_runtime({"python_runtime": f.name}),
                             Path(f.name))


class LoggingTests(unittest.TestCase):
    """日志：脱敏 + 轮转文件（M1.5）。"""

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="sentinel-log-"))
        self._old_logs = sc.LOGS_DIR
        sc.LOGS_DIR = self.tmp / "logs"
        logmod.reset()

    def tearDown(self) -> None:
        logmod.reset()
        sc.LOGS_DIR = self._old_logs
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_redact_masks_secrets(self):
        raw = '{"password": "abc123", "reply_code": "8062", "授权码": "kfdl"}'
        out = logmod.redact(raw)
        for secret in ("abc123", "8062", "kfdl"):
            self.assertNotIn(secret, out)
        self.assertIn("password", out)

    def test_logger_writes_redacted_rotating_file(self):
        log = logmod.get_logger("core")
        log.info("auth_code=SECRET9 connect ok")
        for h in log.handlers:
            h.flush()
        p = self.tmp / "logs" / "core.log"
        self.assertTrue(p.is_file())
        text = p.read_text(encoding="utf-8")
        self.assertIn("auth_code=***", text)
        self.assertNotIn("SECRET9", text)


class MigrateTests(unittest.TestCase):
    """数据迁移：字节级配置复制、state 清 PID、armed 拒绝（M2.2）。"""

    _KEYS = ("SENTINEL_DIR", "EVIDENCE_DIR", "CONFIG_PATH", "STATE_PATH",
             "WHITELIST_PATH", "HEARTBEAT_PATH")

    def setUp(self) -> None:
        self._orig = {k: getattr(sc, k) for k in self._KEYS}
        self.dst = Path(tempfile.mkdtemp(prefix="sentinel-dst-"))
        self.src = Path(tempfile.mkdtemp(prefix="sentinel-src-"))
        sc.SENTINEL_DIR = self.dst
        sc.EVIDENCE_DIR = self.dst / "evidence"
        sc.CONFIG_PATH = self.dst / "sentinel_config.json"
        sc.STATE_PATH = self.dst / "state.json"
        sc.WHITELIST_PATH = self.dst / "whitelist.json"
        sc.HEARTBEAT_PATH = self.dst / "core-heartbeat.json"

    def tearDown(self) -> None:
        for k, v in self._orig.items():
            setattr(sc, k, v)
        shutil.rmtree(self.dst, ignore_errors=True)
        shutil.rmtree(self.src, ignore_errors=True)

    def _call(self, args):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli.do_migrate(args)
        return rc, json.loads(buf.getvalue())

    def test_copy_bytes_and_sanitize_state(self):
        cfg_bytes = b'{"T1_seconds": 180, "reply_code": "8062"}'
        (self.src / "sentinel_config.json").write_bytes(cfg_bytes)
        sc.write_json_atomic(self.src / "whitelist.json", {"devices": ["USB#A"]})
        sc.write_json_atomic(self.src / "state.json",
                             {"armed": False, "core_pid": 4321, "session": "ARM-1"})
        ev = self.src / "evidence" / "ARM-1"
        ev.mkdir(parents=True)
        (ev / "events.jsonl").write_text('{"kind": "x"}\n', encoding="utf-8")

        rc, doc = self._call(["--from", str(self.src)])
        self.assertEqual(rc, 0)
        self.assertTrue(doc["ok"])
        self.assertEqual((self.dst / "sentinel_config.json").read_bytes(), cfg_bytes)
        st = json.loads((self.dst / "state.json").read_text(encoding="utf-8"))
        self.assertNotIn("core_pid", st)
        self.assertTrue((self.dst / "evidence" / "ARM-1" / "events.jsonl").is_file())
        self.assertTrue((self.dst / "migration.json").is_file())
        self.assertFalse((self.dst / "migration.pending").exists())

    def test_refuses_armed_source(self):
        sc.write_json_atomic(self.src / "state.json", {"armed": True})
        rc, doc = self._call(["--from", str(self.src)])
        self.assertEqual(rc, 1)
        self.assertEqual(doc["error"], "source_armed")

    def test_refuses_same_root(self):
        rc, doc = self._call(["--from", str(self.dst)])
        self.assertEqual(rc, 1)
        self.assertEqual(doc["error"], "same_root")

    def test_dry_run_writes_nothing(self):
        sc.write_json_atomic(self.src / "state.json", {"armed": False})
        rc, doc = self._call(["--from", str(self.src), "--dry-run"])
        self.assertEqual(rc, 0)
        self.assertTrue(doc["dry_run"])
        self.assertFalse((self.dst / "sentinel_config.json").exists())


class ConsoleUserTextTests(Base):
    """控制台的“用户语言”翻译层：界面只显示人话，内部编号收进详情。"""

    def test_rule_titles_cover_all_rules(self):
        for rule in ("R1", "R2", "R3", "R4", "R5", "R6"):
            self.assertNotEqual(console.rule_title(rule), "未知事件")
            self.assertTrue(console.rule_hint(rule))
        self.assertEqual(console.rule_title("R9"), "未知事件")

    def test_incident_state_and_severity_text(self):
        self.assertEqual(console.incident_state_text("OPEN"), "等待你确认")
        self.assertEqual(console.incident_state_text("ESCALATED"), "等待超时，即将锁屏")
        self.assertEqual(console.incident_state_text("LOCKED"), "已触发锁屏保护")
        self.assertEqual(console.severity_text("S2"), "需要处理")

    def test_rule_hit_is_human_readable(self):
        rec = {"ts": sc.iso(), "kind": "rule_hit", "rule_id": "R1", "severity": "S2",
               "summary": "武装期出现非豁免的人机输入"}
        ent = console.translate_event(rec)
        self.assertEqual(ent["title"], "有人正在使用键盘或鼠标")
        self.assertEqual(ent["level"], "warn")
        self.assertIn("非豁免", ent["detail"])

    def test_raw_input_noise_hidden_but_device_kept(self):
        ts = sc.iso()
        self.assertIsNone(console.translate_event(
            {"ts": ts, "kind": "event", "event_kind": "input", "device": "mouse"}))
        ent = console.translate_event(
            {"ts": ts, "kind": "event", "event_kind": "device", "action": "arrival",
             "name": "USB 存储设备"})
        self.assertIn("设备已接入", ent["title"])

    def test_timeline_collapses_repeated_entries(self):
        t0 = sc.now()
        records = []
        for i in range(3):
            records.append({"ts": sc.iso(t0 + timedelta(seconds=i * 10)),
                            "kind": "mail_failed", "error": "timeout"})
        entries = console.build_timeline(records)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["count"], 3)

    def test_timeline_keeps_distinct_events_separate(self):
        t0 = sc.now()
        records = [
            {"ts": sc.iso(t0), "kind": "armed"},
            {"ts": sc.iso(t0 + timedelta(seconds=5)), "kind": "core_start"},
        ]
        self.assertEqual(len(console.build_timeline(records)), 2)

    def test_mail_server_preset(self):
        preset = console.guess_mail_servers("someone@qq.com")
        self.assertEqual(preset["smtp_host"], "smtp.qq.com")
        self.assertEqual(preset["smtp_port"], 465)
        self.assertEqual(preset["imap_host"], "imap.qq.com")
        self.assertEqual(preset["imap_port"], 993)
        self.assertEqual(console.guess_mail_servers("someone@example.com"), {})

    def test_countdown_format(self):
        self.assertEqual(console.fmt_countdown(59), "0:59")
        self.assertEqual(console.fmt_countdown(600), "10:00")
        self.assertEqual(console.fmt_countdown(3670), "1:01:10")

    def test_snapshot_carries_incident_created_at(self):
        session = self.session
        sc.write_json_atomic(sc.STATE_PATH, {"armed": True, "session": session,
                                             "armed_at": sc.iso()})
        created = sc.iso()
        sc.write_json_atomic(sc.incidents_path(session), {"incidents": {"SENT-1": {
            "token": "SENT-1", "incident_id": "INC-1", "rule_id": "R2", "severity": "S2",
            "summary": "非白名单设备", "state": "OPEN", "created_at": created}}})
        snap = console.snapshot()
        self.assertEqual(snap["incidents"][0]["token"], "SENT-1")
        self.assertEqual(snap["incidents"][0]["created_at"], created)


class CameraSetupTests(Base):
    """相机安装编排：PowerShell 全部打桩，绝不真的装包或改注册表。"""

    def _payload(self, version: str = "1.0.2.0") -> Path:
        d = self.tmp / "camera"
        d.mkdir()
        import zipfile
        manifest = ('<?xml version="1.0" encoding="utf-8"?>'
                    '<Package><Identity Name="SentinelCam" '
                    'Publisher="CN=SentinelCam" Version="%s" /></Package>' % version)
        with zipfile.ZipFile(d / camsetup.MSIX_NAME, "w") as zf:
            zf.writestr("AppxManifest.xml", manifest)
        (d / camsetup.CER_NAME).write_bytes(b"\x30\x03\x02\x01\x00")
        (d / "pfn.txt").write_text("SentinelCam_oldpfn", encoding="ascii")
        return d

    def test_msix_version_reads_manifest(self):
        d = self._payload("1.2.3.4")
        self.assertEqual(camsetup.msix_version(d / camsetup.MSIX_NAME), (1, 2, 3, 4))

    def test_cert_thumbprint_is_sha1_of_der(self):
        cer = SENT / "sentinel_cam" / camsetup.CER_NAME
        if not cer.is_file():
            self.skipTest("shipped camera cert missing")
        thumb = camsetup.cert_thumbprint(cer)
        self.assertEqual(len(thumb), 40)
        self.assertEqual(thumb, hashlib.sha1(cer.read_bytes()).hexdigest().upper())

    def test_install_missing_payload(self):
        with mock.patch.object(camsetup, "camera_dir",
                               return_value=self.tmp / "missing"):
            res = camsetup.install()
        self.assertFalse(res["ok"])
        self.assertEqual(res["error"], "camera_payload_missing")

    def test_install_skips_same_version_and_preserves_consent(self):
        d = self._payload("1.0.2.0")
        probe = {"installed": True, "pfn": "SentinelCam_current",
                 "version": "1.0.2.0", "cert_trusted": True, "consent": "",
                 "running_user": "tester", "interactive_user": "PC\\tester"}
        with mock.patch.object(camsetup, "camera_dir", return_value=d), \
                mock.patch.object(camsetup, "camera_dirs", return_value=[d]), \
                mock.patch.object(camsetup, "_probe", return_value=dict(probe)), \
                mock.patch.object(camsetup, "_import_cert") as imp, \
                mock.patch.object(camsetup, "_add_package") as add:
            res = camsetup.install()
        self.assertTrue(res["ok"], res)
        self.assertIn("package_skipped", res["actions"])
        self.assertNotIn("package_installed", res["actions"])
        imp.assert_not_called()
        add.assert_not_called()
        self.assertEqual((d / "pfn.txt").read_text(encoding="ascii"),
                         "SentinelCam_current")

    def test_install_registers_cert_and_package(self):
        d = self._payload("1.0.2.0")
        before = {"installed": False, "pfn": "", "version": "",
                  "cert_trusted": False}
        after = {"installed": True, "pfn": "SentinelCam_current",
                 "version": "1.0.2.0", "cert_trusted": True,
                 "running_user": "tester", "interactive_user": "PC\\tester"}
        with mock.patch.object(camsetup, "camera_dir", return_value=d), \
                mock.patch.object(camsetup, "camera_dirs", return_value=[d]), \
                mock.patch.object(camsetup, "_probe",
                                  side_effect=[dict(before), dict(after)]), \
                mock.patch.object(camsetup, "_import_cert",
                                  return_value={"ok": True, "data": {}}) as imp, \
                mock.patch.object(camsetup, "_add_package",
                                  return_value={"ok": True, "data": {}}) as add:
            res = camsetup.install()
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["actions"],
                         ["cert_imported", "package_installed",
                          "pfn_updated"])
        imp.assert_called_once()
        add.assert_called_once()

    def test_install_hints_on_untrusted_cert(self):
        d = self._payload("1.0.2.0")
        with mock.patch.object(camsetup, "camera_dir", return_value=d), \
                mock.patch.object(camsetup, "_probe",
                                  return_value={"installed": False,
                                                "cert_trusted": False}), \
                mock.patch.object(camsetup, "_import_cert",
                                  return_value={"ok": False,
                                                "error": "Access denied"}):
            res = camsetup.install()
        self.assertFalse(res["ok"])
        self.assertEqual(res["error"], "cert_import_failed")

    def test_status_reports_missing_package(self):
        d = self._payload()
        with mock.patch.object(camsetup, "camera_dir", return_value=d), \
                mock.patch.object(camsetup, "_probe",
                                  return_value={"installed": False}):
            res = camsetup.status()
        self.assertFalse(res["ok"])
        self.assertIn("未安装", res["detail"])

    def test_doctor_includes_camera_check(self):
        with mock.patch.object(camsetup, "status",
                               return_value={"ok": True,
                                             "detail": "相机包 1.0.2.0 已安装并授权"}):
            payload = cli._doctor_payload()
        checks = {c["name"]: c for c in payload["checks"]}
        self.assertIn("camera_package", checks)
        self.assertTrue(checks["camera_package"]["ok"])
        self.assertFalse(checks["camera_package"]["required"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
