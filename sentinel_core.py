#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""用户会话中的事件采集、保护状态与告警处理。"""
from __future__ import annotations

import ctypes
import hashlib
import json
import os
import queue
import subprocess
import sys
import threading
import time
from ctypes import wintypes
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import sentinel_common as sc  # noqa: E402
import sentinel_launch as launch  # noqa: E402
import sentinel_logging as logmod  # noqa: E402
import sentinel_ack as ack  # noqa: E402
import sentinel_lock as lockmod  # noqa: E402
import sentinel_mail_copy as copytext
import sentinel_authorization as auth
import sentinel_delivery as delivery
import sentinel_shutdown as sd
import sentinel_notify as notify  # noqa: E402
import sentinel_capture as capture  # noqa: E402
import sentinel_beep as beepmod  # noqa: E402
import sentinel_resume as recovery
import sentinel_device_inventory as device_inventory  # noqa: E402
import sentinel_presentation as presentation  # noqa: E402
import sentinel_blackout as blackoutmod


def mouse_message(message: int, data: int = 0) -> dict:
    """Decode all physical mouse intents without recording coordinates."""
    buttons = {0x0201: 'left', 0x0202: 'left', 0x0204: 'right', 0x0205: 'right',
               0x0207: 'middle', 0x0208: 'middle', 0x020B: 'extra', 0x020C: 'extra'}
    if message == 0x0200:
        return {'action': 'move'}
    if message in (0x020A, 0x020E):
        return {'action': 'wheel', 'axis': 'horizontal' if message == 0x020E else 'vertical'}
    if message in buttons:
        button = buttons[message]
        if button == 'extra':
            button = 'x2' if (data >> 16) & 0xFFFF == 2 else 'x1'
        return {'action': 'click', 'button': button}
    return {}

def list_external_network_interfaces(api=None) -> list[str]:
    """Only removable USB/network interfaces; exclude onboard and virtual adapters."""
    api = api or device_inventory.InventoryAPI()
    return [path for path, nodes in api.interfaces('cac88484-7515-4c03-82e6-71a87abac361')
            if device_inventory.removable_parent(nodes)]


def list_uncovered_usb_interfaces(api=None) -> list[str]:
    return device_inventory.uncovered_usb_interfaces(api)


# 特权采集器（SYSTEM）写出的只读 feed 目录；核心不提权，只读这里。
SECURITY_FEED_DIR = sc.PROGRAMDATA_DIR
# SYSTEM 守护在每次开机写入的开机标识；用于识别"重启后已登录"。
BOOT_MARKER_PATH = sc.PROGRAMDATA_DIR / "boot.json"

user32 = ctypes.WinDLL("user32", use_last_error=True)
wtsapi32 = ctypes.WinDLL("wtsapi32", use_last_error=True)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

# ---------------------------------------------------------------- Win32 常量
WH_KEYBOARD_LL, WH_MOUSE_LL = 13, 14
WM_DEVICECHANGE = 0x0219
WM_WTSSESSION_CHANGE = 0x02B1
WM_TIMER, WM_CLOSE, WM_DESTROY = 0x0113, 0x0010, 0x0002
DBT_DEVICEARRIVAL, DBT_DEVICEREMOVECOMPLETE = 0x8000, 0x8004
DBT_DEVTYP_DEVICEINTERFACE, DBT_DEVTYP_VOLUME = 5, 2
DEVICE_NOTIFY_WINDOW_HANDLE = 0
NOTIFY_FOR_THIS_SESSION = 0
WTS_SESSION_LOCK, WTS_SESSION_UNLOCK = 0x7, 0x8
LLKHF_INJECTED, LLMHF_INJECTED = 0x10, 0x01
HWND_MESSAGE = ctypes.c_void_p(-3)
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000

# 卷 / HID / 便携设备(WPD) 设备接口 GUID
GUID_VOLUME = (0x53F5630D, 0xB6BF, 0x11D0, (0x94, 0xF2, 0x00, 0xA0, 0xC9, 0x1E, 0xFB, 0x8B))
GUID_HID = (0x4D1E55B2, 0xF16F, 0x11CF, (0x88, 0xCB, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30))
# 手机（MTP/PTP）、相机、便携播放器走 WPD 接口类，而不是卷或 HID。
# 只订阅卷/HID 时，这些设备接入根本不会产生 WM_DEVICECHANGE 通知——哨兵会完全"无反应"。
GUID_WPD = (0x6BDD1FC6, 0x810F, 0x11D0, (0xBE, 0xC7, 0x08, 0x00, 0x2B, 0xE2, 0x09, 0x2F))
GUID_NET = (0xCAC88484, 0x7515, 0x4C03, (0x82, 0xE6, 0x71, 0xA8, 0x7A, 0xBA, 0xC3, 0x61))


class KBDLLHOOKSTRUCT(ctypes.Structure):
    _fields_ = [("vkCode", ctypes.c_uint32), ("scanCode", ctypes.c_uint32),
                ("flags", ctypes.c_uint32), ("time", ctypes.c_uint32),
                ("dwExtraInfo", ctypes.c_void_p)]


class POINT(ctypes.Structure):
    _fields_ = [("x", ctypes.c_long), ("y", ctypes.c_long)]


class MSLLHOOKSTRUCT(ctypes.Structure):
    _fields_ = [("pt", POINT), ("mouseData", ctypes.c_uint32), ("flags", ctypes.c_uint32),
                ("time", ctypes.c_uint32), ("dwExtraInfo", ctypes.c_void_p)]


class GUID(ctypes.Structure):
    _fields_ = [("Data1", ctypes.c_uint32), ("Data2", ctypes.c_uint16),
                ("Data3", ctypes.c_uint16), ("Data4", ctypes.c_ubyte * 8)]


class DEV_BROADCAST_DEVICEINTERFACE(ctypes.Structure):
    _fields_ = [("dbcc_size", ctypes.c_uint32), ("dbcc_devicetype", ctypes.c_uint32),
                ("dbcc_reserved", ctypes.c_uint32), ("dbcc_classguid", GUID),
                ("dbcc_name", ctypes.c_wchar * 1)]


def _mk_guid(t: tuple) -> GUID:
    return GUID(t[0], t[1], t[2], (ctypes.c_ubyte * 8)(*t[3]))


def _guid_eq(a: GUID, b: GUID) -> bool:
    return (a.Data1 == b.Data1 and a.Data2 == b.Data2 and a.Data3 == b.Data3
            and bytes(a.Data4) == bytes(b.Data4))


# ---------------------------------------------------------------- 便携设备(WPD)枚举
# 本机实测（2026-10-26）：即使注册了 GUID_DEVINTERFACE_WPD，插拔手机仍收不到
# WM_DEVICECHANGE——Windows 不会为 WPD 接口向普通窗口投递该消息。因此不能只靠通知，
# 必须用 SetupAPI 周期对账；接口集合的差异才是可靠的接入/移除信号。
CM_GET_DEVICE_INTERFACE_LIST_PRESENT = 0x00000000
_cfgmgr32 = ctypes.WinDLL("cfgmgr32", use_last_error=True)
_cfgmgr32.CM_Get_Device_Interface_List_SizeW.argtypes = [
    ctypes.POINTER(wintypes.ULONG), ctypes.POINTER(GUID), wintypes.LPCWSTR, wintypes.ULONG]
_cfgmgr32.CM_Get_Device_Interface_List_SizeW.restype = wintypes.ULONG
_cfgmgr32.CM_Get_Device_Interface_ListW.argtypes = [
    ctypes.POINTER(GUID), wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.ULONG, wintypes.ULONG]
_cfgmgr32.CM_Get_Device_Interface_ListW.restype = wintypes.ULONG


def list_portable_interfaces() -> list[str]:
    """当前存在的 WPD 便携设备接口路径（手机 MTP/PTP、相机、便携播放器）。"""
    try:
        guid = _mk_guid(GUID_WPD)
        size = wintypes.ULONG(0)
        rc = _cfgmgr32.CM_Get_Device_Interface_List_SizeW(
            ctypes.byref(size), ctypes.byref(guid), None,
            CM_GET_DEVICE_INTERFACE_LIST_PRESENT)
        if rc != 0 or size.value <= 1:
            return []
        buf = ctypes.create_unicode_buffer(size.value)
        rc = _cfgmgr32.CM_Get_Device_Interface_ListW(
            ctypes.byref(guid), None, buf, size.value,
            CM_GET_DEVICE_INTERFACE_LIST_PRESENT)
        if rc != 0:
            return []
        return [p for p in buf[:].split("\x00") if p]
    except Exception:
        return []


HOOKPROC = ctypes.WINFUNCTYPE(ctypes.c_ssize_t, ctypes.c_int, wintypes.WPARAM, wintypes.LPARAM)
WNDPROC = ctypes.WINFUNCTYPE(ctypes.c_ssize_t, wintypes.HWND, ctypes.c_uint,
                             wintypes.WPARAM, wintypes.LPARAM)
WINEVENTPROC = ctypes.WINFUNCTYPE(None, ctypes.c_void_p, ctypes.c_uint, ctypes.c_void_p,
                                  ctypes.c_long, ctypes.c_long, ctypes.c_uint, ctypes.c_uint)


def _setup_prototypes() -> None:
    """64 位下句柄是指针：不设 restype 会被截断成 0/int，导致钩子/窗口"静默失败"。
    阶段 0 探针已踩过这一坑，这里一次性把用到的函数原型都固定下来。
    逐条 try/except：某个导出在本机缺失（如 WTS 系列实际在 wtsapi32）时，
    只让该项降级，不连累其余原型设置。"""
    specs = [
        (kernel32, "GetModuleHandleW", ctypes.c_void_p, [wintypes.LPCWSTR]),
        (kernel32, "GetCurrentThreadId", wintypes.DWORD, []),
        (kernel32, "OpenProcess", ctypes.c_void_p, [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]),
        (kernel32, "CloseHandle", wintypes.BOOL, [ctypes.c_void_p]),
        (kernel32, "QueryFullProcessImageNameW", wintypes.BOOL,
         [ctypes.c_void_p, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]),
        (kernel32, "GetExitCodeProcess", wintypes.BOOL,
         [ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD)]),
        (kernel32, "CreateMutexW", ctypes.c_void_p,
         [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]),
        (kernel32, "WaitForSingleObject", wintypes.DWORD, [ctypes.c_void_p, wintypes.DWORD]),
        (kernel32, "GetLastError", wintypes.DWORD, []),
        (user32, "SetWindowsHookExW", ctypes.c_void_p, [ctypes.c_int, HOOKPROC, ctypes.c_void_p, wintypes.DWORD]),
        (user32, "UnhookWindowsHookEx", wintypes.BOOL, [ctypes.c_void_p]),
        (user32, "CallNextHookEx", ctypes.c_ssize_t,
         [ctypes.c_void_p, ctypes.c_int, wintypes.WPARAM, wintypes.LPARAM]),
        (user32, "GetForegroundWindow", ctypes.c_void_p, []),
        (user32, "GetClassNameW", ctypes.c_int, [ctypes.c_void_p, wintypes.LPWSTR, ctypes.c_int]),
        (user32, "keybd_event", None, [wintypes.BYTE, wintypes.BYTE, wintypes.DWORD, ctypes.c_size_t]),
        (user32, "OpenInputDesktop", ctypes.c_void_p,
         [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]),
        (user32, "GetUserObjectInformationW", wintypes.BOOL,
         [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
          ctypes.POINTER(wintypes.DWORD)]),
        (user32, "CloseDesktop", wintypes.BOOL, [ctypes.c_void_p]),
        (user32, "GetWindowThreadProcessId", wintypes.DWORD, [ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD)]),
        (user32, "RegisterClassW", ctypes.c_ushort, [ctypes.c_void_p]),
        (user32, "CreateWindowExW", ctypes.c_void_p,
         [ctypes.c_uint, wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.c_uint, ctypes.c_int,
          ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p,
          ctypes.c_void_p, ctypes.c_void_p]),
        (user32, "DefWindowProcW", ctypes.c_ssize_t,
         [ctypes.c_void_p, ctypes.c_uint, wintypes.WPARAM, wintypes.LPARAM]),
        (user32, "DestroyWindow", wintypes.BOOL, [ctypes.c_void_p]),
        (user32, "PostMessageW", wintypes.BOOL, [ctypes.c_void_p, ctypes.c_uint, wintypes.WPARAM, wintypes.LPARAM]),
        (user32, "PostQuitMessage", None, [ctypes.c_int]),
        (user32, "RegisterDeviceNotificationW", ctypes.c_void_p, [ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD]),
        (user32, "UnregisterDeviceNotification", wintypes.BOOL, [ctypes.c_void_p]),
        (user32, "GetMessageW", ctypes.c_int,
         [ctypes.POINTER(wintypes.MSG), ctypes.c_void_p, ctypes.c_uint, ctypes.c_uint]),
        (user32, "TranslateMessage", wintypes.BOOL, [ctypes.POINTER(wintypes.MSG)]),
        (user32, "DispatchMessageW", ctypes.c_ssize_t, [ctypes.POINTER(wintypes.MSG)]),
        (user32, "SetWinEventHook", ctypes.c_void_p,
         [ctypes.c_uint, ctypes.c_uint, ctypes.c_void_p, WINEVENTPROC,
          ctypes.c_uint, ctypes.c_uint, ctypes.c_uint]),
        (user32, "UnhookWinEvent", wintypes.BOOL, [ctypes.c_void_p]),
        (wtsapi32, "WTSRegisterSessionNotification", wintypes.BOOL, [ctypes.c_void_p, wintypes.DWORD]),
        (wtsapi32, "WTSUnRegisterSessionNotification", wintypes.BOOL, [ctypes.c_void_p]),
    ]
    for dll, name, restype, argtypes in specs:
        try:
            fn = getattr(dll, name)
            if restype is not None:
                fn.restype = restype
            if argtypes:
                fn.argtypes = argtypes
        except Exception:
            pass


_setup_prototypes()

# 单实例互斥量：同一用户会话只允许一个监控核心。
# 旧核心退出（含告警线程 join）可能持续数十秒，新核心在这里等它让位。
CORE_MUTEX_NAME = r"Local\SentinelCoreInstance"
CORE_MUTEX_WAIT_SECONDS = 60
STILL_ACTIVE = 259


# ---------------------------------------------------------------- 前台进程
_fg_cache: dict[str, Any] = {"at": 0.0, "name": "", "pid": 0}


def _pid_alive(pid: int) -> bool:
    """进程是否仍存活；取不到句柄按已退出处理，避免误挡状态写盘。"""
    try:
        h = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
    except Exception:
        return False
    if not h:
        return False
    try:
        code = wintypes.DWORD()
        return bool(kernel32.GetExitCodeProcess(h, ctypes.byref(code))) and code.value == STILL_ACTIVE
    finally:
        kernel32.CloseHandle(h)


def foreground_process(fresh: bool = False, window: int = 0) -> tuple[str, int]:
    now = time.time()
    if not window and not fresh and now - _fg_cache["at"] < 0.5:
        return _fg_cache["name"], _fg_cache["pid"]
    name, pid = "", 0
    try:
        hwnd = window or user32.GetForegroundWindow()
        pidv = wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pidv))
        pid = int(pidv.value)
        h = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if h:
            buf = ctypes.create_unicode_buffer(1024)
            size = ctypes.c_uint32(1024)
            if kernel32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
                name = buf.value.rsplit("\\", 1)[-1]
            kernel32.CloseHandle(h)
    except Exception:
        pass
    if not window:
        _fg_cache.update({"at": now, "name": name, "pid": pid})
    return name, pid


# ---------------------------------------------------------------- 事件队列
import sentinel_feed


class EventQueue:
    def __init__(self) -> None:
        self.wake = threading.Event()
        self.q: queue.Queue = queue.Queue(maxsize=5000)

        self._loss_lock = threading.Lock()
        self._lost = 0

    def push(self, kind: str, **fields: Any) -> bool:
        try:
            self.q.put_nowait({"ts": sc.iso(), "kind": kind, **fields})
            if kind in ("local_disarm","device","session") or (kind=="input" and fields.get("action")!="move" and not fields.get("injected")):
                self.wake.set()
            return True
        except queue.Full:
            # Feed records remain on disk and are retried at the next poll.
            if not (kind == "session" and fields.get("event") == "security"):
                with self._loss_lock:
                    self._lost += 1
            return False

    def take_losses(self):
        with self._loss_lock:
            n, self._lost = self._lost, 0
            return n

    def drain(self) -> list[dict[str, Any]]:
        items = []
        while True:
            try:
                items.append(self.q.get_nowait())
            except queue.Empty:
                break
        return items


# ---------------------------------------------------------------- 哨兵核心
class SentinelCore:
    def __init__(self) -> None:
        self.config = sc.load_config()
        self.events = EventQueue()
        self.state = sc.load_state()
        self.session = self.state.get("session", "")
        self.hwnd: int = 0
        self.thread_id = kernel32.GetCurrentThreadId()
        self.loop_key = sc.new_loopback_key()   # 每武装周期一把、只在内存、经环境变量下发
        self.loop_port = 0
        self.server = None
        self._instance_mutex = None       # 单实例互斥量句柄（进程存活期间一直持有）
        try:
            self._inventory_api = device_inventory.InventoryAPI()
        except Exception:
            self._inventory_api = None
        self._resume = recovery.Resume()
        self._inventory_dirty = False     # 设备变化后由下一次对账重建缓存
        # 本机静默撤防单键：配置非法时退回默认 Delete，不能静默变成"没有本机出口"。
        raw_key = str(self.config.get("local_disarm_key") or "").strip()
        self.local_key = sc.parse_local_key(raw_key)
        self._local_key_invalid = bool(raw_key and self.local_key is None)
        if self.local_key is None:
            self.local_key = sc.parse_local_key(sc.DEFAULT_CONFIG["local_disarm_key"])
        # 命中单键后短暂吞掉后续键鼠：给大脑线程留出执行撤防的时间，
        # 避免主键 keyup 或紧接着的操作先被判定成 R1。
        self._local_disarm_until = 0.0
        self.responder_proc = None
        self._hooks: list[int] = []
        self._notify_handles: list[int] = []
        self._win_event_hooks: list[int] = []
        self._winevent_ref = None
        self._wndproc_ref = None
        self._hookproc_ref = None
        self._cls_name = "SentinelCoreWnd"
        self._stop = threading.Event()
        self._state_blob = ""            # save_state 脏检查：上次写盘内容
        self._inc_blob = ""              # save_incidents 脏检查
        self._inc_lock = threading.RLock()  # 工单字典：钩子/大脑/告警线程并发访问
        self._pending_disarm = False   # 本机凭据已通过 → 下一轮结算后解除武装（你已回到桌面）
        self._startup_checked = False
        # 最近一次**完整跑完**大脑轮的时刻。心跳线程把它一并写盘：
        # 心跳新鲜只说明进程活着；这个字段才说明判定/超时/锁屏兜底还在推进。
        self._last_brain_ts = sc.iso()
        self.incidents: dict[str, Any] = {}
        raw_uid = self.state.get("mail_since_uid", None)
        self.mail_since_uid: int | None = None if raw_uid is None else int(raw_uid)
        self.uidvalidity = self.state.get("mail_uidvalidity", "") or ""
        # 各应答面/巡检的节流时刻（IMAP 连接不可每轮全开，否则被限流）
        self._next_poll: dict[str, float] = {"mail": 0.0, "resend": 0.0, "seclog": 0.0}
        # 连续失败计数：断网时不要让 20s 的阻塞按原间隔无限重试，指数退避到上限。
        self._poll_fail: dict[str, int] = {"mail": 0}
        self._resend_running = False   # 补发放到后台线程，绝不阻塞大脑（否则看门狗会误判卡死）
        self._resend_thread: threading.Thread | None = None
        self._failed_logon_ts: list[float] = [
            float(x) for x in (self.state.get("failed_logon_ts") or [])][-50:]
        self._failed_logon_rids: list[str] = [
            str(x) for x in (self.state.get("failed_logon_rids") or [])][-50:]
        self._failed_logon_last_at = 0.0
        self._shutdown_requested = False          # 关机兜底只触发一次
        self._pending_shutdown_at = float(self.state.get("shutdown_pending_at") or 0.0)
        self._shutdown_reason = str(self.state.get("shutdown_reason") or "")
        self._shutdown_warned = False
        self._lock_times: list[float] = []        # 60 秒内的锁屏次数（防无限锁屏）
        self._collector_err = ""                  # 采集器错误只记一次，避免每 30s 刷
        self._input_last: dict[str, float] = {"keyboard": 0.0, "mouse": 0.0}
        self._internal_input_until = 0.0   # 核心自己注入的 Esc 不写进输入证据
        self._fg_last = ""            # R5 去抖：同一前台进程只报一次
        self._sec_last = str(self.state.get("sec_last") or "")   # 安全事件水位（跨重启续用）
        self._unlock_probe_count = 0   # 连续"桌面已解锁"探测次数（需连续 2 次才解除）
        self._shutdown_probe_at = 0.0  # 关机判定里"疑似解锁"的首次探测时刻
        self._last_lock_event_at = 0.0   # feed 里最近一次 4800（锁定）
        self._last_unlock_event_at = 0.0  # feed 里最近一次 4801/4624 交互式成功
        self._sec_seen = self._saved_ids()  # 与 _sec_last 同一秒内已处理的事件键（防重复/防漏）
        self._seclog_disabled = False  # 同一轮采集异常只发一次提醒
        self._wpd_seen: set[str] | None = None  # 便携设备基线（None = 尚未建立，首轮不误报）
        self._wpd_next_poll = 0.0               # 便携设备对账节流（3 秒一次）
        self._device_names = None               # 设备清单分类缓存（接口路径 → 可读名称/类别）
        self._device_catalog_at = 0.0
        self.blackout = blackoutmod.Blackout(self)
        self._mail_job = None
        self._mail_posted = threading.Event()
        self._camera_token = ""
        self._mail_async = False
        self._scan_ok = False
        self._ticket = self.state.get("shutdown_ticket") or {}
        self._final_started = 0
        self._unlock_signal = False
        self._pending_unlock = None
        self._lock_check = 0
        self._lock_started = 0.0
        self._lock_alarm_token = ""
        self._blackout_keys: set[int] = set()
        self._blackout_buttons: set[str] = set()

    def _blackout_swallow(self, message: int, key: int = 0, data: int = 0) -> bool:
        """Consume physical input on the mask even when Windows denies focus.

        Matching releases remain consumed after wake, avoiding click-through.
        This runs only for non-injected input and never records key values.
        """
        active = self.blackout.visible
        if message in (0x0100, 0x0104):
            if active:
                self._blackout_keys.add(key)
            consume = active or key in self._blackout_keys
        elif message in (0x0101, 0x0105):
            consume = active or key in self._blackout_keys
            self._blackout_keys.discard(key)
        else:
            details = mouse_message(message, data)
            if details.get('action') == 'move' or not details:
                return False
            button = details.get('button', '')
            consume = active or bool(button and button in self._blackout_buttons)
            if message in (0x0201, 0x0204, 0x0207, 0x020B) and active:
                self._blackout_buttons.add(button)
            elif message in (0x0202, 0x0205, 0x0208, 0x020C):
                self._blackout_buttons.discard(button)
        if active and consume:
            self.blackout.wake.set()  # Manager closes the overlay off the hook thread.
        return consume

    # ============================================================ 采集
    @staticmethod
    def _hotkey_swallow(vk: int, alt: bool, ctrl: bool) -> bool:
        """报警期间要吞掉的系统快捷键（Ctrl+Alt+Del 用户态吞不掉，保留为紧急出口）。"""
        if vk in (0x5B, 0x5C):          # Win / Win
            return True
        if vk == 0x09 and alt:          # Alt+Tab / Alt+Shift+Tab
            return True
        if vk == 0x1B and ctrl:         # Ctrl+Esc / Ctrl+Shift+Esc
            return True
        if vk == 0x73 and alt:          # Alt+F4
            return True
        return False

    def _should_swallow_hotkey(self, vk: int) -> bool:
        if not self.config.get("block_hotkeys_during_incident", True):
            return False
        if not self._has_open_incident():
            return False
        alt = bool(user32.GetAsyncKeyState(0x12) & 0x8000)
        ctrl = bool(user32.GetAsyncKeyState(0x11) & 0x8000)
        return self._hotkey_swallow(int(vk), alt, ctrl)

    def _local_key_matches(self, vk: int) -> bool:
        """物理按键是否命中"本机静默撤防"单键（不判断是否已武装）。"""
        key = self.local_key
        return bool(key and int(vk) == int(key["vk"]))

    def _local_disarm_key_event(self, key: int, injected: bool) -> bool:
        """键盘钩子的本机口令判定；返回 True 表示吞掉这个按键。

        只处理物理输入：注入键（自动化/远程工具）不能触发本机撤防。
        命中后 5 秒内继续吞后续键鼠，给大脑线程留出撤防时间。
        """
        if injected:
            return False
        if time.monotonic() < self._local_disarm_until:
            return True
        if not self.state.get("armed") or not self._local_key_matches(key):
            return False
        self._local_disarm_until = time.monotonic() + 5.0
        # 不在事件/日志里写具体键名，避免把"本机口令"落到可读文件。
        self.events.push("local_disarm", event="key")
        self.blackout.wake.set()
        return True

    def send_escape(self) -> None:
        """收起压在黑屏之上的开始菜单/搜索面板；注入键不参与告警判定。"""
        try:
            self._internal_input_until = time.monotonic() + 0.4
            user32.keybd_event(0x1B, 0, 0, 0)
            user32.keybd_event(0x1B, 0, 0x0002, 0)
        except Exception:
            pass

    def _install_hooks(self) -> None:
        def _hook(ncode, wparam, lparam):
            if ncode == 0:
                try:
                    dev, injected, action = "", None, ""
                    details = {}
                    key, mouse_data = 0, 0
                    if wparam in (0x0100, 0x0101, 0x0104, 0x0105):  # key down/up/sys
                        kb = ctypes.cast(ctypes.c_void_p(lparam), ctypes.POINTER(KBDLLHOOKSTRUCT)).contents
                        key = int(kb.vkCode)
                        injected = bool(kb.flags & LLKHF_INJECTED)
                        # 本机静默撤防单键 + 命中后的收尾窗口，统一走
                        # _local_disarm_key_event（也是单元测试覆盖的真实判定路径）。
                        if self._local_disarm_key_event(key, injected):
                            return 1
                        # 报警期间吞掉 Win/Alt+Tab/Ctrl+Esc/Alt+F4：应答窗不能被轻松切走。
                        # 只在有 OPEN/ESCALATED 工单时生效；结算/超时后立即恢复。
                        if self._should_swallow_hotkey(key):
                            return 1
                        dev, action = "keyboard", "key"
                    elif mouse_message(wparam):
                        ms = ctypes.cast(ctypes.c_void_p(lparam), ctypes.POINTER(MSLLHOOKSTRUCT)).contents
                        dev, injected = "mouse", bool(ms.flags & LLMHF_INJECTED)
                        mouse_data = int(ms.mouseData)
                        details = mouse_message(wparam, int(ms.mouseData))
                        action = details.pop('action')
                        # 撤防收尾窗口里的点击/滚轮也不能漏进告警。
                        if (not injected and action in ("click", "wheel")
                                and time.monotonic() < self._local_disarm_until):
                            return 1
                    # 采集节流：鼠标移动 1s 内只记一条（避免每秒上百条写盘）；
                    # 键盘/点击/滚轮是真正的操作意图，不能被节流丢掉。
                    consume = bool(dev and not injected and self._blackout_swallow(wparam, key, mouse_data))
                    now = time.time()
                    internal = bool(injected and time.monotonic() < self._internal_input_until)
                    # 单键方案不做任何修饰键豁免：Ctrl/Alt/Shift/Win 单独按下
                    # 也按普通输入处理，避免"组合键第一步"式的误报路径。
                    if dev and not internal and (
                                action in ("key", "click", "wheel")
                                or now - self._input_last.get(dev, 0.0) >= 1.0):
                        self._input_last[dev] = now
                        fg_name, fg_pid = foreground_process(fresh=action != 'move')
                        self.events.push("input", device=dev, injected=bool(injected),
                                         action=action, fg=fg_name, fg_pid=fg_pid,
                                         blackout_input=consume or self.blackout.visible or self.blackout.owns(fg_pid),
                                         **details)
                    if consume:
                        return 1
                except Exception:
                    pass
            return user32.CallNextHookEx(None, ncode, wparam, lparam)

        self._hookproc_ref = HOOKPROC(_hook)
        for which in (WH_KEYBOARD_LL, WH_MOUSE_LL):
            h = user32.SetWindowsHookExW(which, self._hookproc_ref, kernel32.GetModuleHandleW(None), 0)
            if h:
                self._hooks.append(h)
        # 钩子装不上 = 完全看不见输入，属于静默失效，必须留证据而不是照常运行
        if len(self._hooks) != 2:
            sc.record_event(self.session, "hook_install_failed", installed=len(self._hooks))
            self._notify_custom_async("【哨兵·输入监控不完整】", "键盘或鼠标监听未正常启动。请在本机检查。")

    def _install_fg_hook(self) -> None:
        """R5 采集：前台窗口切换（SetWinEventHook，OUTOFCONTEXT 走本线程消息队列）。
        去抖：同一前台进程只推一次，避免窗口切换风暴灌满事件队列。"""
        EVENT_SYSTEM_FOREGROUND = 0x0003
        WINEVENT_OUTOFCONTEXT = 0x0000
        WINEVENT_SKIPOWNPROCESS = 0x0002

        def _cb(hook, event, hwnd, idobj, idchild, thread, t):
            if event != EVENT_SYSTEM_FOREGROUND:
                return
            # Resolve the window carried by this event, not a later foreground
            # window (activation can already have returned to the shell).
            name, pid = foreground_process(fresh=True, window=hwnd)
            self._push_foreground(name, pid)

        self._winevent_ref = WINEVENTPROC(_cb)
        h = user32.SetWinEventHook(EVENT_SYSTEM_FOREGROUND, EVENT_SYSTEM_FOREGROUND, 0,
                                   self._winevent_ref, 0, 0,
                                   WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS)
        if h:
            self._win_event_hooks.append(h)
        else:
            sc.record_event(self.session, "fg_hook_install_failed",
                            detail="SetWinEventHook returned 0")

    def _push_foreground(self, name: str, pid: int = 0) -> None:
        """R5 去抖：同一前台进程只推一次（窗口切换风暴不该灌满事件队列）。"""
        controlled = self.blackout.owns(pid) or bool(
            self.blackout.pid and getattr(self, '_fg_last_pid', 0) == self.blackout.pid
            and pid == self.blackout.previous_pid)
        self._fg_last_pid = pid
        if name and name != self._fg_last:
            self._fg_last = name
            self.events.push("foreground", fg=name, fg_pid=pid, blackout_transition=controlled)

    def _wndproc(self, hwnd, msg, wparam, lparam):
        if msg == WM_DEVICECHANGE:
            self._on_device_change(wparam, lparam)
        elif msg == WM_WTSSESSION_CHANGE:
            if wparam == WTS_SESSION_UNLOCK:
                if self.state.get("windows_session") not in (None, lparam):
                    return 0
                self._unlock_signal = True
                self._pending_unlock = dict(event="unlock", ts=sc.iso(),
                    local_console=(kernel32.WTSGetActiveConsoleSessionId() == lparam))
                self.events.push("session", **self._pending_unlock)
            elif wparam == WTS_SESSION_LOCK:
                self.events.push("session", event="lock")
        elif msg == WM_CLOSE:
            user32.DestroyWindow(hwnd)
        elif msg == WM_DESTROY:
            user32.PostQuitMessage(0)
            return 0
        return user32.DefWindowProcW(hwnd, msg, wparam, lparam)

    def _on_device_change(self, wparam: int, lparam: int) -> None:
        if wparam not in (DBT_DEVICEARRIVAL, DBT_DEVICEREMOVECOMPLETE):
            return
        # 设备集合可能已变：下一次对账重建 InventoryAPI 缓存。
        self._inventory_dirty = True
        try:
            hdr_type = ctypes.cast(ctypes.c_void_p(lparam), ctypes.POINTER(ctypes.c_uint32))[1]
            if hdr_type != DBT_DEVTYP_DEVICEINTERFACE:
                return
            dbi = ctypes.cast(ctypes.c_void_p(lparam),
                              ctypes.POINTER(DEV_BROADCAST_DEVICEINTERFACE)).contents
            name = ctypes.wstring_at(ctypes.addressof(dbi) + DEV_BROADCAST_DEVICEINTERFACE.dbcc_name.offset)
            if _guid_eq(dbi.dbcc_classguid, _mk_guid(GUID_VOLUME)):
                cls = "volume"
            elif _guid_eq(dbi.dbcc_classguid, _mk_guid(GUID_HID)):
                cls = "hid"
            elif _guid_eq(dbi.dbcc_classguid, _mk_guid(GUID_WPD)):
                cls = "portable"
            elif _guid_eq(dbi.dbcc_classguid, _mk_guid(GUID_NET)):
                # Ignore internal/Wi-Fi/virtual adapters: only removable external devices.
                # Network interfaces are reconciled below on the brain thread.
                # SetupAPI on this window/hook thread could delay input hooks.
                return
            else:
                cls = "other"
            self.events.push("device",
                             action=("arrival" if wparam == DBT_DEVICEARRIVAL else "removal"),
                             cls=cls, name=name, **(
                                 {"sleep_bias": (recovery.clocks() or (-1,))[0]}
                                 if cls == "volume" and wparam == DBT_DEVICEREMOVECOMPLETE else {}))
        except Exception as exc:
            self.events.push("device", action="unknown", cls="other",
                             name="", error="%s: %s" % (type(exc).__name__, exc))

    def _create_window(self) -> None:
        self._wndproc_ref = WNDPROC(self._wndproc)

        class WNDCLASS(ctypes.Structure):
            _fields_ = [("style", ctypes.c_uint), ("lpfnWndProc", WNDPROC),
                        ("cbClsExtra", ctypes.c_int), ("cbWndExtra", ctypes.c_int),
                        ("hInstance", wintypes.HINSTANCE), ("hIcon", ctypes.c_void_p),
                        ("hCursor", ctypes.c_void_p), ("hbrBackground", ctypes.c_void_p),
                        ("lpszMenuName", wintypes.LPCWSTR), ("lpszClassName", wintypes.LPCWSTR)]

        wc = WNDCLASS()
        wc.lpfnWndProc = self._wndproc_ref
        wc.hInstance = kernel32.GetModuleHandleW(None)
        wc.lpszClassName = self._cls_name
        user32.RegisterClassW(ctypes.byref(wc))
        self.hwnd = user32.CreateWindowExW(0, self._cls_name, "sentinel", 0, 0, 0, 0, 0,
                                           HWND_MESSAGE, None, wc.hInstance, None)
        for guid in (GUID_VOLUME, GUID_HID, GUID_WPD, GUID_NET):
            flt = DEV_BROADCAST_DEVICEINTERFACE()
            flt.dbcc_size = ctypes.sizeof(flt)
            flt.dbcc_devicetype = DBT_DEVTYP_DEVICEINTERFACE
            flt.dbcc_classguid = _mk_guid(guid)
            h = user32.RegisterDeviceNotificationW(self.hwnd, ctypes.byref(flt),
                                                   DEVICE_NOTIFY_WINDOW_HANDLE)
            if h:
                self._notify_handles.append(h)
        wtsapi32.WTSRegisterSessionNotification(self.hwnd, NOTIFY_FOR_THIS_SESSION)

    def _uninstall(self) -> None:
        for h in self._hooks:
            user32.UnhookWindowsHookEx(h)
        self._hooks = []
        for h in self._win_event_hooks:
            user32.UnhookWinEvent(h)
        self._win_event_hooks = []
        for h in self._notify_handles:
            user32.UnregisterDeviceNotification(h)
        self._notify_handles = []
        if self.hwnd:
            wtsapi32.WTSUnRegisterSessionNotification(self.hwnd)

    # ============================================================ 单实例
    def _acquire_instance_mutex(self) -> bool:
        """同一用户会话只允许一个监控核心。

        旧核心在解除后可能还要 join 告警线程（最长约 55s）；新核心在这里
        等它退出后再接管，避免两套全局钩子、重复告警/锁屏与状态互写。
        """
        h = kernel32.CreateMutexW(None, True, CORE_MUTEX_NAME)
        if not h:
            # 创建失败不阻断保护；brain_once 的 session 守卫与 save_state 核对仍生效。
            return True
        if ctypes.get_last_error() == 183:  # ERROR_ALREADY_EXISTS
            rc = kernel32.WaitForSingleObject(h, CORE_MUTEX_WAIT_SECONDS * 1000)
            if rc not in (0, 0x80):          # WAIT_OBJECT_0 / WAIT_ABANDONED
                kernel32.CloseHandle(h)
                return False
        self._instance_mutex = h
        return True

    # ============================================================ 回环服务
    def _start_loopback(self) -> None:
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        core = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):  # 静音
                pass

            def _authed(self) -> bool:
                return self.headers.get("X-Sentinel-Key", "") == core.loop_key

            def _send(self, code: int, payload: dict[str, Any]) -> None:
                body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                if not self._authed():
                    self._send(403, {"ok": False, "error": "bad key"}); return
                if self.path == "/state":
                    view = core.open_incidents_view()
                    self._send(200, {"ok": True, "incidents": view,
                                     "notify_busy": any(not i.get("notified") for i in view),
                                     "lock_enabled": bool(core.config.get("lock_enabled", True))})
                else:
                    self._send(404, {"ok": False})

            def do_POST(self):
                if not self._authed():
                    self._send(403, {"ok": False, "error": "bad key"}); return
                if self.path != "/answer":
                    self._send(404, {"ok": False}); return
                try:
                    n = int(self.headers.get("Content-Length", "0") or 0)
                    payload = json.loads(self.rfile.read(n).decode("utf-8") or "{}")
                except Exception:
                    self._send(400, {"ok": False, "error": "bad json"}); return
                rec = core.accept_local_answer(payload)
                self._send(200 if rec.get("ok") else 400, rec)

        try:
            self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            self.loop_port = self.server.server_address[1]
            threading.Thread(target=self.server.serve_forever, daemon=True).start()
        except Exception as exc:
            sc.record_event(self.session, "loopback_failed", error="%s: %s" % (type(exc).__name__, exc))

    def accept_local_answer(self, payload: dict[str, Any]) -> dict[str, Any]:
        token = payload.get("token", "")
        verdict = "deny" if payload.get("verdict") == "deny" else "allow"
        # fail-closed：必须**显式** credential_ok=True 才认"允许"。
        # 用 .get(..., True) 之类默认值会被"漏填字段"变成放行，等于绕开凭据闸。
        credential_ok = payload.get("credential_ok") is True
        if verdict == "allow" and not credential_ok:
            return {"ok": False, "error": "credential not verified"}
        d = sc.answers_dir(self.session)
        p = d / ("local-%s-%s.json" % (time.strftime("%H%M%S"), token[-4:]))
        sc.write_json_atomic(p, {"ts": sc.iso(), "at": sc.iso(), "token": token, "verdict": verdict,
                                 "credential_ok": credential_ok, "session": self.session})
        sc.record_event(self.session, "local_answer", token=token, verdict=verdict)
        # 自动解除统一放在 settle()：应答器（回环）与控制台（答案文件）走的是同一条结算路径，
        # 只在回环这里置位会让控制台的"验证并解除"实际不解除。
        return {"ok": True}

    def open_incidents_view(self) -> list[dict[str, Any]]:
        out = []
        t2 = int(self.config.get("T2_seconds", 600))
        for inc in self.incidents.values():
            if inc.get("state") in ("OPEN", "ESCALATED"):
                created = sc.parse_iso(inc.get("created_at", "")) or sc.now()
                left = t2 - int((sc.now() - created).total_seconds())
                out.append({"token": inc["token"], "severity": inc.get("severity"),
                            "summary": inc.get("summary"), "seconds_left": max(0, left),
                            "age": max(0, t2 - left),
                            "notified": bool(inc.get("notified"))})
        return out

    # ============================================================ 判定
    def _whitelisted_process(self, name: str) -> bool:
        wl = {p.lower() for p in self.config.get("whitelist_processes", [])}
        base = (name or "").lower()
        return bool(base) and (base in wl or any(base == w or base.endswith("\\" + w) for w in wl))

    def _lock_screen_process(self, name: str) -> bool:
        """前台进程是否是锁屏界面本身（LockApp.exe / LogonUI.exe）。"""
        base = (name or "").strip().lower().rsplit("\\", 1)[-1]
        if not base:
            return False
        names = self.config.get("lock_screen_processes") or ["LockApp.exe", "LogonUI.exe"]
        return base in {str(n).strip().lower() for n in names}

    def _on_lock_screen(self, ev: dict[str, Any]) -> bool:
        """该输入是否发生在锁屏界面（2026-10-27 修复：报警后解锁被二次报警）。

        判定依据任一成立即算：
          1) 前台是锁屏 UI（LockApp.exe / LogonUI.exe）；
          2) 状态里已确认锁定 —— 也覆盖"刚解锁、解锁事件还没被采集到"的十秒窗口。

        锁屏期间桌面不可达，输入只可能是本人在输密码；真正的防线是 Windows 凭据，
        输错由 4625 计数兜底（_note_failed_logon），不需要 R1 再报一次。
        不豁免则会出现"报警→锁屏→主人输密码→再报警"的循环（实测 11:47 报警、
        11:53 在 LockApp 上点一下就二次锁屏，密码验证被打断还留下 4625）。
        """
        if self._lock_screen_process(ev.get("fg", "")):
            return True
        return bool(self.state.get("locked"))

    def _pid_image_name(self, pid: int) -> str:
        """进程映像名（小写、不含路径）；取不到返回空串。"""
        try:
            h = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
        except Exception:
            return ""
        if not h:
            return ""
        try:
            buf = ctypes.create_unicode_buffer(1024)
            size = ctypes.c_uint32(1024)
            if kernel32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
                return buf.value.rsplit("\\", 1)[-1].lower()
        finally:
            kernel32.CloseHandle(h)
        return ""

    def _pid_is_console(self, pid: int) -> bool:
        """控制台进程：开发态 python.exe，打包态 SentinelConsole.exe。

        打包后控制台的映像名不再是 python*；旧实现只认 python，导致
        console.pid 永远匹配不上，点控制台按钮/输密码会被判成 R1。
        """
        image = self._pid_image_name(pid)
        return image.startswith("python") or image == "sentinelconsole.exe"

    def _has_open_incident(self) -> bool:
        with self._inc_lock:
            return any(i.get("state") in ("OPEN", "ESCALATED") for i in self.incidents.values())

    def _console_action_fresh(self, ttl: int = 60) -> bool:
        """控制台里刚点过"启用/解除/裁决"等按钮 → 60s 内它前台的输入不算入侵。

        必须配合"前台 PID 就是控制台"一起判断，否则在别的窗口里打字也会被豁免。
        """
        rec = sc.read_json(sc.SENTINEL_DIR / "console-action.json", default={}) or {}
        ts = sc.parse_iso(rec.get("ts", ""))
        return bool(ts) and (sc.now() - ts).total_seconds() <= ttl

    def _is_own_window(self, pid: Any) -> bool:
        try:
            p = int(pid or 0)
        except (TypeError, ValueError):
            return False
        if p <= 0:
            return False
        rp = getattr(self.responder_proc, "pid", None)
        if rp is not None:
            try:
                if p == int(rp):
                    # 应答器只在"有工单要处理"时豁免；没有工单时它根本不该是前台
                    return self._has_open_incident()
            except (TypeError, ValueError):
                pass
        try:
            cp = int((sc.SENTINEL_DIR / "console.pid").read_text(encoding="utf-8").strip())
        except Exception:
            return False
        if p != cp or not self._pid_is_console(p):
            return False
        # 控制台：工单处理期间，或刚点过按钮的 60s 内，才算"哨兵自己的操作"
        return self._has_open_incident() or self._console_action_fresh()

    # 设备清单已经能按父设备/音频类/HID 用途分类；告警判定和文案直接复用它，
    # 避免这里再维护一套"看到 HID 就当键鼠"的粗分类。
    AUDIO_DEVICE_HINTS = ("音频", "耳机", "音响", "麦克风", "通话")

    def _device_catalog(self):
        nowt = time.time()
        if self._device_names is not None and nowt - self._device_catalog_at < 10:
            return self._device_names
        groups = (sc.read_json(sc.WHITELIST_PATH, default={}) or {}).get("device_groups") or {}
        try:
            connected = device_inventory.connected_devices()
        except Exception:
            connected = []
        self._device_names = presentation.DeviceNames(groups, connected)
        self._device_catalog_at = nowt
        return self._device_names

    def _device_label(self, name: str) -> str:
        try:
            return self._device_catalog().describe(name)
        except Exception:
            return presentation.DeviceNames().describe(name)

    def _device_category(self, name: str) -> str:
        try:
            return self._device_catalog().category(name)
        except Exception:
            return presentation.device_kind(name, "")

    def _is_audio_device(self, name: str) -> bool:
        category = self._device_category(name)
        return any(hint in category for hint in self.AUDIO_DEVICE_HINTS)

    def _whitelisted_device(self, name: str) -> bool:
        wl = sc.read_json(sc.WHITELIST_PATH, default={}) or {}
        devs = [d.lower() for d in wl.get("devices", [])]
        n = (name or "").lower()
        return any(d and d in n for d in devs)

    def judge(self, ev: dict[str, Any]) -> tuple[str, str, str] | None:
        """返回 (rule_id, severity, summary) 或 None（不构成事件）。"""
        armed_at = sc.parse_iso(self.state.get("armed_at", ""))
        if armed_at:
            grace = (0 if self.state.get("immediate_arm")
                     else int(self.config.get("grace_seconds", 60)))
            now = sc.now()
            observed = sc.parse_iso(ev.get('ts', '')) or now
            if observed < armed_at or observed > now:
                observed = now
            # The queue is drained every two seconds. Input that happened during
            # departure grace must not become an alarm just because it was read late.
            if (observed - armed_at).total_seconds() < grace:
                return None  # D8 宽限期
        if ev["kind"] == "input":
            if ev.get("injected"):
                return None  # 本机合成输入（自动化）→ 白名单
            if self._on_lock_screen(ev):
                return None  # 锁屏界面上的点击/按键 = 主人在解锁，不是入侵
            if ev.get("device") == "mouse" and ev.get("action") == "move":
                # 单纯的鼠标移动（桌面振动、光电抖动）不算入侵；
                # 点击、滚轮、键盘才是真正的人机操作意图。
                return None
            if ev.get('blackout_input') or self.blackout.owns(ev.get('fg_pid')):
                return ('R1', 'S2', '黑屏警备期出现人机操作（%s）' %
                        (ev.get('button') or ev.get('axis') or ev.get('device', '?')))
            if self._is_own_window(ev.get("fg_pid")):
                return None  # 哨兵自己的应答窗/控制台，输密码不该算入侵
            if self._whitelisted_process(ev.get("fg", "")):
                return None
            return ("R1", "S2", "武装期出现非豁免的人机输入（%s，前台 %s）"
                    % (ev.get("device", "?"), ev.get("fg") or "?"))
        if ev["kind"] == "foreground":
            if ev.get('blackout_transition') or self.blackout.foreground_exempt(ev.get('fg_pid')):
                return None
            # R5（S1，仅通知）：非白名单前台应用切换。采集侧由 WinEventHook 供给，缺失则不产生。
            if ev.get("injected"):
                return None
            if self._lock_screen_process(ev.get("fg", "")):
                return None  # 锁屏界面是我们自己锁出来的，不是"异常前台应用"
            if self._is_own_window(ev.get("fg_pid")):
                return None
            if self._whitelisted_process(ev.get("fg", "")):
                return None
            return ("R5", "S1", "非白名单前台应用切换：%s" % ev.get("fg", ""))
        if ev["kind"] == "device":
            if ev.get("action") != "arrival":
                return None
            name = ev.get("name", "")
            if self._whitelisted_device(name):
                return None
            label = self._device_label(name)
            if ev.get("cls") in ("volume", "portable"):
                # portable = 手机(MTP/PTP)/相机/便携播放器：同样能读写本机数据，按可移动存储处理。
                return ("R2", "S2", "非白名单可移动设备接入：%s" % label)
            if ev.get("cls") == "hid":
                # 蓝牙耳机/音响等音频设备会附带 HID 控制接口，重连或音频流切换时
                # 该接口会反复 arrival/removal；它不是外接键鼠，不能按 R3 报警。
                if self._is_audio_device(name):
                    return None
                return ("R3", "S2", "非白名单外接输入设备接入：%s" % label)
            return None
        if ev["kind"] == "session":
            if ev.get("event") == "unlock":
                # 能解锁 = 已经通过了 Windows 凭据。真正拿着密码的人，哨兵本来就拦不住；
                # 而"锁屏超时后自己回来解锁"是每天都会发生的正常动作，判 S3 会在 10 分钟后
                # 把主人再次锁在外面。因此解锁只记 S1 通知（在本机蜂鸣之外不再升级）。
                return ("R4", "S1", "武装期锁屏被解除（本人凭据已通过）")
            if ev.get("event") == "security":
                eid = ev.get("eid")
                if eid == "4800":
                    return None            # 工作站被锁定本身不是异常
                if eid == "4801":
                    return ("R4", "S1", "武装期锁屏被解除（本人凭据已通过）")
                if eid == "4625":
                    # 失败登录本身**不触发锁屏**：只用于"已经在报警锁屏"时的关机计数。
                    # 否则 UAC 输入错误、后台服务账号失败都会把正在用电脑的人锁在外面。
                    return None
                lt = str(ev.get("logon_type") or "")
                if eid == "4624":
                    if lt in ("2", "7", "11"):
                        # 交互式/解锁/缓存交互登录 = 人就在机器前且已通过凭据 → 通知级
                        return ("R4", "S1", "武装期交互式登录（本人凭据已通过）")
                    if lt == "10":
                        # 远程交互（RDP）才是异常
                        return ("R4", "S3", "%s（安全事件 4624，LogonType=10）"
                                % (ev.get("summary") or "远程登录"))
                    # 3/5/4/8/9/未知 = 网络/服务/批处理等后台登录，**不能当成入侵**：
                    # 采集器自己每分钟就是一个 LogonType=5，误判会把机器每分钟锁一次。
                    return None
                return ("R4", "S3", "%s（安全事件 %s）" % (ev.get("summary") or "登录界面活动", eid))
            return None
        return None

    # ============================================================ 工单
    def open_incident(self, rule_id: str, severity: str, summary: str,
                      evidence: dict[str, Any] | None = None,
                      immediate: bool = True) -> dict[str, Any]:
        inc = {"incident_id": sc.new_incident_id(), "token": sc.new_token(),
               "rule_id": rule_id, "severity": severity, "summary": summary,
               "session": self.session, "created_at": sc.iso(), "state": "OPEN",
               "message_id": "", "notified": None, "answers": [],
               "mail_description": copytext.describe(rule_id, summary, evidence),
               "mail_event_at": (evidence or {}).get("at") or (evidence or {}).get("ts"),
               "mail_immediate": immediate and self.config.get("lock_on_alarm", False),
               "mail_screen": "未随信附上" if self.config.get("capture_on_alarm", False) else "未启用",
               "mail_webcam": "未随信附上" if self.config.get("capture_webcam", False) else "未启用"}
        with self._inc_lock:
            # An immediate lock protects the screen; it does not decide who authorised the event.
            window = 600 if inc["mail_immediate"] else min(600, max(1, int(self.config.get("T2_seconds", 600))))
            opened = sc.parse_iso(inc["created_at"]).timestamp()
            inc["ticket"] = auth.ticket("A", self.session, opened + window, inc["token"])
            inc["ticket"]["direct_only"] = True
            inc["decision"] = "pending"
            self._next_poll["mail"] = 0
            self.incidents[inc["token"]] = inc
            self.save_incidents()
        sc.record_event(self.session, "incident_open", incident_id=inc["incident_id"],
                        token=inc["token"], rule_id=rule_id, severity=severity,
                        summary=summary, evidence=evidence or {})
        # Remove our overlay before evidence. Bounded stop cannot hold up locking.
        blackout_cleared = self.blackout.stop('alarm')
        if not blackout_cleared and self.config.get('capture_on_alarm', False):
            inc["mail_screen"] = copytext.picture_error("blackout_stop_timeout")
            sc.record_event(self.session, 'screen_capture_failed', reason='blackout_stop_timeout')
        # 可选鸣笛：仅在明确启用后播放；异步播放，不阻塞判定线程。
        try:
            def report_beep(kind, data):
                sc.record_event(self.session, kind, incident_id=inc["incident_id"], **data)
            if self.config.get("alarm_beep_enabled") is True:
                status = beepmod.alarm(self.config, report=report_beep)
                if status != "started":
                    report_beep("beep_skipped", {"reason": status})
        except Exception as exc:
            sc.record_event(self.session, "beep_error",
                            error="%s: %s" % (type(exc).__name__, exc))
        # 相机抓拍器必须在锁屏之前启动：锁屏后 Explorer 可能无法再激活打包应用。
        # 先启动助手，让应用激活和相机初始化与后续截图重叠。
        if self.config.get("capture_webcam", False):
            # The packaged helper has one request file. Never attach an in-flight photo to another incident.
            with self._inc_lock:
                free = not self._camera_token
                if free:
                    self._camera_token = inc["token"]
            ctx = {"ok":False, "reason":"camera_busy"}
            if free:
                try:
                    ctx = capture.start_webcam(
                        timeout=int(self.config.get("capture_webcam_timeout_seconds", 8)),
                        width=int(self.config.get("capture_webcam_width", 1280) or 0),
                        height=int(self.config.get("capture_webcam_height", 720) or 0))
                except Exception:
                    ctx = {"ok":False, "reason":"launch_failed"}
                if not ctx.get("ok"):
                    with self._inc_lock:
                        self._camera_token = ""
            if ctx.get("ok"):
                with self._inc_lock:
                    inc["webcam_ctx"] = ctx
                    self.save_incidents()
            else:
                inc["mail_webcam"] = copytext.picture_error(ctx.get("reason"))
                sc.record_event(self.session, "webcam_start_failed",
                                reason=ctx.get("reason"))

        # 屏幕截图必须在锁屏之前：锁屏后只剩安全桌面。耗时 ~30-100ms。
        if (self.config.get("capture_on_alarm", False) and self.state.get("locked")
                and sd.session_status(self.state.get("windows_session")) == "locked"):
            inc["mail_screen"] = "已锁屏，未截取桌面"
            sc.record_event(self.session, "screen_capture_skipped", reason="locked")
        elif self.config.get("capture_on_alarm", False) and blackout_cleared:
            try:
                shot = capture.capture_screen(
                    self.session,
                    max_width=int(self.config.get("capture_max_width", 1600)),
                    quality=int(self.config.get("capture_jpeg_quality", 75)))
            except Exception:
                shot = {"ok": False, "reason": "capture_failed"}
            if shot.get("ok"):
                with self._inc_lock:
                    inc["captures"] = [shot["path"]]
                    self.save_incidents()
                sc.record_event(self.session, "screen_captured",
                                path=shot["path"], bytes=shot.get("bytes"),
                                ms=shot.get("ms"))
            else:
                inc["mail_screen"] = copytext.picture_error(shot.get("reason"))
                sc.record_event(self.session, "screen_capture_failed",
                                reason=shot.get("reason"))

        # 新路线：报警即锁屏。S2/S3 工单创建后立刻锁，不再等 T1/T2；
        # 演练模式下 lock_enabled=false 会把这次锁屏变成"本应锁屏"。
        if immediate and self.config.get("lock_on_alarm", False) and severity in ("S2", "S3"):
            self._lock(inc, reason="lock_on_alarm")
        self.save_incidents()
        self._notify_async(inc)
        return inc

    def _mail_view(self, inc):
        # Snapshot only; never use email presentation as protection state.
        with self._inc_lock:
            view = dict(inc)
        deadline = self._pending_shutdown_at
        if deadline:
            view["mail_pending"] = copytext.deadline_text(deadline)
        elif not self._shutdown_requested and self.state.get("armed"):
            view["mail_pending"] = ""
        return view

    def _notify_async(self, inc: dict[str, Any]) -> None:
        """告警异步发送：SMTP 最长 45s，不能在"大脑"线程里阻塞应答轮询与超时。"""
        # Persist before starting a daemon thread: disarm/process exit must not
        # erase an alarm which is collecting its camera image or waiting on SMTP.
        if os.environ.get("SENTINEL_DRY_RUN") != "1":
            try:
                notify.queue_mail_alert(inc, self.config,
                                        attachments=[Path(p) for p in inc.get("captures", [])],
                                        defer_seconds=int(self.config.get("capture_webcam_timeout_seconds", 8)) + 10)
            except Exception as exc:
                sc.record_event(self.session, "mail_queue_failed", error=type(exc).__name__)
        def _work() -> None:
            try:
                with self._inc_lock:
                    paths = list(inc.get("captures") or [])
                    do_cam = (self.config.get("capture_webcam", False)
                              and not inc.get("webcam_done"))
                    if do_cam:
                        inc["webcam_done"] = True
                    ctx = inc.get("webcam_ctx") or {}
                # One dispatch per incident. Finish a late collection locally, never enqueue a second mail.
                from concurrent.futures import Future, TimeoutError
                photo = Future()
                started = time.monotonic()
                def collect():
                    try:
                        result = self._collect_photo(inc, ctx)
                        if result.get("ok") and not Path(result.get("path") or "").is_file():
                            result = {"ok": False, "reason": "copy_failed"}
                        photo.set_result(result)
                    except Exception:
                        photo.set_result({"ok":False, "reason":"camera_error"})
                    finally:
                        with self._inc_lock:
                            if self._camera_token == inc.get("token"):
                                self._camera_token = ""

                def record_camera(cam):
                    with self._inc_lock:
                        inc.pop("webcam_ctx", None)
                        if cam.get("ok"):
                            if cam["path"] not in paths:
                                paths.append(cam["path"])
                            inc["captures"] = list(paths)
                        elif ctx:
                            inc["mail_webcam"] = copytext.picture_error(cam.get("reason"))
                    if cam.get("ok"):
                        sc.record_event(self.session, "webcam_captured", path=cam["path"],
                                        bytes=cam.get("bytes"), ms=cam.get("ms"))
                    elif ctx:
                        sc.record_event(self.session, "webcam_capture_failed",reason=cam.get("reason"))

                late = False
                if do_cam and ctx:
                    threading.Thread(target=collect,daemon=True).start()
                    try:
                        budget = min(4.0, max(0.0,float(self.config.get("mail_photo_wait_seconds",4))))
                        elapsed = max(0, time.time() - float(ctx.get("started_at") or time.time()))
                    except (TypeError,ValueError,OverflowError):
                        budget, elapsed = 4.0, 0
                    if inc.get("mail_lock") == "failed" or self._pending_shutdown_at:
                        budget = 0
                    try:
                        record_camera(photo.result(timeout=max(0.0,budget-elapsed)))
                    except TimeoutError:
                        late = True
                # Avoid a misleading "lock pending" when a WTS event is already queued.
                while (inc.get("mail_lock") == "requested" and not inc.get("mail_confirmed")
                       and not self._closed(inc) and not self._pending_shutdown_at
                       and time.monotonic()-started < 0.7 and not self._stop.wait(0.04)):
                    pass
                view = self._mail_view(inc)
                view["webcam_ctx"] = {}
                view["webcam_done"] = True
                if late:
                    view["mail_webcam"] = "未能及时附上"
                att = [Path(p) for p in paths if Path(p).is_file()]
                try:
                    res = notify.notify_incident(view, self.config, attachments=att or None)
                    if (res.get("mail") or {}).get("status")=="sent":
                        self._mail_posted.set()
                        self.events.wake.set()
                finally:
                    if late:
                        try:
                            record_camera(photo.result(timeout=max(1, int(self.config.get("capture_webcam_timeout_seconds",8)))))
                        except TimeoutError:
                            record_camera({"ok":False, "reason":"timeout"})
                        self.save_incidents()
                with self._inc_lock:
                    inc["notified"] = res
                    inc["message_id"] = (res.get("mail") or {}).get("message_id", "")
                    self.save_incidents()
            except Exception as exc:
                sc.record_event(self.session, "notify_error",
                                error="%s: %s" % (type(exc).__name__, exc))
        worker = threading.Thread(target=_work, daemon=True)
        worker.start()
        self._track_notification(worker)

    def _collect_photo(self, inc, ctx):
        kwargs = dict(max_width=int(self.config.get("capture_max_width", 1600)),
                      quality=int(self.config.get("capture_jpeg_quality", 75)))
        result = capture.collect_webcam(self.session, ctx, **kwargs)
        if result.get("reason") != "camera_stream_failed" or self._stop.wait(0.4):
            return result
        # Retry only a completed stream-start failure, never a missing/late
        # result. Keep the original capture budget, camera lease and mail.
        remaining = int(ctx.get("started_at", 0) + ctx.get("timeout", 0) - time.time())
        disk = sc.load_state()
        if (remaining < 3 or not disk.get("armed") or disk.get("session") != self.session
                or not self.state.get("armed") or self._unlock_signal or self._closed(inc)
                or self._pending_shutdown_at or self.max_arm_exceeded()
                or self._camera_token != inc.get("token") or self._stop.is_set()):
            return result
        sc.record_event(self.session, "webcam_retry", reason="camera_stream_failed")
        retry = capture.start_webcam(timeout=remaining,
            width=int(self.config.get("capture_webcam_width", 1280) or 0),
            height=int(self.config.get("capture_webcam_height", 720) or 0))
        if not retry.get("ok"):
            return result
        return capture.collect_webcam(self.session, retry, **kwargs)

    def _track_notification(self, worker):
        with self._inc_lock:
            self._notification_threads = [t for t in getattr(self, "_notification_threads", []) if t.is_alive()]
            self._notification_threads.append(worker)

    def _notify_custom_async(self, subject, body, ticket=None, routes=None, **options):
        try:
            worker = delivery.enqueue(self.session, subject, body, ticket=ticket, routes=routes, **options)
            if worker is not None:
                self._track_notification(worker)
        except Exception as exc:
            sc.record_event(self.session,"priority_queue_error",error=type(exc).__name__)

    def _note_failed_logon(self, logon_type: str = "", target_user: str = "",
                           rid: str = "", at: str = "") -> None:
        """锁屏期间的**交互式**登录失败才计数；服务/网络/其他账户不计。

        达到阈值后建立独立预警。解锁或该预警的有效回复可取消本轮。
        到期时重新核对会话、布防和邮件状态。
        """
        if not self.state.get("locked"):
            return
        if str(logon_type) not in ("2", "7", "11"):
            return
        # 只统计当前登录账户：其他账户/服务账户的失败不能触发关机。
        # 微软账户在锁屏事件的 TargetUserName 可能是邮箱，两个标识都接受。
        tu = (target_user or "").strip().lower().rsplit("\\", 1)[-1]
        me = {x.strip().lower() for x in (
            os.environ.get("USERNAME", ""),
            self.config.get("ack_email_account", ""),
        ) if x and x.strip()}
        if not tu or (me and tu not in me):
            sc.record_event(self.session, "failed_logon_ignored",
                            reason="user_mismatch", user=target_user)
            return
        rid = (rid or "").strip()
        if rid:
            if rid in self._failed_logon_rids:
                return
            self._failed_logon_rids.append(rid)
            self._failed_logon_rids = self._failed_logon_rids[-50:]
        else:
            # 旧 feed 没有 RecordId：2 秒去抖，避免同一事件被重复计数。
            nowt = time.time()
            if nowt - self._failed_logon_last_at < 2.0:
                return
            self._failed_logon_last_at = nowt
        nowt = time.time()
        # 计数窗口按**事件时间**而不是处理时间：断网后迟到的一批旧事件
        # 不能在几秒内被当成"连续失败"而误触发关机。
        event_dt = sc.parse_iso(at) or sc.now()
        ref = event_dt.timestamp()
        try:
            window = float(self.config.get("shutdown_failed_window_seconds", 600) or 600)
        except (TypeError, ValueError):
            window = 600.0
        # 迟到的旧事件不能算作"刚刚连续失败"：只统计距现在不超过窗口的事件。
        # Receipt order is not event order. Anchor to the confirmed lock,
        # not the time the request was issued or the queue was drained.
        lock = self.state.get("last_lock") or {}
        locked_at = sc.parse_iso(lock.get("at"))
        armed_at = sc.parse_iso(self.state.get("armed_at"))
        floor = max(nowt - window, self._last_lock_event_at, self._last_unlock_event_at,
                    locked_at.timestamp() if locked_at else 0,
                    armed_at.timestamp() if armed_at else 0)
        if (not sc.parse_iso(at) or not armed_at or not locked_at or not lock.get("ok")
                or lock.get("suppressed") or ref < floor or ref > nowt + 2
                or self._unlock_signal or self.max_arm_exceeded()):
            sc.record_event(self.session, "failed_logon_stale", at=at)
            return
        self._failed_logon_ts = [t for t in self._failed_logon_ts if floor <= t <= nowt + 2]
        self._failed_logon_ts.append(ref)
        n = len(self._failed_logon_ts)
        sc.record_event(self.session, "failed_logon", count=n, window=window,
                        user=target_user, rid=rid)
        try:
            limit = int(self.config.get("shutdown_after_failed_logons", 4) or 4)
        except (TypeError, ValueError):
            limit = 4
        try:
            warn = int(self.config.get("shutdown_warn_logons", 4) or 4)
        except (TypeError, ValueError):
            warn = 4
        try:
            grace = int(self.config.get("shutdown_grace_seconds", 90) or 90)
        except (TypeError, ValueError):
            grace = 90
        # 只有 warn < limit 时才单独发一次"警告"；warn == limit 时由 _shutdown 的发信统一负责。
        if warn > 0 and n == warn and warn < limit and not self._shutdown_warned:
            self._shutdown_warned = True
            self._notify_custom_async(
                f"【哨兵·登录预警】锁屏期间登录失败 {n} 次",
                f"锁屏期间，{copytext.duration(window, 600)}内已累计登录失败 {n} 次。\n"
                f"尚未达到 {limit} 次的关机阈值。请核对是否为本人尝试登录。")
        if n >= limit:
            self._shutdown("failed_logons=%d" % n, delay=grace)
        self.save_state()

    def _probe_locked(self) -> bool | None:
        """三态锁屏探测：True/False；探测失败返回 None（不推断）。

        `OpenInputDesktop` 本身在锁屏切换期间可能拿到句柄（实测误判两次），
        因此拿到句柄后必须再看**桌面名**：Default 才是真的回到桌面，
        Winlogon / Screen-saver / Disconnect 仍是锁屏安全桌面。
        """
        try:
            h = user32.OpenInputDesktop(0, False, 0x0100)  # DESKTOP_SWITCHDESKTOP
            if not h:
                return True
            try:
                buf = ctypes.create_unicode_buffer(256)
                need = wintypes.DWORD()
                ok = user32.GetUserObjectInformationW(
                    h, 2, buf, ctypes.sizeof(buf), ctypes.byref(need))  # UOI_NAME
                if not ok:
                    return None
                name = (buf.value or "").strip().lower()
                if name == "default":
                    return False
                if name in ("winlogon", "screen-saver", "disconnect"):
                    return True
                # 未知桌面名：偏保守，按锁定处理（不解除、不取消关机）
                return True
            finally:
                user32.CloseDesktop(h)
        except Exception:
            return None

    def _workstation_locked(self) -> bool:
        """当前是否处于锁屏/安全桌面。

        OpenInputDesktop 在锁屏时会被安全桌面拒绝；解锁状态下能拿到输入桌面句柄。
        任何异常都按“已锁”处理，宁可少解除一次，也不误把保护关掉。
        """
        res = self._probe_locked()
        return True if res is None else res

    def _shutdown_gate(self) -> str:
        """关机前的桌面状态判定：locked / unlocked / suspect。

        实测 `OpenInputDesktop` 会在仍锁屏时误报"已解锁"（11:02、11:34 两次，
        当时 feed 只有 4800、没有任何 4801），因此**不能**用它取消关机。
        以 feed 为权威：
          1. feed 有晚于最近 4800 的 4801/交互式 4624 → unlocked；
          2. feed 看到过 4800 且之后没有解锁事件 → locked（忽略探测误报）；
          3. 没有 feed 证据（采集器不可用）→ 退回探测，连续两次未锁才 unlocked。
        """
        if (self._last_unlock_event_at
                and self._last_unlock_event_at > self._last_lock_event_at):
            return "unlocked"
        if self._last_lock_event_at:
            return "locked"
        probe = self._probe_locked()
        if probe is None:
            return "suspect"
        if probe:
            self._shutdown_probe_at = 0.0
            return "locked"
        now = time.time()
        if self._shutdown_probe_at and now - self._shutdown_probe_at >= 2.0:
            return "unlocked"
        if not self._shutdown_probe_at:
            self._shutdown_probe_at = now
        return "suspect"

    def _cancel_pending_shutdown(self, reason: str, notify: bool = False, answer=None) -> bool:
        if not self._pending_shutdown_at or self.state.get("shutdown_commit"):
            return False
        t = self._ticket
        self._pending_shutdown_at = 0.0
        self._shutdown_reason = ""
        self._ticket = {}
        self._final_started = 0
        self._shutdown_warned = False
        if reason != "email_code":
            self._failed_logon_ts = []
        ref = t.get("ref","")
        self.state["shutdown_outcome"] = dict(ref=ref, status="cancelled", reason=reason, at=sc.iso())
        self.save_state()
        sc.record_event(self.session, "shutdown_cancelled", reason=reason, ref=ref)
        if notify and sc.load_state().get("shutdown_outcome") == self.state["shutdown_outcome"]:
            self._notify_custom_async(*copytext.cancelled(ref,deadline=t.get("deadline"),cfg=self.config,
                                                           locked=bool(self.state.get("locked"))),
                                      routes=auth.response_route(t,answer) if answer else t.get("routes"),
                                      parent=(answer or {}).get("parent"))
        if reason == "email_code":
            limit = int(self.config.get("shutdown_after_failed_logons",4))
            if limit > 0 and len(self._failed_logon_ts) >= limit:
                self._shutdown("failed_logons=%d" % len(self._failed_logon_ts),
                               delay=int(self.config.get("shutdown_grace_seconds",90)))
        return True

    def _pause_shutdown(self, reason):
        ref = self._ticket.get("ref","")
        routes = self._ticket.get("routes")
        self._pending_shutdown_at = 0
        self._ticket = {}
        self._shutdown_reason = ""
        self._final_started = 0
        self._shutdown_warned = False
        self.state["shutdown_outcome"] = dict(ref=ref, status="paused", reason=reason, at=sc.iso())
        self.save_state()
        sc.record_event(self.session,"shutdown_paused", reason=reason, ref=ref)
        self._notify_custom_async("【哨兵】本轮关机已暂停",
                                  reason + "。本轮不会再执行，哨兵继续警戒。",routes=routes)

    def _shutdown(self, reason: str, delay: int | None = None) -> None:
        if (self._shutdown_requested or self._pending_shutdown_at or self.state.get("shutdown_commit")
                or self._unlock_signal or self.max_arm_exceeded()):
            return
        if not self.config.get("shutdown_enabled", False):
            self._shutdown_requested = True
            sc.record_event(self.session, "shutdown_suppressed", reason=reason)
            self._notify_custom_async("【哨兵·演练】自动关机已关闭",
                copytext.reason_text(reason, self.config) + "。本次不会执行关机。")
            return
        if not self.state.get("armed") or not self.state.get("locked") or not reason.startswith("failed_logons="):
            sc.record_event(self.session, "shutdown_ignored", reason=reason)
            return
        delay = max(30, min(600, int(delay if delay is not None else self.config.get("shutdown_grace_seconds",90))))
        self._pending_shutdown_at = time.time() + delay
        self._shutdown_reason = reason
        self._ticket = auth.ticket("B", self.session, self._pending_shutdown_at)
        self._ticket.update(direct_only=True, min_reply_window=min(30,delay/2),
                            consumed=self._failed_logon_ts[:])
        self._failed_logon_ts = []
        self._scan_ok = False
        self._next_poll["mail"] = 0
        sc.record_event(self.session, "shutdown_pending", reason=reason, delay=delay, ref=self._ticket["ref"])
        self.save_state()
        self._notify_custom_async(*copytext.pending(reason, dict(self.config, _ticket=self._ticket), self._pending_shutdown_at),
                                  ticket=self._ticket)

    def _final_exemption_check(self):
        incs = [i for i in self.incidents.values() if not self._closed(i)]
        try:
            cfg = dict(self.config, imap_timeout_seconds=3)
            result = ack.scan_mail(cfg, self._tickets(incs), self.mail_since_uid, self.uidvalidity)
            self._apply_scan(incs, result, cfg.get("reply_code",""))
        except Exception:
            self._scan_ok = False
            sc.record_event(self.session, "shutdown_final_scan_error")
        return not self._pending_shutdown_at

    def _shutdown_tick(self):
        if not self._pending_shutdown_at:
            return
        if (not self.state.get("armed") or not self.state.get("locked") or self._unlock_signal
                or self.max_arm_exceeded() or self._shutdown_gate()=="unlocked"):
            self._cancel_pending_shutdown("unlocked_or_disarmed")
            return
        now = time.time()
        if not self._ticket or self._ticket.get("session") != self.session:
            return self._pause_shutdown("旧版等待记录缺少有效编号")
        if now < self._pending_shutdown_at:
            return
        if now - self._pending_shutdown_at > 15:
            return self._pause_shutdown("电脑曾休眠或处理超时")
        if self._mail_async:
            if not self._final_started:
                self._final_started = time.monotonic()
                self._scan_ok = False
                self._final_dispatched = False
            if time.monotonic() - self._final_started < 5:
                if self._mail_job is not None:
                    return
                if not self._final_dispatched:
                    self._final_dispatched = True
                    self._next_poll["mail"] = 0
                    self._mail_pass([i for i in self.incidents.values() if not self._closed(i)], final=True)
                    return
            elif not self._final_dispatched or self._mail_job is not None:
                self._scan_ok = False
        elif self._final_exemption_check():
            return
        self._execute_shutdown(self._shutdown_reason)

    def _abort_unsubmitted(self, ticket, reason):
        # Only undo our own reservation. Never roll back an actual submission
        # or write an old process's snapshot over a newer cycle.
        if self.state.get("shutdown_commit") != ticket["nonce"]:
            return
        self.state.pop("shutdown_commit", None)
        self._shutdown_requested = False
        self._pending_shutdown_at = 0.0
        self._shutdown_reason = ""
        self._ticket = {}
        self._final_started = 0
        self._scan_ok = False
        self.state["shutdown_outcome"] = dict(ref=ticket["ref"], status="cancelled",
                                               reason=reason, at=sc.iso())
        disk = sc.load_state()
        if (disk.get("session") == self.session
                and disk.get("core_pid") in (None, os.getpid())
                and disk.get("shutdown_commit") == ticket["nonce"]):
            disk.pop("shutdown_commit", None)
            disk.update(shutdown_pending_at=0, shutdown_reason="", shutdown_ticket={},
                        shutdown_outcome=self.state["shutdown_outcome"])
            sc.save_state(disk)
        elif sd.active(disk, ticket) and disk.get("core_pid") in (None, os.getpid()):
            self.save_state()
        sc.record_event(self.session, "shutdown_cancelled", reason=reason, ref=ticket["ref"])

    def _execute_shutdown(self, reason):
        t = self._ticket
        if not t or not self._pending_shutdown_at or self._shutdown_requested:
            return
        if self.max_arm_exceeded() or self._unlock_signal or not self.state.get("locked"):
            self._cancel_pending_shutdown("unlocked_or_disarmed")
            return
        if time.time() < t.get("deadline",float("inf")):
            return
        if not sd.mail_ready(t, self.config, self._scan_ok, self.state.get("remote_failures")):
            return self._pause_shutdown("未能确认邮件应答可用，或剩余回复时间不足")
        session = self.state.get("windows_session")
        if self._shutdown_gate() == "unlocked" or self._unlock_signal:
            self._cancel_pending_shutdown("workstation_unlocked")
            return
        if sd.session_status(session, True) != "locked":
            return self._pause_shutdown("锁屏状态未确认或其他用户仍登录")
        with sd.transaction():
            disk = sc.load_state()
            if self._unlock_signal or self.max_arm_exceeded():
                self._cancel_pending_shutdown("unlocked_or_disarmed")
                return
            if not sd.active(disk,t) or not disk.get("locked") or disk.get("core_pid") not in (None,os.getpid()):
                return
            cfg = sc.load_config()
            if not cfg.get("shutdown_enabled") or sc.config_hash() != disk.get("config_hash") or not sd.mail_ready(t,cfg,self._scan_ok,disk.get("remote_failures")):
                return self._pause_shutdown("保护设置或邮件状态已经变更")
            if abs(time.time() - t["deadline"]) > 15 or sd.session_status(session,True) != "locked":
                return self._pause_shutdown("执行前未能再次确认会话或时间")
            self._shutdown_requested = True
            self.state["shutdown_commit"] = t["nonce"]
            self._pending_shutdown_at = 0
            self._shutdown_reason = ""
            ready = False
            try:
                self.save_state()
                saved = sc.load_state()
                ready = (saved.get("shutdown_commit") == t["nonce"]
                         and saved.get("core_pid") in (None, os.getpid())
                         and saved.get("locked") is True
                         and saved.get("windows_session") == session
                         and sd.current(saved, self.session, cfg)
                         and sc.config_hash() == saved.get("config_hash")
                         and sd.mail_ready(t, cfg, self._scan_ok, saved.get("remote_failures"))
                         and sd.session_status(session, True) == "locked"
                         and 0 <= time.time() - t["deadline"] <= 15
                         and not self.max_arm_exceeded() and not self._unlock_signal)
            finally:
                if not ready:
                    self._abort_unsubmitted(t, "workstation_unlocked" if self._unlock_signal else "final_check")
            if not ready:
                return
            res = lockmod.shutdown_workstation(self.session, reason) or {}
            sc.record_event(self.session,"shutdown_result", attempt=1, ref=t["ref"], **res)
            ok = res.get("shutdown") or res.get("dry_run")
            self.state["shutdown_outcome"] = dict(ref=t["ref"], status="submitted" if ok else "failed", at=sc.iso())
            if not ok:
                self.state.pop("shutdown_commit",None)
                self._shutdown_requested = False
                self._notify_custom_async("【哨兵】关机请求失败", "本轮不再自动重试，请在本机核对。",routes=t.get("routes"))
            self.save_state()



    def _restore_paused_async(self, why: str) -> None:
        """锁屏时暂停的自动化，在解锁（人回到桌面）时立即恢复。"""
        def _work() -> None:
            try:
                names = lockmod.take_paused(self.session)
                if names:
                    lockmod.restore_tasks(names, self.session)
                    sc.record_event(self.session, "paused_restored", why=why, tasks=names)
            except Exception as exc:
                sc.record_event(self.session, "paused_restore_error",
                                error="%s: %s" % (type(exc).__name__, exc))
        threading.Thread(target=_work, daemon=True).start()

    def save_incidents(self) -> None:
        with self._inc_lock:
            payload = {"session": self.session, "incidents": self.incidents}
            # timeout_pass 每 2 秒调用一次；无变化时不写盘。
            try:
                blob = json.dumps(payload, ensure_ascii=False, sort_keys=True)
            except Exception:
                blob = ""
            if blob and blob == self._inc_blob:
                return
            sc.write_json_atomic(sc.incidents_path(self.session), payload)
            self._inc_blob = blob

    def settle(self, inc: dict[str, Any], verdict: str, face: str, why: str) -> None:
        need_lock = False
        with self._inc_lock:
            if self._closed(inc):
                return  # 幂等
            inc["state"] = "ALLOWED" if verdict == ack.ALLOW else "DENIED"
            inc["decision"] = "allowed" if verdict == ack.ALLOW else "denied"
            inc["settled_at"] = sc.iso()
            inc["settled_by"] = {"face": face, "why": why}
            sc.record_event(self.session, "settle", incident_id=inc["incident_id"],
                            token=inc["token"], verdict=verdict, face=face, why=why)
            if verdict == ack.DENY:
                need_lock = True
            else:
                self.state["unsettled"] = sum(not self._closed(other) for other in self.incidents.values())
                # 已经有人回应过：下一条输入应重新触发，而不是被 5 分钟节流静默吃掉。
                la = dict(self.state.get("last_alert") or {})
                la.pop(inc.get("throttle_key") or inc.get("rule_id") or "", None)
                self.state["last_alert"] = la
                # 本机凭据通过 = 人已回到桌面 → 先落 ALLOWED，再退出哨兵。
                # 邮件允许不触发退出（人可能还在远处）。
                if face == "local" and why != "windows_unlock" and self.config.get("disarm_on_local_verify", True):
                    self._pending_disarm = True
                    sc.record_event(self.session, "auto_disarm_requested", token=inc["token"])
            self.save_incidents()
            self.save_state()
        # 锁屏动作（可能耗时 1-2s）必须在工单锁外执行，避免卡住钩子线程的输入判定。
        if need_lock:
            self._lock(inc, reason="any_face_denied")

    def _can_lock(self):
        disk = sc.load_state()
        return (sd.current(disk, self.session, self.config)
                and disk.get("core_pid") in (None, os.getpid())
                and not self._stop.is_set() and not self._pending_disarm
                and not self._unlock_signal and not self.max_arm_exceeded()
                and time.monotonic() >= self._local_disarm_until)

    def _lock(self, inc: dict[str, Any] | None, reason: str) -> None:
        # 本机口令键刚命中：主人已经表达了撤防意图，不再执行"报警即锁屏"。
        # 工单保持 OPEN，下一轮大脑会走 local_disarm 统一结算，避免刚按下口令键就被锁在外面。
        if reason == "lock_on_alarm" and time.monotonic() < self._local_disarm_until:
            if inc is not None:
                inc["mail_lock"] = "skipped"
            sc.record_event(self.session, "lock_cancelled_by_local_key", reason=reason)
            return
        if not self._can_lock():
            return
        # Keep protection state independent of a positive, explicit user decision.
        if reason != "lock_retry" and not self._lock_check:
            self._lock_alarm_token = inc.get("token", "") if inc and reason=="lock_on_alarm" else ""
        bundled = bool(inc and reason == "lock_on_alarm") or (reason=="lock_retry" and bool(self._lock_alarm_token))
        if inc is not None:
            with self._inc_lock:
                inc["state"] = "LOCKED"
                inc["lock_reason"] = reason
                inc["locked_at"] = sc.iso()
                self.save_incidents()
        if self.state.get("locked"):
            if inc is not None and (self.state.get("last_lock") or {}).get("reason") in ("session_lock","startup_reconcile"):
                inc["mail_confirmed"] = self.state["last_lock"].get("at")
            return
        if self._lock_check:
            # Several incidents can share one in-flight Windows request.
            if inc is not None:
                inc["mail_lock"] = "requested"
            return
        # 反复失败时停止重复请求，继续监控。
        nowt = time.time()
        self._lock_times = [t for t in self._lock_times if nowt - t <= 60]
        if len(self._lock_times) >= 3:
            sc.record_event(self.session, "lock_loop_guard", count=len(self._lock_times))
            if inc is not None:
                inc["mail_lock"] = "failed"
            if not bundled:
                self._notify_custom_async("【哨兵】锁屏未确认，请检查电脑",
                                          "多次请求未能确认锁屏，请尽快在本机按 Win + L。")
            elif self._lock_alarm_token:
                self._set_lock_result("failed")
            return
        self._lock_times.append(nowt)
        self._lock_started = nowt
        res = lockmod.do_lock(self.session, inc, self.config, permitted=self._can_lock)
        if res.get("cancelled"):
            return
        if inc is not None:
            inc["mail_lock"] = ("disabled" if res.get("suppressed") or res.get("dry_run")
                                else "requested" if res.get("locked") else "failed")
        if res.get("suppressed"):
            # 演练：本应锁屏，但 lock_enabled=false。不记 locked、不报"锁屏失败"，
            # 只留证据并发一条"本应锁屏"的告警，让人能观察完整链路。
            self.state["locked"] = False
            self.state["last_lock"] = {"at": sc.iso(), "reason": reason,
                                       "suppressed": True, "ok": False}
            if not bundled and inc is None:
                self._notify_custom_async("【哨兵】自动锁屏已关闭", "本次未执行锁屏。")
            self.state["unsettled"] = int(self.state.get("unsettled", 0)) + 1
            self.save_state()
            return
        # 只有**真的锁上**才记 locked。旧写法无条件写 True，锁屏调用失败时会留下
        # "已锁定"的假象，且 shutdown 之外的所有重试都被挡住。
        ok = bool(res.get("locked")) or bool(res.get("dry_run"))
        self.state["locked"] = bool(res.get("dry_run"))
        self._lock_check = time.monotonic() + 3 if ok and not res.get("dry_run") else 0
        self.state["last_lock"] = {"at": sc.iso(), "reason": reason,
                                   "suppressed": False, "ok": ok}
        if not ok:
            sc.record_event(self.session, "lock_failed", reason=reason)
            # 同步发信在这里会阻塞大脑（最长 150s SMTP），看门狗会把它当成卡死。
            if bundled:
                self._set_lock_result("failed")
            else:
                self._notify_custom_async("【哨兵】锁屏失败，请立即检查电脑",
                                          copytext.lock_cause(reason) + "。请尽快在本机按 Win + L 锁屏。")
        self.state["unsettled"] = int(self.state.get("unsettled", 0)) + 1
        self.save_state()

    def _set_lock_result(self, status):
        with self._inc_lock:
            item = self.incidents.get(self._lock_alarm_token)
            if item is not None and not item.get("mail_confirmed"):
                item["mail_lock"] = status
                self.save_incidents()

    def _escalate(self, inc: dict[str, Any]) -> None:
        with self._inc_lock:
            inc["state"] = "ESCALATED"
            inc["escalated_at"] = sc.iso()
            sc.record_event(self.session, "escalate", incident_id=inc["incident_id"], token=inc["token"])
            self.save_incidents()
        # Escalation changes local protection only. The original message remains authoritative.

    def save_state(self) -> None:
        self.state["mail_since_uid"] = self.mail_since_uid
        self.state["mail_uidvalidity"] = self.uidvalidity
        # 关机豁免链路需要在核心重启后继续生效：计数、RID、待关机时刻都落盘。
        self.state["failed_logon_ts"] = self._failed_logon_ts[-50:]
        self.state["failed_logon_rids"] = self._failed_logon_rids[-50:]
        self.state.pop("last_exempt_at",None)
        self.state["shutdown_ticket"] = self._ticket
        self.state["shutdown_pending_at"] = self._pending_shutdown_at
        self.state["shutdown_reason"] = self._shutdown_reason
        self.state["shutdown_session"] = self.session
        # 安全事件水位落盘：核心重启后不能从 armed_at 重新回放旧 4625
        # （RID 去重只保留最近 50 条，超出后重放可能重复计数 → 误关机）。
        self.state["sec_last"] = self._sec_last
        self.state["sec_seen"] = sorted(self._sec_seen)
        # settle_pass 每 2 秒调用一次；无变化时不写盘，避免每天数万次原子写。
        try:
            blob = json.dumps(self.state, ensure_ascii=False, sort_keys=True)
        except Exception:
            blob = ""
        if blob and blob == self._state_blob:
            return
        # 旧核心可能在"解除 → 重新启用"的窗口里仍在退出；它内存里的状态已经过期。
        # 写盘前核对 session 与 core_pid，避免把新一代武装覆盖成未武装。
        with sd.transaction():
            self._persist_state(blob)

    def _persist_state(self,blob):
        disk = sc.read_json(sc.STATE_PATH, default={}) or {}
        if self.session and disk.get("session") and disk["session"] != self.session:
            return
        disk_pid = disk.get("core_pid")
        if disk.get("armed") and disk_pid not in (None, "", os.getpid()):
            try:
                if _pid_alive(int(disk_pid)):
                    return
            except (TypeError, ValueError):
                pass
        if disk.get("armed") is False and self.state.get("armed"):
            return
        sc.save_state(self.state)
        self._state_blob = blob

    # ============================================================ 大脑
    def _poll_portable_devices(self) -> None:
        """便携设备（手机/相机）对账：每 3 秒比对一次 WPD 接口集合。

        为什么必须轮询：本机实测插拔 MTP 手机时，注册了 GUID_DEVINTERFACE_WPD 的窗口
        也收不到 WM_DEVICECHANGE。首轮只建基线，避免把已连接设备当成新接入。
        """
        nowt = time.time()
        if nowt < self._wpd_next_poll:
            return
        self._wpd_next_poll = nowt + 3.0
        # 复用同一个 InventoryAPI：接口/父设备链/存储映射/类节点都有缓存，
        # 只有收到设备变化（_on_device_change）才整体失效；稳态对账接近零开销。
        api = self._inventory_api
        if api is None:
            try:
                api = self._inventory_api = device_inventory.InventoryAPI()
            except Exception:
                api = None
        if api is not None and self._inventory_dirty:
            self._inventory_dirty = False
            api.invalidate()
        try:
            external_network = set(list_external_network_interfaces(api))
        except Exception as exc:
            # Keep the last network baseline after a failed query; no phantom removals.
            external_network = getattr(self, '_network_seen', set())
            sc.record_event(self.session, 'device_scan_error', error=type(exc).__name__)
        self._network_seen = external_network
        try:
            external_usb = set(list_uncovered_usb_interfaces(api))
        except Exception as exc:
            external_usb = getattr(self, '_usb_seen', set())
            sc.record_event(self.session, 'device_scan_error', error=type(exc).__name__)
        self._usb_seen = external_usb
        try:
            self._resume.live = recovery.storage(api)
        except Exception:
            self._resume.live = {}
        cur = set(list_portable_interfaces()) | external_network | external_usb
        if self._wpd_seen is None:
            self._wpd_seen = cur
            sc.record_event(self.session, "portable_baseline", count=len(cur))
            return
        for name in sorted(cur - self._wpd_seen):
            self.events.push("device", action="arrival", cls="portable", name=name,
                             source="wpd_poll")
        for name in sorted(self._wpd_seen - cur):
            self.events.push("device", action="removal", cls="portable", name=name,
                             source="wpd_poll")
        self._wpd_seen = cur

    def _device_batch(self, batch):
        # The poll may have run while the USB disk had no volume yet. Recheck
        # once per arrival batch, outside the window callback. Never trust a
        # cached preview or a user-supplied display name as a device identity.
        if not any(e.get("kind") == "device" for e in batch):
            return {}
        mapping = self._resume.live
        if any(e.get("kind") == "device" and e.get("action") == "arrival"
               and (e.get("cls") == "volume" or recovery.usb_parent(
                    str(e.get("name") or "").casefold())) for e in batch):
            self._device_names = None
            try:
                api = device_inventory.InventoryAPI()
                mapping = recovery.storage(api)
                self._inventory_api = api
            except Exception:
                mapping = {}
                self._inventory_dirty = True
            self._resume.live = mapping.copy()
        batch[:] = self._resume.wait_for_mapping(batch, mapping)
        return self._resume.reconcile(batch, mapping)

    def brain_once(self) -> None:
        cfg = self.config
        # 0) 每轮从磁盘核对武装标志：CLI 解除后 in-memory 副本若直接回写会把解除覆盖掉
        disk = sc.load_state()
        # 新一代武装已经接管：旧核心立即让位，绝不继续判定/写状态。
        # 仅比对 armed 不够——用户快速"解除→启用"时旧核心会漏掉 armed=false。
        if self.session and disk.get("session") and disk["session"] != self.session:
            sc.record_event(self.session, "session_superseded",
                            new_session=disk["session"])
            self.request_stop("session_superseded")
            return
        if not disk.get("armed", True):
            self.state["armed"] = False
            self.state["disarm_reason"] = disk.get("disarm_reason", "external")
        # 控制台在武装期修改口令后会同步写 config_hash；采用磁盘值，
        # 避免把这次"已授权变更"误报成 R6 外部篡改。
        if disk.get("config_hash"):
            self.state["config_hash"] = disk["config_hash"]

        if not self.state.get("armed"):
            self.disarm_local("disarmed")
            return
        if self.max_arm_exceeded():
            self.disarm_local("max_arm_reached")
            return
        # 1) 采集事件 → 判定
        # 便携设备（手机/相机）先对账，新接入会在本轮就进入判定。
        if self._resume.sample():
            self._inventory_dirty = True
            self._wpd_next_poll = self._next_poll["seclog"] = 0
            self._device_names = None
            sc.record_event(self.session, "system_resumed")
        self._poll_portable_devices()
        batch = self._resume.pending + self.events.drain()
        self._resume.pending = []
        lost = self.events.take_losses()
        if lost:
            sc.record_event(self.session, "queue_overflow", dropped=lost)
        # Give an unlock priority over a retry or input recorded in the same
        # batch. The WTS callback also retains it if the event queue was full.
        unlock = next((e for e in batch if e.get("kind") == "session"
                       and e.get("event") == "unlock"), self._pending_unlock)
        if unlock:
            self._lock_check = 0
            for ev in batch:
                sc.record_event(self.session, "event", **{k:v for k,v in ev.items() if k != "kind"},
                                event_kind=ev.get("kind"))
            self._owner_unlock(unlock)
            return
        # 漏收解锁事件时打破"解锁 → 下一次输入又被锁"的循环。
        # 必须在处理本轮事件**之前**判断，否则刚解锁后的第一条输入会先触发 R1 再被解除。
        # 关键防误判：锁屏后的安全桌面切换需要时间，6 秒时 OpenInputDesktop 可能仍返回
        # 可用的输入桌面（实测会导致误解除）。因此要求：锁定已超过 25 秒、feed 最近一次
        # 安全事件不是 4800（仍锁定）、且连续 2 次探测都显示已解锁，才允许解除。
        lock_event = any(e.get("kind") == "session" and e.get("event") == "lock" for e in batch)
        if not lock_event and not self._unlock_signal and self.state.get("armed") and self.state.get("locked"):
            ll = self.state.get("last_lock") or {}
            at = sc.parse_iso(ll.get("at", ""))
            if at and (sc.now() - at).total_seconds() > 25:
                if (self._last_lock_event_at
                        and self._last_lock_event_at >= self._last_unlock_event_at):
                    self._unlock_probe_count = 0
                elif not self._workstation_locked():
                    self._unlock_probe_count += 1
                    if self._unlock_probe_count >= 2:
                        sc.record_event(self.session, "unlock_not_detected")
                        # Desktop probes alone never authorise an operation. A matching
                        # Windows 4801 from this lock cycle can recover a missed WTS unlock.
                        confirmed = self._last_unlock_event_at
                        if not (at.timestamp() <= confirmed <= time.time()
                                and confirmed > self._last_lock_event_at
                                and kernel32.WTSGetActiveConsoleSessionId() == self.state.get("windows_session")
                                and sd.session_status(self.state.get("windows_session")) == "unlocked"):
                            confirmed = None
                        self.disarm_local("unlock_not_detected", unlocked_at=confirmed)
                        return
                else:
                    self._unlock_probe_count = 0

        local_key_event = next((e for e in batch if e.get("kind") == "local_disarm"), None)
        if local_key_event is not None:
            # 本机口令键 = 主人撤防意图。同批事件只留证据、不做入侵判定：
            # 大脑每 2 秒批量处理，若严格按顺序先判"按键之前敲到的其他内容"，
            # 正确撤防也会先开出一条 R1 工单。持有单键即视为已授权撤防。
            for ev in batch:
                sc.record_event(self.session, "event",
                                **{k: v for k, v in ev.items() if k != "kind"},
                                event_kind=ev.get("kind"),
                                suppressed_by_local_key=bool(ev.get("kind") == "input"))
            sc.record_event(self.session, "local_key_disarm",
                            suppressed=sum(1 for e in batch if e.get("kind") == "input"))
            self._local_disarm_until = 0.0
            if self.state.get("armed"):
                self.disarm_local("local_key")
            else:
                self._restore_paused_async("local_key")
            return
        identities = self._device_batch(batch)
        for ev in batch:
            sc.record_event(self.session, "event", **{k: v for k, v in ev.items() if k != "kind"},
                            event_kind=ev.get("kind"))
            physical, restored = identities.get(id(ev), ("", ""))
            if restored:
                sc.record_event(self.session, "device_reconciled", reason=restored)
                continue
            # 锁屏 = 已进入锁屏界面。这是关机计数（4625）的前置条件：
            # 手动 Win+L / 系统自动锁定不会走 do_lock，不在这里落状态的话，
            # _note_failed_logon 永远看不到 locked=true，关机兜底就永远不会触发。
            if ev.get("kind") == "session" and ev.get("event") == "lock":
                at = sc.parse_iso(ev.get("ts"))
                if not at or (self._lock_check and at.timestamp() < self._lock_started):
                    continue
                self._lock_check = 0
                self._unlock_probe_count = 0
                # An earlier queued lock must not clear a concurrent unlock signal.
                # WTS is registered for this Windows session only. A successful
                # LockWorkStation call by itself is not a lock confirmation.
                with self._inc_lock:
                    for item in self.incidents.values():
                        opened = sc.parse_iso(item.get("created_at"))
                        if opened and at >= opened and item.get("state") in ("OPEN", "ESCALATED", "LOCKED"):
                            item["mail_confirmed"] = ev["ts"]
                if self.state.get("armed") and not self.state.get("locked"):
                    self.state["locked"] = True
                    self.state["last_lock"] = {"at": sc.iso(at), "reason": "session_lock",
                                               "suppressed": False, "ok": True}
                    sc.record_event(self.session, "session_locked", reason="session_lock")
                    self.save_state()
                continue
            if ev.get("kind") == "session" and ev.get("event") == "security":
                eid = str(ev.get("eid") or "")
                if (eid in ("4800","4801","4625") or (eid=="4624" and str(ev.get("logon_type")) in ("2","7","11"))) and not sd.belongs(self.state,ev):
                    continue
                tdt = sc.parse_iso(str(ev.get("at") or ""))
                if eid == "4800":
                    if tdt:
                        self._last_lock_event_at = max(self._last_lock_event_at,
                                                       tdt.timestamp())
                    self._unlock_probe_count = 0
                elif eid == "4625":
                    self._note_failed_logon(str(ev.get("logon_type") or ""),
                                            str(ev.get("user") or ""),
                                            str(ev.get("rid") or ""),
                                            str(ev.get("at") or ""))
                elif eid == "4801" or (eid == "4624"
                                       and str(ev.get("logon_type") or "") in ("2", "7", "11")):
                    # 只有**交互式成功登录**才算本人回来了；服务登录（5）不能取消关机
                    if tdt:
                        self._last_unlock_event_at = max(self._last_unlock_event_at,
                                                         tdt.timestamp())
                    self._failed_logon_ts = []
                    self._shutdown_warned = False
                    self._cancel_pending_shutdown("successful_logon")
            v = self.judge(ev)
            if not v:
                continue
            rule_id, severity, summary = v
            sc.record_event(self.session, "rule_hit", rule_id=rule_id, severity=severity, summary=summary)
            key = rule_id
            if rule_id in ("R2","R3","R4"):
                identity = physical or str(ev.get("name") or ev.get("rid") or "").casefold()
                key += ":" + hashlib.sha256(identity.encode()).hexdigest()[:24]
            if severity in ("S2", "S3") and not self._recently_alerted(key):
                self.state["last_alert"] = {**(self.state.get("last_alert") or {}),
                                            key: sc.iso()}
                self.save_state()
                opened = self.open_incident(rule_id, severity, summary, evidence=ev)
                if opened:
                    opened["throttle_key"] = key
            elif severity in ("S0", "S1"):
                sc.record_event(self.session, "notice_only", rule_id=rule_id, severity=severity)

        if (self._lock_check and time.monotonic() >= self._lock_check
                and self._can_lock()):
            seat = self.state.get("windows_session")
            status = sd.session_status(seat)
            self._lock_check = 0
            if status == "locked":
                self.events.push("session",event="lock")
            elif (status == "unlocked" and self._lock_started and
                  self._lock_started <= self._last_unlock_event_at <= time.time()
                  and self._last_unlock_event_at > self._last_lock_event_at):
                # The matching Windows 4801 and live session agree. Do not
                # re-lock just because the WTS notification was missed.
                local = kernel32.WTSGetActiveConsoleSessionId() == seat
                self.disarm_local("unlock_not_detected",
                                  unlocked_at=self._last_unlock_event_at if local else None)
                return
            else:
                sc.record_event(self.session, "lock_unconfirmed", reason="wts_timeout")
                if self._lock_alarm_token:
                    self._set_lock_result("unconfirmed")
                else:
                    self._notify_custom_async("【哨兵】锁屏未确认", "请在本机检查锁屏状态。")
                self._lock(None, "lock_retry")
        # 1b) 配置被改动（R6）：武装时记下的哈希与当前不一致
        cur_hash = sc.config_hash()
        prev_hash = self.state.get("config_hash")
        if prev_hash and cur_hash and cur_hash != prev_hash and not self._recently_alerted("R6"):
            self.state.setdefault("last_alert", {})["R6"] = sc.iso()
            self.save_state()
            self.open_incident("R6", "S3", "哨兵配置在武装期被改动")

        # 2) 应答面轮询与结算
        self.settle_pass()
        # 2b) 本机凭据验证通过 = 人已回到桌面 → 先落 ALLOWED，再直接解除武装退出
        if self._pending_disarm:
            self._pending_disarm = False
            sc.record_event(self.session, "auto_disarm_on_verify")
            self.disarm_local("local_verified")
            return
        if self.max_arm_exceeded():
            self.disarm_local("max_arm_reached")
            return
        # 3) 超时/升级
        self.timeout_pass()
        # 3b) 安全事件（登录/解锁）覆盖锁屏期盲区
        self._seclog_pass()
        # 3c) 离线告警补发（连通即带回原始时间）
        self.resend_pass()
        # 3d) 待执行关机：到点才执行；期间成功解锁会取消
        self._shutdown_tick()
        # 心跳由**独立线程**写：IMAP 20s 的阻塞不能再把心跳一起拖住，
        # 否则看门狗会把"正在等网络"误判成"核心卡死"并提前锁屏。
        # 4) 解除/到期
        if not self.state.get("armed"):
            self.disarm_local("disarmed")
        elif self.max_arm_exceeded():
            self.disarm_local("max_arm_reached")

    def _recently_alerted(self, rule_id: str) -> bool:
        last = (self.state.get("last_alert") or {}).get(rule_id)
        if not last:
            return False
        dt = sc.parse_iso(last)
        return bool(dt) and (sc.now() - dt).total_seconds() < int(self.config.get("throttle_seconds", 300))

    @staticmethod
    def _is_scan_failure(note: str) -> bool:
        """只把真正的取件/连接异常算作失败。

        `ignored=...` 是非白名单来信的提示（新闻、课程通知、哨兵自己的告警回信），
        通道本身是健康的；把它当失败会让邮件轮询指数退避到 240 秒。
        """
        text = str(note or "").strip()
        if not text:
            return False
        for part in text.split("; "):
            body = part.split(": ", 1)[1] if ": " in part else part
            body = body.strip()
            if not body or body.startswith("baseline") or body.startswith("ignored="):
                continue
            return True
        return False

    def settle_pass(self) -> None:
        # 口令可能在本武装周期内被控制台修改：每轮从磁盘取一次（文件很小），
        # 确保新的数字口令立即生效，而不是等核心重启。
        try:
            disk_cfg = sc.checked_document(sc.CONFIG_PATH)
            self.config["reply_code"] = auth.decode({"reply_code":sc.FACTORY_REPLY_CODE,**disk_cfg}).get("reply_code","")
            if isinstance(disk_cfg, dict) and "local_disarm_key" in disk_cfg:
                raw = str(disk_cfg.get("local_disarm_key") or "").strip()
                parsed = sc.parse_local_key(raw)
                if parsed is None:
                    # 配置写坏时保留默认 Delete，避免本机撤防出口静默消失。
                    parsed = sc.parse_local_key(sc.DEFAULT_CONFIG["local_disarm_key"])
                self.local_key = parsed
        except Exception:
            self.config["reply_code"] = ""
        with self._inc_lock:
            open_incs = [i for i in self.incidents.values() if not self._closed(i)]
        self._mail_pass(open_incs)
        for inc in open_incs:
            for a in ack.collect_local_answers(inc, self.session):
                if not self._closed(inc):
                    inc.setdefault("answers", []).append(a)
                    self.settle(inc, a["verdict"], "local", a.get("why", ""))
                ack.consume_local_answer(a)
        self.save_state()

    @staticmethod
    def _closed(inc):
        return copytext.closed(inc) or inc.get("state") not in ("OPEN","ESCALATED","LOCKED")

    def _tickets(self, incs):
        items = [i["ticket"] for i in incs if i.get("ticket") and not self._closed(i)
                 and self.config.get("remote_confirm", True)]
        if self._pending_shutdown_at and self._ticket and self.config.get("remote_cancel", True):
            items.append(self._ticket)
        return items

    def _mail_pass(self, incs, final=False):
        # Only the brain mutates protection state. Network workers operate on snapshots.
        now = time.time()
        tickets = self._tickets(incs)
        if self._mail_posted.is_set():
            self._mail_posted.clear()
            self._next_poll["mail"] = 0
        if self._mail_job is not None:
            if not self._mail_job.done():
                return
            try:
                result = self._mail_job.result()
            except Exception:
                result = ({}, self.mail_since_uid, self.uidvalidity, "scan_failed")
            self._mail_job = None
            if {x["nonce"] for x in tickets} - self._scan_targets:
                # A new alert arrived while an older mailbox snapshot was in flight.
                result = (result[0],self.mail_since_uid,self.uidvalidity,"new_request")
            self._apply_scan(incs, result, self._scan_key)
            tickets = self._tickets(incs)
            if self._poll_fail["mail"] and self._next_poll["mail"]:
                self._next_poll["mail"] = now + self._mail_delay(incs)
            else:
                self._next_poll["mail"] = min(self._next_poll["mail"], now + self._mail_delay(incs))
            if {x["nonce"] for x in tickets} != self._scan_targets:
                self._next_poll["mail"] = 0
        if now < self._next_poll["mail"] or self._mail_job is not None:
            return
        if not final and self._pending_shutdown_at and now >= self._pending_shutdown_at:
            return
        cfg = dict(self.config)
        if self._pending_shutdown_at:
            cfg["imap_timeout_seconds"] = 3
        self._scan_key = cfg.get("reply_code", "")
        self._scan_targets = {x["nonce"] for x in tickets}
        self._next_poll["mail"] = now + self._mail_delay(incs)
        if self._mail_async:
            from concurrent.futures import Future
            job = self._mail_job = Future()
            snapshot = [dict(t) for t in tickets]
            uid, valid = self.mail_since_uid, self.uidvalidity
            def run():
                try:
                    job.set_result(ack.scan_mail(cfg, snapshot, uid, valid))
                except Exception as exc:
                    job.set_exception(exc)
                self.events.wake.set()
            threading.Thread(target=run, daemon=True).start()
        else:
            self._apply_scan(incs, ack.scan_mail(cfg, tickets, self.mail_since_uid, self.uidvalidity), self._scan_key)
            if self._poll_fail["mail"]:
                self._next_poll["mail"] = now + self._mail_delay(incs)
            else:
                self._next_poll["mail"] = min(self._next_poll["mail"], now + self._mail_delay(incs))

    def _mail_delay(self, incs):
        if self._pending_shutdown_at:
            return 2.0
        if incs and any(0 < (i.get("ticket") or {}).get("deadline",0)-time.time() <= 15 for i in incs):
            return 2.0
        base = self.config.get("mail_poll_seconds",10) if incs else self.config.get("mail_idle_poll_seconds",30)
        if incs and not self._poll_fail["mail"]:
            return max(2.0,min(5.0,float(base)))
        return min(240, float(base)*2**min(self._poll_fail["mail"],4))

    def _apply_scan(self, incs, result, pin):
        answers, uid, valid, note = result
        good = sd.complete(note)
        transient = next((code for code in ("awaiting_parent","backlog","new_request","baseline_established")
                          if code in note), "")
        self._poll_fail["mail"] = 0 if good or transient else self._poll_fail["mail"] + 1
        if transient:
            self._next_poll["mail"] = 0 if transient in ("backlog","new_request") else time.time()+2
        state = sc.load_state()
        if not state.get("armed") or state.get("session") != self.session:
            return
        latest = sc.load_config().get("reply_code", "")
        if pin != latest:
            good = False
            answers = {}
        self.state["remote_health"] = {"checked_at":sc.iso(), "ok":good, "ready":bool(good and latest)}
        self.state.setdefault("channel_health",{})["mail"] = dict(ok=good,detail="收信正常" if good else "收信未完成")
        if not good:
            sc.record_event(self.session, "mail_scan_note", note=transient or "incomplete")
        tickets = {t["token"]:t for t in self._tickets(incs)}
        for token, batch in answers.items():
            t = tickets.get(token)
            if not t or t.get("session") != self.session:
                continue
            problem = None
            for a in batch:
                if a.get("face") != "mail" or not auth.usable(latest):
                    continue
                source = a.get("source")
                if not source or source in t.get("seen",[]):
                    continue
                t["seen"] = (t.get("seen",[]) + [source])[-128:]
                action = auth.accept(t, a, self.state.setdefault("remote_failures", {}))
                if action in ("invalid","frozen","expired"):
                    # A corrected reply in this scan supersedes the earlier typo.
                    problem = (action, a)
                    continue
                if action not in ("allow","deny"):
                    continue
                if t is self._ticket:
                    if action == "allow" and self._pending_shutdown_at:
                        self._cancel_pending_shutdown("email_code", notify=True, answer=a)
                    break
                inc = self.incidents.get(token)
                if not inc or self._closed(inc):
                    break
                inc.setdefault("answers", []).append({k:a[k] for k in ("face","verdict","ref","uid","account_id","received") if k in a})
                self.settle(inc, action, "mail", a.get("why",""))
                if (sc.read_json(sc.incidents_path(self.session),{}) or {}).get("incidents",{}).get(token,{}).get("decision")==inc.get("decision"):
                    self._notify_custom_async(*copytext.acknowledged(inc,self.config,
                                              locked=bool(self.state.get("locked")),pending=bool(self._pending_shutdown_at),
                                              allowed=action=="allow"),
                                              routes=auth.response_route(t,a),parent=a.get("parent"))
                break
            if problem and not t.get("used"):
                issue, offending = problem
                if issue not in t.setdefault("warned", []):
                    t["warned"].append(issue)
                    self._notify_custom_async(*copytext.unsuccessful(t,issue),
                                              routes=auth.response_route(t,offending),parent=offending.get("parent"),
                                              valid_until=t["deadline"] if issue=="invalid" else None,
                                              request=t if issue=="invalid" else None)
        if answers:
            self.save_incidents()
        self.mail_since_uid, self.uidvalidity = uid, valid
        self._scan_ok = good
        self.save_state()



    def resend_pass(self) -> None:
        """离线兜底闭环：网络恢复后，把 undelivered 里的告警**带原始时间**补发。

        发送放到后台线程（单飞）：SMTP 在断网时可能长时间无响应，绝不能让大脑线程
        跟着一起卡住——否则看门狗会把"正在等 SMTP"误判为大脑失效。
        """
        nowt = time.time()
        if nowt < self._next_poll["resend"] or self._resend_running:
            return
        self._next_poll["resend"] = nowt + float(self.config.get("resend_seconds", 60))
        self._resend_running = True

        def _work() -> None:
            try:
                notify.retry_undelivered(self.config, sender=notify.send_plain_mail)
            except Exception as exc:
                sc.record_event(self.session, "resend_error",
                                error="%s: %s" % (type(exc).__name__, exc))
            finally:
                self._resend_running = False

        self._resend_thread = threading.Thread(target=_work, daemon=True)
        self._resend_thread.start()

    def _saved_ids(self):
        return {tuple(x) for x in (self.state.get("sec_seen") or [])
                if isinstance(x, (list, tuple)) and len(x) == 4 and all(isinstance(v,str) for v in x)}

    def _consume_security_feed(self) -> bool | None:
        """读取 SYSTEM 采集器的只读 feed。

        True 表示已读取，False 表示采集异常，None 表示启动或唤醒后等待首轮更新。
        """
        status = sc.read_json(SECURITY_FEED_DIR / "collector-status.json", default={}) or {}
        if not isinstance(status, dict):
            return False
        ts = sc.parse_iso(status.get("ts", ""))
        if not ts or (sc.now() - ts).total_seconds() > 180:
            # Only an old heartbeat may wait for the SYSTEM task. Explicit
            # errors, missing data and normal (non-resume) outages still alert.
            if (ts and (sc.now() - ts).total_seconds() <= self._resume.sleep_seconds + 180
                    and not status.get("error") and not self._seclog_disabled
                    and self._resume.awake < self._resume.feed_until):
                return None
            # 撤防时采集器走快速退出，不更新 status；刚武装的前 60 秒内
            # 它最多 10 秒就会写出新状态，此时 fallback 只会得到“无事件”并被误判。
            armed_at = sc.parse_iso(self.state.get("armed_at", ""))
            if armed_at is not None and (sc.now() - armed_at).total_seconds() < 60:
                return None
            return False
        err = str(status.get("error") or "")
        if err and err != self._collector_err:
            self._collector_err = err
            sc.record_event(self.session, "collector_error", detail=err[:200])
        elif not err:
            self._collector_err = ""
        feed = SECURITY_FEED_DIR / "security-events.jsonl"
        cursor = self.state.setdefault("feed_cursor", {})
        rows = sentinel_feed.records(feed, cursor)
        try:
            self._accept_feed(rows)
        except OSError:
            return False
        finally:
            rows.close()
        self.save_state()
        return not err

    def _accept_feed(self, rows):
        armed = sc.parse_iso(self.state.get("armed_at", ""))
        last = sc.parse_iso(self._sec_last or "") or armed
        # 重新武装后不能沿用上一周期更早的水位，否则会跳过本周期的事件。
        if armed is not None and (last is None or last < armed):
            last = armed
        detail_map = {"4801": "武装期锁屏被解除（登录界面解锁）", "4624": "武装期新登录会话",
                      "4625": "武装期登录失败尝试", "4800": "工作站被锁定"}
        for rec in rows:
            eid = str(rec.get("id") or "")
            t = str(rec.get("ts") or "")
            tdt = sc.parse_iso(t)
            if not tdt:
                continue
            if armed is not None and tdt < armed:
                continue
            # 采集器按时间升序写入；同一秒可能有多条（4801 与 4624 常同秒）。
            # 用 (ts,id,logon_type,record_id) 去重，避免同一秒只处理第一条。
            key = (t, eid, str(rec.get("logon_type") or ""), str(rec.get("rid") or ""))
            if last is not None and tdt < last:
                continue
            if last is not None and tdt == last and key in self._sec_seen:
                continue
            if eid in ("4801", "4624", "4625", "4800"):
                if not self.events.push("session", event="security", eid=eid,
                                 summary=detail_map.get(eid, ""),
                                 logon_type=str(rec.get("logon_type") or ""),
                                 user=str(rec.get("user") or ""),
                                 sid=rec.get("sid"), domain=rec.get("domain"), session_id=rec.get("session_id"),
                                  rid=str(rec.get("rid") or ""), at=t):
                    break
            if last is not None and tdt > last:
                self._sec_seen.clear()
            self._sec_seen.add(key)
            last = tdt
            self._sec_last = t
            if not sd.belongs(self.state,rec):
                continue
            if eid == "4800":
                self._last_lock_event_at = max(self._last_lock_event_at,
                                               tdt.timestamp())
            elif eid == "4801" or (eid == "4624"
                                   and str(rec.get("logon_type") or "")
                                   in ("2", "7", "11")):
                self._last_unlock_event_at = max(self._last_unlock_event_at,
                                                 tdt.timestamp())

    def _seclog_pass(self) -> None:
        """锁屏/登录界面下的盲区覆盖（D1）：读取 Security 日志的登录/解锁事件。

        低级钩子在安全桌面上收不到输入，故"有人在登录界面动手"只能靠安全事件。
        仅使用 SYSTEM 采集器的只读记录。异常期间持续轮询，恢复后重新允许提醒。
        """
        if not self.config.get("security_log_enabled", True):
            return
        nowt = time.time()
        if nowt < self._next_poll["seclog"]:
            return
        self._next_poll["seclog"] = nowt + float(self.config.get("security_log_poll_seconds", 30))
        # 首选：SYSTEM 采集器的只读 feed（核心无需提权）
        feed = self._consume_security_feed()
        if feed is True:
            self._resume.feed_until = 0
            if self._seclog_disabled:
                self._seclog_disabled = False
                sc.record_event(self.session, "security_log_recovered")
            return
        if feed is None:
            # 等待期缩短检查间隔，恢复后使用原配置。
            self._next_poll["seclog"] = min(self._next_poll["seclog"], nowt + 2)
            return
        # A partial text fallback without owner/session identity cannot authorize a shutdown.
        if not self._seclog_disabled:
            self._seclog_disabled = True
            sc.record_event(self.session, "security_log_unavailable", detail="安全事件采集未就绪")
            self._notify_custom_async("【哨兵·登录监控异常】", "未取得可靠的登录记录，请检查系统采集器。键鼠监控继续运行。")

    def _unconfirmed(self, inc, why):
        """Timeout and ordinary disarm are not confirmations."""
        if self._closed(inc):
            return
        inc.update(decision="unconfirmed", state="UNCONFIRMED", settled_at=sc.iso(),
                   settled_by={"face":"system","why":why})
        sc.record_event(self.session, "settle", incident_id=inc.get("incident_id"),
                        token=inc.get("token"), verdict="unconfirmed", face="system", why=why)

    def timeout_pass(self) -> None:
        t1 = int(self.config.get("T1_seconds", 180))
        t2 = int(self.config.get("T2_seconds", 600))
        with self._inc_lock:
            incs = list(self.incidents.values())
        for inc in incs:
            if self._closed(inc):
                continue
            created = sc.parse_iso(inc.get("created_at")) or sc.now()
            age = (sc.now() - created).total_seconds()
            if inc.get("state") == "LOCKED":
                expiry = (inc.get("ticket") or {}).get("deadline", created.timestamp()+600)
                if time.time() >= expiry:
                    with self._inc_lock:
                        self._unconfirmed(inc, "timeout_no_allow")
                continue
            if age >= t2:
                with self._inc_lock:
                    self._unconfirmed(inc, "timeout_no_allow")
                self._lock(inc, reason="timeout_no_allow")
                continue
            if inc.get("state") == "OPEN" and age > t1:
                self._escalate(inc)
        self.save_incidents()

    def heartbeat(self) -> None:
        try:
            with self._inc_lock:
                open_now = [i for i in self.incidents.values()
                            if i.get("state") in ("OPEN", "ESCALATED")]
            sc.write_json_atomic(sc.HEARTBEAT_PATH, {
                "ts": sc.iso(), "session": self.session, "pid": self.state.get("core_pid"),
                "brain_ts": getattr(self, "_last_brain_ts", ""),
                "armed": self.state.get("armed"), "open_incidents": len(open_now),
                "channels": self.state.get("channel_health", {}),
            })
        except Exception:
            pass

    def _heartbeat_loop(self) -> None:
        every = max(5, int(self.config.get("heartbeat_seconds", 60)))
        while not self._stop.is_set():
            self.heartbeat()
            self._stop.wait(every)

    def max_arm_exceeded(self) -> bool:
        return sd.expired(self.state, self.config)

    def check_integrity_startup(self) -> None:
        """重启/自启后：**存在**陈旧心跳（说明上次武装期核心曾中断）才记 R6。

        首次武装不应误报：CLI arm 会先删掉心跳文件，故新周期没有心跳即正常。
        """
        hb = sc.read_json(sc.HEARTBEAT_PATH, default={}) or {}
        had_beat = bool(hb.get("ts"))
        last = sc.parse_iso(hb.get("ts", "")) if had_beat else None
        gap = (sc.now() - last).total_seconds() if last else None
        stale = had_beat and (last is None or gap > 2 * int(self.config.get("heartbeat_seconds", 60)))
        if self.state.get("armed") and stale:
            sc.record_event(self.session, "sentinel_down_detected", gap_seconds=gap)
            self.open_incident("R6", "S3", "哨兵曾失效（心跳中断 %s 秒）后重新启动"
                               % (int(gap) if gap else "?"), immediate=False)
        self._startup_checked = True

    # ============================================================ 生命周期
    def request_stop(self, why: str) -> None:
        self._stop.set()
        try:
            user32.PostMessageW(self.hwnd, WM_CLOSE, 0, 0)
        except Exception:
            pass
        sc.record_event(self.session, "core_stopping", why=why)

    def _owner_unlock(self, ev):
        self._failed_logon_ts = []
        self._shutdown_warned = False
        self._cancel_pending_shutdown("owner_unlocked")
        sc.record_event(self.session, "owner_unlocked")
        if self.state.get("armed"):
            at = sc.parse_iso(ev.get("ts")) or sc.now()
            if ev.get("local_console", True):
                self.disarm_local("owner_unlocked", unlocked_at=at.timestamp())
            else:
                # Preserve the existing disarm behaviour without granting local confirmation.
                self.disarm_local("workstation_unlocked")
        else:
            self._restore_paused_async("on_unlock")

    def _resolve_incidents(self, why: str, *, unlocked_at=None) -> None:
        # Compare the Windows event time, not the end of disarm/cleanup, with
        # each original deadline. Never re-open a terminal incident.
        if why == "owner_unlocked" and unlocked_at is None:
            unlocked_at = time.time()
        with self._inc_lock:
            for inc in self.incidents.values():
                if self._closed(inc):
                    continue
                if unlocked_at is not None and why in ("owner_unlocked", "unlock_not_detected"):
                    created = sc.parse_iso(inc.get("created_at"))
                    window = 600 if inc.get("state") == "LOCKED" else int(self.config.get("T2_seconds", 600))
                    deadline = (inc.get("ticket") or {}).get("deadline")
                    if deadline is None and created:
                        deadline = created.timestamp() + window
                    if deadline is not None and unlocked_at >= deadline:
                        self._unconfirmed(inc, "timeout_no_allow")
                        continue
                    if (created and created.timestamp() <= unlocked_at and
                            inc.get("session", self.session) == self.session):
                        self.settle(inc, ack.ALLOW, "local", "windows_unlock")
                        continue
                self._unconfirmed(inc, why)
            self.save_incidents()

    def disarm_local(self, why: str, *, unlocked_at=None) -> None:
        # 新一代武装已接管：旧核心只退出，不改状态/工单，避免把新会话解除掉。
        disk = sc.load_state()
        if (self.session and disk.get("session")
                and disk["session"] != self.session and disk.get("armed")):
            sc.record_event(self.session, "stale_disarm_skipped",
                            new_session=disk["session"], why=why)
            self.request_stop("stale_disarm_skipped")
            return
        self.blackout.stop('disarmed')
        # 先终止待执行的关机，再落工单终态：解除哨兵绝不能再关机。
        self._cancel_pending_shutdown("disarmed")
        # 先落工单终态：补发线程据此立即退出，避免"解锁后还收到提醒"
        self._resolve_incidents(why, unlocked_at=unlocked_at)
        with sd.transaction():
            st = sc.load_state()
            if st.get("session") != self.session:
                self.request_stop("stale_disarm_skipped")
                return
            st.update(armed=False, locked=False, immediate_arm=False,
                      disarmed_at=sc.iso(), disarm_reason=why)
            sc.save_state(st)
        self.state = st
        self._state_blob = ""          # 状态被整体替换，下一次 save_state 必须落盘
        # 恢复因锁屏暂停的自动化
        names = lockmod.take_paused(self.session)
        if names:
            lockmod.restore_tasks(names, self.session)
        self.request_stop(why)

    def _launch_responder(self) -> None:
        if not self.loop_port:
            return
        if os.environ.get("SENTINEL_NO_RESPONDER") == "1":
            sc.record_event(self.session, "responder_skipped", reason="SENTINEL_NO_RESPONDER")
            return
        env = dict(os.environ)
        env["SENTINEL_LOOPBACK_URL"] = "http://127.0.0.1:%d" % self.loop_port
        env["SENTINEL_LOOPBACK_KEY"] = self.loop_key
        env["SENTINEL_SESSION"] = self.session
        try:
            self.responder_proc = subprocess.Popen(
                launch.command("responder"), env=env,
                creationflags=0x00000008)  # DETACHED_PROCESS
            sc.record_event(self.session, "responder_launched", pid=self.responder_proc.pid)
        except Exception as exc:
            sc.record_event(self.session, "responder_launch_failed",
                            error="%s: %s" % (type(exc).__name__, exc))

    def _brain_loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.brain_once()
                # 只有**完整跑完**一轮才算数：卡死/连续抛异常都不会刷新，看门狗据此判失效
                self._last_brain_ts = sc.iso()
            except Exception as exc:
                sc.record_event(self.session, "brain_error", error="%s: %s" % (type(exc).__name__, exc))
                try:
                    logmod.get_logger("core").exception("brain round failed")
                except Exception:
                    pass
            self.events.wake.wait(0.5 if self._pending_shutdown_at else 1.0)
            self.events.wake.clear()

    def run(self, at_logon: bool = False) -> int:
        # 注意：**不**在这里强制 armed=True。开机自启的任务会在登录时拉起本程序，
        # 若它自行武装，就会在用户没点武装时也一直盯着；必须尊重磁盘上的武装状态。
        self.state = sc.load_state()
        self._sec_last = str(self.state.get("sec_last") or "")
        self._sec_seen = self._saved_ids()
        # 从磁盘恢复关机豁免链路（核心重启/看门狗拉回后继续生效）
        self._pending_shutdown_at = float(self.state.get("shutdown_pending_at") or 0.0)
        self._shutdown_reason = str(self.state.get("shutdown_reason") or "")
        self._failed_logon_ts = [float(x) for x in (self.state.get("failed_logon_ts") or [])][-50:]
        self._failed_logon_rids = [str(x) for x in (self.state.get("failed_logon_rids") or [])][-50:]
        if not self.state.get("armed"):
            # 未武装时清理上一次会话遗留的待关机/豁免状态，避免下次武装误触发。
            if (self.state.get("shutdown_pending_at") or self.state.get("shutdown_reason")
                    or self.state.get("failed_logon_ts") or self.state.get("failed_logon_rids")
                    or self.state.get("last_exempt_at")):
                self.state["shutdown_pending_at"] = 0.0
                self.state["shutdown_reason"] = ""
                self.state["failed_logon_ts"] = []
                self.state["failed_logon_rids"] = []
                self.state["last_exempt_at"] = 0.0
                sc.save_state(self.state)
            if sys.stderr:   # pythonw 下没有标准流，不能直接写
                sys.stderr.write("sentinel: not armed; exiting\n")
            return 0
        self.session = self.state.get("session", "") or self.session
        if self._local_key_invalid:
            sc.record_event(self.session, "local_key_invalid",
                            value=str(self.config.get("local_disarm_key") or ""),
                            fallback=sc.DEFAULT_CONFIG["local_disarm_key"])
        # 新武装周期（session 变了）不能继承上一轮的失败计数/待关机/豁免；
        # 同一 session 的核心重启（看门狗拉回）则继续生效。
        if str(self.state.get("shutdown_session") or "") != str(self.session):
            self._pending_shutdown_at = 0.0
            self._shutdown_reason = ""
            self._failed_logon_ts = []
            self._failed_logon_rids = []
            self.state["shutdown_session"] = self.session
        # 先把本周期的工单读进来：登录解除时要把未结算工单一起落终态。
        self.incidents = (sc.read_json(sc.incidents_path(self.session), default={}) or {}).get("incidents", {}) or {}
        # 登录触发（SentinelCoreRunner --at-logon）：登录成功 = 主人回来了，武装自然解除。
        # 重启后、尚未登录的登录界面由 SYSTEM 守护（sentinel_system_guard.py）接管；
        # 一旦有人成功登录，本核心只负责让位并解除，绝不在登录后把主人再锁一次。
        if self.max_arm_exceeded():
            self.disarm_local("max_arm_reached")
            return 0
        if at_logon:
            sc.record_event(self.session, "login_disarm", source="at_logon")
            self.disarm_local("owner_logged_in")
            return 0
        # 看门狗/其它方式拉起时也能识别"重启后已登录"：本次开机标识与武装时不一致
        # 即说明中间重启过，而核心能运行就说明人已经登录 → 自然解除，避免再锁主人一次。
        try:
            boot_doc = sc.read_json(BOOT_MARKER_PATH, default={}) or {}
            cur_boot = float(boot_doc.get("marker") or 0.0)
        except Exception:
            cur_boot = 0.0
        armed_boot = float(self.state.get("armed_boot") or 0.0)
        if cur_boot and armed_boot and abs(cur_boot - armed_boot) > 1.0:
            sc.record_event(self.session, "reboot_login_disarm")
            self.disarm_local("owner_logged_in_after_reboot")
            return 0
        # 核心重启时可能已处于锁屏界面（WTS 锁屏事件发生在重启之前，已丢失）。
        # 只在探测**明确**为锁定时补齐；探测异常（None）不推断，避免误置 locked。
        if not self.state.get("locked") and sd.session_status(self.state.get("windows_session")) == "locked":
            self.state["locked"] = True
            self.state["last_lock"] = {"at": sc.iso(), "reason": "startup_reconcile",
                                       "suppressed": False, "ok": True}
            sc.record_event(self.session, "session_locked", reason="startup_reconcile")
        # 单实例闸门：必须在写 core_pid / 装钩子之前拿到。
        # 旧核心还在退出（join 告警线程）时，这里等它让位，避免双核心。
        if not self._acquire_instance_mutex():
            sc.record_event(self.session, "core_instance_busy")
            return 3
        self.mail_since_uid = self.state.get("mail_since_uid", None)
        self.mail_since_uid = None if self.mail_since_uid is None else int(self.mail_since_uid)
        # The launcher normally published our PID already. Do not block
        # immediate protection on its post-launch health check.
        live = sc.load_state()
        if live.get("session") != self.session or not live.get("armed"):
            return 0
        self.state["core_pid"] = os.getpid()
        if live.get("core_pid") != os.getpid() or live.get("locked") != self.state.get("locked"):
            with sd.transaction():
                live = sc.load_state()
                if live.get("session") != self.session or not live.get("armed"):
                    return 0
                if live.get("locked") and not self.state.get("locked"):
                    self.state.update(locked=True, last_lock=live.get("last_lock", {}))
                live.update(core_pid=os.getpid(), locked=self.state.get("locked",False),
                            last_lock=self.state.get("last_lock",{}))
                sc.save_state(live)
        sc.record_event(self.session, "core_start", pid=os.getpid(),
                        channels=self.state.get("channel_health", {}))
        self.check_integrity_startup()

        self._create_window()
        self._install_hooks()
        self._install_fg_hook()
        self.blackout.start()
        self._start_loopback()
        self._launch_responder()

        self._mail_async = True
        threading.Thread(target=self._brain_loop, daemon=True).start()
        threading.Thread(target=self._heartbeat_loop, daemon=True).start()

        # Win32 消息循环（主线程）
        msg = wintypes.MSG()
        while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            user32.TranslateMessage(ctypes.byref(msg))
            user32.DispatchMessageW(ctypes.byref(msg))

        # 收尾
        self.blackout.stop('core_exit')
        self._uninstall()
        # A local unlock may happen while camera/SMTP work is still in flight.
        # Keep the worker alive to finish; the durable queue covers hard exits.
        self._finish_notifications()
        self.state["core_pid"] = None
        self.save_state()
        sc.record_event(self.session, "core_stop", pid=os.getpid())
        return 0

    def _finish_notifications(self):
        deadline = time.monotonic() + 55
        with self._inc_lock:
            workers = list(getattr(self, "_notification_threads", []))
        if getattr(self, "_resend_thread", None) is not None:
            workers.append(self._resend_thread)
        for worker in workers:
            if worker.ident is not None:
                worker.join(max(0, deadline - time.monotonic()))


def main(argv: list[str] | None = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description="哨兵核心")
    sub = ap.add_subparsers(dest="cmd")
    sub.add_parser("run", help="常驻运行（武装态）")
    p = sub.add_parser("once", help="只跑一轮判定（调试）")
    run_p = sub.add_parser("run-at-logon", help="登录触发：若已武装则解除（内部用）")
    args = ap.parse_args(argv)
    core = SentinelCore()
    if args.cmd == "run-at-logon":
        return core.run(at_logon=True)
    if args.cmd == "once":
        core.brain_once()
        if sys.stdout:   # pythonw 下没有标准流
            sys.stdout.write(json.dumps({"ok": True, "incidents": list(core.incidents)},
                                        ensure_ascii=False) + "\n")
        return 0
    return core.run()


if __name__ == "__main__":
    sys.exit(main())
