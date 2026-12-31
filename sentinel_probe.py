#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""哨兵阶段 0 探针：把计划里的"待验证"项变成实测结论。

产出 probe_report.md（每项：可用 / 降级 / 不可用 + 替代路径）。
只做事实采集，不写任何 owner 状态；涉及发送的通道项需显式 --channels。

设计澄清：哨兵邮件已独立化，SMTP/IMAP 全部走 `sentinel_mail`（本地配置 +
DPAPI 授权码），不再读取 mcsmanager 的 `身份总表.txt`。应答面仍是**只读 IMAP**，
自行解析头部——不写任何邮箱 owner 状态。
"""
from __future__ import annotations

import argparse
import ctypes
import json
import subprocess
import sys
from ctypes import wintypes
from datetime import datetime
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import sentinel_paths as paths  # noqa: E402
import sentinel_deps as deps  # noqa: E402

REPORT_PATH = paths.data_root() / "probe_report.md"

RUNTIME_PY = str(deps.python_runtime())

RESULTS: list[dict[str, Any]] = []


def add(pid: str, name: str, status: str, detail: str, alt: str = "") -> None:
    """status: ok / degraded / unavailable"""
    RESULTS.append({"id": pid, "name": name, "status": status, "detail": detail, "alt": alt})


# ============================================================ P0-1a 低级钩子
def probe_hooks() -> None:
    try:
        from ctypes import wintypes as w

        user32 = ctypes.windll.user32
        kernel32 = ctypes.windll.kernel32
        WH_KEYBOARD_LL = 13
        WH_MOUSE_LL = 14
        HOOKPROC = ctypes.WINFUNCTYPE(ctypes.c_ssize_t, ctypes.c_int, w.WPARAM, w.LPARAM)

        def _noop(ncode, wparam, lparam):
            return user32.CallNextHookEx(None, ncode, wparam, lparam)

        # 64 位下 HHOOK 是指针——不设 restype 会被截断成 0，误报"安装失败"
        kernel32.GetModuleHandleW.restype = ctypes.c_void_p
        kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
        user32.SetWindowsHookExW.restype = ctypes.c_void_p
        user32.SetWindowsHookExW.argtypes = [ctypes.c_int, HOOKPROC, ctypes.c_void_p, ctypes.c_uint]
        user32.UnhookWindowsHookEx.restype = wintypes.BOOL
        user32.UnhookWindowsHookEx.argtypes = [ctypes.c_void_p]
        user32.CallNextHookEx.restype = ctypes.c_ssize_t
        user32.CallNextHookEx.argtypes = [ctypes.c_void_p, ctypes.c_int, w.WPARAM, w.LPARAM]

        cb = HOOKPROC(_noop)
        installed = []
        for which in (WH_KEYBOARD_LL, WH_MOUSE_LL):
            h = user32.SetWindowsHookExW(which, cb, kernel32.GetModuleHandleW(None), 0)
            if h:
                installed.append((which, h))
        for which, h in installed:
            user32.UnhookWindowsHookEx(h)
        if len(installed) == 2:
            add("P0-1a", "低级钩子 WH_KEYBOARD_LL / WH_MOUSE_LL", "ok",
                "两枚钩子均安装并卸载成功（ctypes/标准库即可，无需第三方）")
        elif installed:
            add("P0-1a", "低级钩子", "degraded",
                "仅 %d 枚安装成功，另一枚失败" % len(installed),
                "退到 L0 活动计数 GetLastInputInfo + Raw Input")
        else:
            add("P0-1a", "低级钩子", "unavailable", "两枚均安装失败",
                "退到 L0 活动计数 + Raw Input")
    except Exception as exc:
        add("P0-1a", "低级钩子", "unavailable", "%s: %s" % (type(exc).__name__, exc),
            "退到 L0 活动计数")


# ============================================================ P0-1b 锁屏
def probe_lock() -> None:
    try:
        user32 = ctypes.windll.user32
        fn = user32.LockWorkStation
        add("P0-1b", "LockWorkStation 兜底锁屏", "ok",
            "user32.LockWorkStation 符号可解析（未实际调用，避免打断当前会话）")
    except Exception as exc:
        add("P0-1b", "LockWorkStation", "unavailable", "%s: %s" % (type(exc).__name__, exc),
            "退到 rundll32 user32.dll,LockWorkStation")


# ============================================================ P0-1c 凭据校验
def probe_logonuser() -> None:
    try:
        advapi = ctypes.WinDLL("advapi32", use_last_error=True)
        LOGON32_LOGON_NETWORK = 3
        LOGON32_PROVIDER_DEFAULT = 0
        handle = wintypes.HANDLE()
        # 故意用不存在的账户 + 错口令：期望失败(1326=LOGON_FAILURE)，证明 API 真实可调用
        ok = advapi.LogonUserW("__sentinel_probe_no_such_user__", None, "x",
                               LOGON32_LOGON_NETWORK, LOGON32_PROVIDER_DEFAULT,
                               ctypes.byref(handle))
        err = ctypes.get_last_error() if not ok else 0
        if not ok and err in (1326, 1327, 1331, 1385):
            add("P0-1c", "LogonUserW 凭据校验（本机应答器主闸）", "ok",
                "API 可调用；对无效凭据返回 Win32 错误 %d（预期行为）" % err)
        elif ok:
            if handle:
                ctypes.windll.kernel32.CloseHandle(handle)
            add("P0-1c", "LogonUserW", "degraded",
                "对不存在的账户竟然成功——返回码异常，语义存疑",
                "改用 Windows Hello / 环境键，或对真实账户做排除性测试")
        else:
            add("P0-1c", "LogonUserW", "degraded",
                "API 可调用但返回未预期错误 %d" % err,
                "改用 Windows Hello / 环境键")
    except Exception as exc:
        add("P0-1c", "LogonUserW", "unavailable", "%s: %s" % (type(exc).__name__, exc),
            "改用 Windows Hello / 环境键")


# ============================================================ P0-2 USB 事件源
def _run(cmd: list[str], timeout: int = 30) -> tuple[int, str, str]:
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=timeout,
                           creationflags=0x08000000)
        return r.returncode, r.stdout.decode("utf-8", "replace"), r.stderr.decode("utf-8", "replace")
    except Exception as exc:
        return -1, "", "%s: %s" % (type(exc).__name__, exc)


def probe_usb_evtlog() -> None:
    log = "Microsoft-Windows-DriverFrameworks-UserMode/Operational"
    ps = ("$l=Get-WinEvent -ListLog '%s' -ErrorAction SilentlyContinue;"
          "if($l){'{0}|{1}' -f $l.IsEnabled,$l.RecordCount}else{'MISSING'}" % log)
    rc, out, err = _run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps])
    out = out.strip()
    if out.startswith("MISSING"):
        add("P0-2a", "USB 事件源：DriverFrameworks 事件日志", "unavailable",
            "日志通道不存在", "改用 2b RegisterDeviceNotification / 2c WMI PnP")
        return
    parts = out.split("|")
    enabled = parts[0] if parts else "?"
    count = parts[1] if len(parts) > 1 else "?"
    # 试读最近一条，确认非提权下可否读取
    ps2 = ("Get-WinEvent -LogName '%s' -MaxEvents 1 -ErrorAction Stop |"
           " Select-Object -ExpandProperty TimeCreated" % log)
    rc2, out2, err2 = _run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps2])
    readable = rc2 == 0 and out2.strip() != ""
    status = "ok" if (enabled.strip().lower() == "true" and readable) else "degraded"
    detail = "通道存在，IsEnabled=%s，RecordCount=%s，非提权读取=%s" % (
        enabled.strip(), count.strip(), "成功" if readable else "失败")
    alt = "" if status == "ok" else "改用 2b RegisterDeviceNotification / 2c WMI PnP"
    add("P0-2a", "USB 事件源：DriverFrameworks 事件日志", status, detail, alt)


def probe_usb_devnotify() -> None:
    try:
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        kernel32 = ctypes.windll.kernel32

        LRESULT = ctypes.c_ssize_t
        WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wintypes.HWND, ctypes.c_uint,
                                     wintypes.WPARAM, wintypes.LPARAM)

        class WNDCLASS(ctypes.Structure):
            _fields_ = [
                ("style", ctypes.c_uint), ("lpfnWndProc", WNDPROC),
                ("cbClsExtra", ctypes.c_int), ("cbWndExtra", ctypes.c_int),
                ("hInstance", wintypes.HINSTANCE), ("hIcon", ctypes.c_void_p),
                ("hCursor", ctypes.c_void_p), ("hbrBackground", ctypes.c_void_p),
                ("lpszMenuName", wintypes.LPCWSTR), ("lpszClassName", wintypes.LPCWSTR),
            ]

        class GUID(ctypes.Structure):
            _fields_ = [("Data1", ctypes.c_uint32), ("Data2", ctypes.c_uint16),
                        ("Data3", ctypes.c_uint16), ("Data4", ctypes.c_ubyte * 8)]

        class DEV_BROADCAST_DEVICEINTERFACE(ctypes.Structure):
            _fields_ = [("dbcc_size", ctypes.c_uint32), ("dbcc_devicetype", ctypes.c_uint32),
                        ("dbcc_reserved", ctypes.c_uint32), ("dbcc_classguid", GUID),
                        ("dbcc_name", ctypes.c_wchar * 1)]

        def _wndproc(hwnd, msg, wparam, lparam):
            return user32.DefWindowProcW(hwnd, msg, wparam, lparam)

        proc = WNDPROC(_wndproc)
        user32.DefWindowProcW.restype = LRESULT
        user32.DefWindowProcW.argtypes = [wintypes.HWND, ctypes.c_uint, wintypes.WPARAM, wintypes.LPARAM]
        user32.RegisterClassW.restype = ctypes.c_ushort
        user32.RegisterClassW.argtypes = [ctypes.c_void_p]
        user32.UnregisterClassW.argtypes = [wintypes.LPCWSTR, ctypes.c_void_p]
        user32.DestroyWindow.argtypes = [ctypes.c_void_p]
        user32.RegisterDeviceNotificationW.restype = ctypes.c_void_p
        user32.RegisterDeviceNotificationW.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint]
        user32.UnregisterDeviceNotification.argtypes = [ctypes.c_void_p]
        user32.CreateWindowExW.restype = ctypes.c_void_p
        user32.CreateWindowExW.argtypes = [ctypes.c_uint, wintypes.LPCWSTR, wintypes.LPCWSTR,
                                           ctypes.c_uint, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                                           ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p,
                                           ctypes.c_void_p, ctypes.c_void_p]
        cls_name = "SentinelProbeWnd"
        wc = WNDCLASS()
        wc.lpfnWndProc = proc
        wc.hInstance = kernel32.GetModuleHandleW(None)
        wc.lpszClassName = cls_name
        atom = user32.RegisterClassW(ctypes.byref(wc))
        if not atom:
            add("P0-2b", "USB 事件源：RegisterDeviceNotification", "unavailable",
                "RegisterClassW 失败", "改用 2a 事件日志 / 2c WMI PnP")
            return
        hwnd = user32.CreateWindowExW(0, cls_name, "probe", 0, 0, 0, 0, 0,
                                      ctypes.c_void_p(-3),  # HWND_MESSAGE
                                      None, wc.hInstance, None)
        if not hwnd:
            add("P0-2b", "USB 事件源：RegisterDeviceNotification", "unavailable",
                "CreateWindowExW(HWND_MESSAGE) 失败", "改用 2a 事件日志 / 2c WMI PnP")
            return
        # 卷 / HID / WPD（手机 MTP/PTP）——三类都必须订阅，否则对应设备接入完全收不到通知。
        guids = [
            ((0x53F5630D, 0xB6BF, 0x11D0, (0x94, 0xF2, 0x00, 0xA0, 0xC9, 0x1E, 0xFB, 0x8B)), "卷"),
            ((0x4D1E55B2, 0xF16F, 0x11CF, (0x88, 0xCB, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30)), "HID"),
            ((0x6BDD1FC6, 0x810F, 0x11D0, (0xBE, 0xC7, 0x08, 0x00, 0x2B, 0xE2, 0x09, 0x2F)), "WPD"),
        ]
        DEVICE_NOTIFY_WINDOW_HANDLE = 0
        ok = 0
        for gtuple, label in guids:
            g = GUID(gtuple[0], gtuple[1], gtuple[2], (ctypes.c_ubyte * 8)(*gtuple[3]))
            flt = DEV_BROADCAST_DEVICEINTERFACE()
            flt.dbcc_size = ctypes.sizeof(flt)
            flt.dbcc_devicetype = 5  # DBT_DEVTYP_DEVICEINTERFACE
            flt.dbcc_classguid = g
            h = user32.RegisterDeviceNotificationW(hwnd, ctypes.byref(flt),
                                                   DEVICE_NOTIFY_WINDOW_HANDLE)
            if h:
                ok += 1
                user32.UnregisterDeviceNotification(h)
        if ok == len(guids):
            status, detail = "ok", "消息窗口 + RegisterDeviceNotificationW 成功（卷/HID/WPD 全部订阅）"
        else:
            status = "degraded"
            detail = "仅 %d/%d 类订阅成功（卷/HID/WPD），错误 %d" % (
                ok, len(guids), ctypes.get_last_error())
        user32.DestroyWindow(hwnd)
        user32.UnregisterClassW(cls_name, wc.hInstance)
        add("P0-2b", "USB 事件源：RegisterDeviceNotification", status, detail,
            "" if status == "ok" else "改用 2a 事件日志 / 2c WMI PnP")
    except Exception as exc:
        add("P0-2b", "USB 事件源：RegisterDeviceNotification", "unavailable",
            "%s: %s" % (type(exc).__name__, exc), "改用 2a / 2c")


def probe_usb_wmi() -> None:
    ps = ("Get-CimInstance Win32_PnPEntity -ErrorAction SilentlyContinue |"
          " Where-Object {$_.Service -eq 'USBSTOR' -or $_.PNPClass -eq 'DiskDrive'} |"
          " Measure-Object | Select-Object -ExpandProperty Count")
    rc, out, err = _run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps])
    if rc == 0 and out.strip().isdigit():
        add("P0-2c", "USB 事件源：WMI PnP 轮询", "degraded",
            "可用并返回 %s 个存储类设备（轮询式，非实时）" % out.strip(),
            "首选 2b 实时通知，2c 作基线对账/兜底")
    else:
        add("P0-2c", "USB 事件源：WMI PnP 轮询", "unavailable",
            "查询失败 rc=%s %s" % (rc, err.strip()[:120]), "改用 2a / 2b")


# ============================================================ P0-3/5 邮件
def probe_email_local() -> None:
    """只看哨兵自己的邮箱配置（不再读取 mcsmanager 身份表）。"""
    try:
        import sentinel_mail as mail
        st = mail.status()
        cfg = mail.load_mail_config()
        add("P0-3a", "哨兵独立邮箱配置（sentinel_mail.json + DPAPI 授权码）",
            "ok" if st.get("ok") else "degraded",
            "账号=%s SMTP=%s IMAP=%s 收件人=%s" % (
                cfg.get("account") or "缺", cfg.get("smtp_host") or "缺",
                cfg.get("imap_host") or "缺", cfg.get("recipient") or "缺"),
            "" if st.get("ok") else "在控制台「配置 → 邮箱设置」补齐：%s" % st.get("detail", ""))
    except Exception as exc:
        add("P0-3a", "哨兵独立邮箱配置", "unavailable",
            "%s: %s" % (type(exc).__name__, exc), "检查 sentinel_mail.py 与配置目录权限")


def probe_email_send() -> None:
    try:
        import sentinel_mail as mail
        res = mail.send_mail("[哨兵探针] 独立邮箱发件自检",
                             "探针自检：验证哨兵独立 SMTP 配置。时间 " +
                             datetime.now().isoformat(),
                             extra_headers={"X-Sentinel-Probe": "1"})
        ok = res.get("status") == "sent"
        add("P0-3b", "独立发件器 send_mail", "ok" if ok else "unavailable",
            "status=%s message_id=%s" % (res.get("status"),
                                         str(res.get("message_id", ""))[:40]),
            "" if ok else str(res.get("error") or "")[:200])
    except Exception as exc:
        add("P0-3b", "独立发件器 send_mail", "unavailable",
            "%s: %s" % (type(exc).__name__, exc), "写本地兜底文件 + 记证据")


def probe_email_imap_headers() -> None:
    """只读 IMAP 自读头部，验证哨兵应答所需字段（Message-ID/In-Reply-To/References/Auto-Submitted）。"""
    try:
        import sentinel_mail as mail
        from email import policy
        from email.parser import BytesParser
        client, _valid = mail.imap_login()
        try:
            typ, data = client.uid("search", None, "ALL")
            uids = data[0].split()[-3:] if (typ == "OK" and data and data[0]) else []
            fields_ok = {"has_msgid": False, "has_subject": False,
                         "has_inreplyto": False, "has_autosubmitted": False}
            n = 0
            for u in uids:
                typ, fd = client.uid("fetch", u, "(BODY.PEEK[HEADER])")
                raw = b""
                for it in fd:
                    if isinstance(it, tuple) and isinstance(it[1], (bytes, bytearray)):
                        raw = bytes(it[1]); break
                if not raw:
                    continue
                n += 1
                msg = BytesParser(policy=policy.default).parsebytes(raw)
                fields_ok["has_msgid"] |= bool(msg.get("Message-ID"))
                fields_ok["has_subject"] |= bool(msg.get("Subject"))
                fields_ok["has_inreplyto"] |= bool(msg.get("In-Reply-To"))
                fields_ok["has_autosubmitted"] |= bool(msg.get("Auto-Submitted"))
        finally:
            try:
                client.logout()
            except Exception:
                pass
        add("P0-5a", "邮件应答：只读 IMAP 头部解析", "ok",
            "读取最近 %d 封头部成功；Message-ID=%s Subject=%s In-Reply-To=%s Auto-Submitted=%s（可自读头部，无需 owner 状态）" % (
                n, fields_ok["has_msgid"], fields_ok["has_subject"],
                fields_ok["has_inreplyto"], fields_ok["has_autosubmitted"]))
    except Exception as exc:
        add("P0-5a", "邮件应答：只读 IMAP 头部解析", "unavailable",
            "%s: %s" % (type(exc).__name__, exc), "退到仅按主题令牌匹配")


# ============================================================ 运行时
def probe_runtime() -> None:
    for pid, name, path in [
        ("P0-1d", "Python 3.12", RUNTIME_PY),
    ]:
        exists = Path(path).exists()
        add(pid, name, "ok" if exists else "unavailable", path)


# ============================================================ 报告
def render_report(channels: bool) -> str:
    lines = [
        "# 哨兵阶段 0 探针报告",
        "",
        "日期：%s" % datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "执行：`%s`" % __file__,
        "通道项（发送/接收）：%s" % ("已执行" if channels else "未执行（默认跳过，加 --channels 启用）"),
        "",
        "| 编号 | 项目 | 结论 | 细节 | 替代路径 |",
        "|---|---|---|---|---|",
    ]
    icon = {"ok": "可用", "degraded": "降级", "unavailable": "不可用"}
    for r in RESULTS:
        lines.append("| %s | %s | **%s** | %s | %s |" % (
            r["id"], r["name"], icon.get(r["status"], r["status"]),
            r["detail"].replace("|", "/"), r["alt"].replace("|", "/")))
    n_ok = sum(1 for r in RESULTS if r["status"] == "ok")
    n_deg = sum(1 for r in RESULTS if r["status"] == "degraded")
    n_na = sum(1 for r in RESULTS if r["status"] == "unavailable")
    lines += ["", "汇总：可用 %d / 降级 %d / 不可用 %d" % (n_ok, n_deg, n_na), ""]
    lines += ["", "## 结论与实现取舍", ""]
    lines.append(_conclusion())
    return "\n".join(lines) + "\n"


def _conclusion() -> str:
    by = {r["id"]: r for r in RESULTS}
    out = []
    hook = by.get("P0-1a")
    usb = [by.get(i) for i in ("P0-2a", "P0-2b", "P0-2c") if by.get(i, {}).get("status") == "ok"]
    out.append("- 采集层：低级钩子 %s。" % (hook["status"] if hook else "未测"))
    if usb:
        out.append("- USB 事件源：首选 %s（%s）。" % (usb[0]["id"], usb[0]["detail"]))
    else:
        out.append("- USB 事件源：实时源不可用，退到 WMI PnP 轮询对账。")
    out.append("- 应答层：邮件走哨兵独立邮箱 + 只读 IMAP 自解析头部；"
               "不再依赖 mcsmanager 的身份表，配置入口在控制台「邮箱设置」。")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="哨兵阶段 0 探针")
    ap.add_argument("--channels", action="store_true",
                    help="执行发送类通道探测（会真的发一封邮件）")
    args = ap.parse_args(argv)

    probe_runtime()
    probe_hooks()
    probe_lock()
    probe_logonuser()
    probe_usb_evtlog()
    probe_usb_devnotify()
    probe_usb_wmi()
    probe_email_local()
    probe_email_imap_headers()
    if args.channels:
        probe_email_send()

    report = render_report(args.channels)
    REPORT_PATH.write_text(report, encoding="utf-8")
    sys.stdout.write(json.dumps({"results": RESULTS, "report": str(REPORT_PATH)},
                                ensure_ascii=False, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
