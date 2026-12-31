#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""哨兵本机应答器（C3c）：武装期常驻的应答窗。

安全主闸：点「允许」**必须通过你的 Windows 凭据校验**（LogonUserW），否则同机他人
可直接点允许绕过。回环周期密钥是纵深防御，不是主闸。

与 哨兵核心 走 127.0.0.1 回环（HTTP）：哨兵核心 起一个只监听回环的小服务并在启动本程序时
经环境变量下发 URL 与密钥；本程序把裁决 POST 回去。凭据校验在本程序侧完成。
"""
from __future__ import annotations

import ctypes
import json
import os
import sys
import threading
import time
import urllib.request
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))


def verify_windows_credential(username: str, password: str) -> tuple[bool, str]:
    """LogonUserW 校验。返回 (ok, detail)。"""
    if not password:
        return False, "空口令"
    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    LOGON32_LOGON_NETWORK = 3
    LOGON32_PROVIDER_DEFAULT = 0
    handle = ctypes.c_void_p()
    domain = os.environ.get("USERDOMAIN", "")
    for dom in (".", domain, None):
        ok = advapi.LogonUserW(username, dom, password, LOGON32_LOGON_NETWORK,
                               LOGON32_PROVIDER_DEFAULT, ctypes.byref(handle))
        if ok:
            if handle:
                ctypes.windll.kernel32.CloseHandle(handle)
            return True, "ok(domain=%s)" % (dom or "NULL")
        err = ctypes.get_last_error()
        if err not in (1326, 1331, 1385, 1327):
            return False, "Win32 %d" % err
    return False, "凭据不匹配"


def _root_hwnd(root) -> int:
    """Tk 顶层窗口句柄（winfo_id 是子控件，GetAncestor GA_ROOT 才是真窗口）。"""
    user32 = ctypes.windll.user32
    child = root.winfo_id()
    return user32.GetAncestor(child, 2) or child


def _force_foreground(root) -> None:
    """报警期间把应答窗持续拉到前台（不拦截键鼠，只抢焦点）。

    跳过自家进程的窗口：否则密码对话框会被每秒一次的抢焦点打断。
    Windows 默认禁止后台进程抢前台，AttachThreadInput 是标准的绕行方式。
    """
    user32 = ctypes.windll.user32
    kernel32 = ctypes.windll.kernel32
    hwnd = _root_hwnd(root)
    fg = user32.GetForegroundWindow()
    if not fg or fg == hwnd:
        return
    pid = ctypes.c_ulong()
    user32.GetWindowThreadProcessId(fg, ctypes.byref(pid))
    if pid.value == os.getpid():
        return  # 自家密码框/消息框，别抢
    tid_fg = user32.GetWindowThreadProcessId(fg, None)
    tid_self = kernel32.GetCurrentThreadId()
    attached = False
    try:
        attached = bool(user32.AttachThreadInput(tid_fg, tid_self, True))
    except Exception:
        pass
    try:
        user32.BringWindowToTop(hwnd)
        user32.SetForegroundWindow(hwnd)
    finally:
        if attached:
            user32.AttachThreadInput(tid_fg, tid_self, False)


class Responder:
    def __init__(self) -> None:
        self.url = os.environ.get("SENTINEL_LOOPBACK_URL", "")
        self.key = os.environ.get("SENTINEL_LOOPBACK_KEY", "")
        self.session = os.environ.get("SENTINEL_SESSION", "")
        self.verified = False          # 本周期内凭据已通过 → 后续允许免重验（仅当自动退出被关闭时才会用到）
        self.incidents: list[dict[str, Any]] = []
        self.lock_enabled = True          # false = 演练：不真的锁屏
        self.username = os.environ.get("USERNAME", "")
        self._misses = 0               # 连续联系不上哨兵核心的轮数 → 自动关窗退出，不留孤儿窗口

    # ---- 回环通信
    def _req(self, method: str, path: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        if not self.url:
            return {"ok": False, "error": "no loopback url"}
        try:
            data = json.dumps(payload).encode("utf-8") if payload is not None else None
            req = urllib.request.Request(self.url.rstrip("/") + path, data=data, method=method,
                                         headers={"X-Sentinel-Key": self.key,
                                                  "Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=5) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except Exception as exc:
            return {"ok": False, "error": "%s: %s" % (type(exc).__name__, exc)}

    def refresh(self) -> None:
        res = self._req("GET", "/state")
        if res.get("ok"):
            self._misses = 0
            self.incidents = res.get("incidents", [])
            self.lock_enabled = bool(res.get("lock_enabled", True))
        else:
            self._misses += 1

    def answer(self, token: str, verdict: str) -> dict[str, Any]:
        return self._req("POST", "/answer", {"token": token, "verdict": verdict,
                                             "session": self.session,
                                             "credential_ok": self.verified})

    # ---- UI
    def run(self) -> int:
        import tkinter as tk
        from tkinter import simpledialog, messagebox

        root = tk.Tk()
        # 首次布局前隐藏，避免无工单时短暂激活窗口并触发 R5。
        root.withdraw()
        # 去掉标题栏：没有最小化/关闭按钮，Alt+F4 也会被核心的钩子吞掉。
        root.overrideredirect(True)
        w, h = 560, 400
        try:
            sw, sh = root.winfo_screenwidth(), root.winfo_screenheight()
        except tk.TclError:
            sw, sh = 1920, 1080
        root.geometry("%dx%d+%d+%d" % (w, h, max(0, (sw - w) // 2), max(0, (sh - h) // 2)))
        self._shown = False

        tk.Label(root, text="哨兵：等待你的裁决", font=("Microsoft YaHei", 12, "bold")).pack(pady=6)
        listbox = tk.Listbox(root, height=8, font=("Microsoft YaHei", 10))
        listbox.pack(fill="both", expand=True, padx=10)
        countdown = tk.Label(root, text="", font=("Microsoft YaHei", 10), fg="#b00")
        countdown.pack(pady=4)
        status = tk.Label(root, text="", font=("Microsoft YaHei", 9), fg="#666")
        status.pack()

        def _selected_token() -> str | None:
            sel = listbox.curselection()
            if not sel:
                messagebox.showinfo("哨兵", "请先在列表中选择一条工单")
                return None
            return self.incidents[sel[0]]["token"] if sel and sel[0] < len(self.incidents) else None

        def on_allow() -> None:
            token = _selected_token()
            if not token:
                return
            if not self.verified:
                pw = simpledialog.askstring("Windows 凭据校验", "请输入你的 Windows 密码：",
                                            show="*", parent=root)
                if pw is None:
                    return
                ok, detail = verify_windows_credential(self.username, pw)
                if not ok:
                    messagebox.showerror("哨兵", "凭据校验失败：%s\n（拒绝结算）" % detail)
                    return
                self.verified = True
            res = self.answer(token, "allow")
            if res.get("ok"):
                # 验证成功+允许 → 哨兵核心 会自动解除武装，直接关闭窗口让用户回到桌面
                root.destroy()
            else:
                status.config(text="交回失败: %s" % res.get("error"))
                self.refresh()

        def on_deny() -> None:
            token = _selected_token()
            if not token:
                return
            res = self.answer(token, "deny")
            status.config(text="已判异常：%s" % token if res.get("ok") else "交回失败: %s" % res.get("error"))

        btns = tk.Frame(root)
        btns.pack(pady=8)
        btn_allow = tk.Button(btns, text="验证并解除哨兵", width=16, command=on_allow)
        btn_allow.grid(row=0, column=0, padx=6)
        tk.Button(btns, text="判为异常并锁定", width=16, command=on_deny).grid(row=0, column=1, padx=6)

        def _on_close() -> None:
            # 有工单时误点关闭会让本机唯一的应答面消失（只能靠超时兜底）。
            if self.incidents and not messagebox.askyesno(
                    "哨兵", "还有 %d 条待裁决工单。\n关闭后只能从控制台处理，超时仍会锁屏。\n仍要关闭？"
                    % len(self.incidents), parent=root):
                return
            root.destroy()

        root.protocol("WM_DELETE_WINDOW", _on_close)

        def tick() -> None:
            self.refresh()
            # 哨兵核心 已退出（解除武装/自动退出/崩溃）→ 连续 3 轮联系不上就关窗，不留孤儿窗口
            if self._misses >= 3:
                root.destroy()
                return
            # 无工单 → 隐藏；出现工单 → 立即显示，并在每次巡检时把前台抢回来。
            if self.incidents and not self._shown:
                self._shown = True
                root.deiconify()
                root.attributes("-topmost", True)
                root.title("哨兵：%d 条待裁决" % len(self.incidents))
                _force_foreground(root)
                try:
                    btn_allow.focus_set()
                except tk.TclError:
                    pass
            elif self.incidents and self._shown:
                _force_foreground(root)
            elif not self.incidents and self._shown:
                self._shown = False
                root.attributes("-topmost", False)
                root.withdraw()
                root.title("哨兵：保护中（无待裁决）")
            listbox.delete(0, tk.END)
            for inc in self.incidents:
                left = inc.get("seconds_left")
                line = "%s %s  %s  %s" % (
                    inc.get("severity", "?"), inc.get("token", ""), inc.get("summary", ""),
                    ("剩 %ds" % left) if isinstance(left, int) else "")
                listbox.insert(tk.END, line)
            # 默认选中最近一条：弹窗一出现就能直接输密码，少一步操作
            if self.incidents and not listbox.curselection():
                listbox.selection_set(0)
            if self.incidents and isinstance(self.incidents[0].get("seconds_left"), int):
                if self.lock_enabled:
                    countdown.config(text="最近工单剩余 %d 秒后自动锁屏" % self.incidents[0]["seconds_left"])
                else:
                    countdown.config(text="最近工单剩余 %d 秒（演练：锁屏已禁用，不会锁屏）"
                                           % self.incidents[0]["seconds_left"])
            else:
                countdown.config(text="当前无待答工单")
            # 有工单时 1s 一次（持续抢前台），无工单时 3s 一次（低开销）
            root.after(1000 if self.incidents else 3000, tick)

        tick()
        root.mainloop()
        return 0


def main(argv: list[str] | None = None) -> int:
    if "--check-cred" in (argv or []):
        # 自检：不透传口令，只验证函数可用
        ok, detail = verify_windows_credential("__no_such__", "x")
        sys.stdout.write(json.dumps({"logonuser_callable": True, "detail": detail},
                                    ensure_ascii=False) + "\n")
        return 0
    return Responder().run()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
