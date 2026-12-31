#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""独立看门狗：不依赖哨兵核心存活，由计划任务每分钟运行一次。

为什么需要它：核心是单进程。它崩溃、被强杀、或卡死时，钩子、T1/T2、锁屏兜底、
心跳会一起停摆，而 `state.json` 仍然写着 `armed=True`——看起来"在保护"，实际已经失守。
这是"单点故障导致哨兵静默失效"的唯一可靠补丁：看门狗是**另一个进程**。

判定只有三条（刻意保持简单）：
  1. 未武装，或心跳/大脑都新鲜 → 清零退出；
  2. 心跳或大脑轮次陈旧 → 强杀残留核心（若还活着）并重启；
  3. 连续 N 次仍陈旧 → 兜底锁屏 + 告警（即使核心永远起不来）。

两个信号缺一不可：
  - `ts`（心跳线程）只说明**进程还活着**；
  - `brain_ts`（大脑线程跑完一轮才刷新）说明**判定、超时、锁屏兜底还在推进**。
只盯前者会漏掉"进程活着但大脑卡死"——那同样等于哨兵失效。
"""
from __future__ import annotations

import ctypes
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import sentinel_shutdown as sd
import sentinel_common as sc  # noqa: E402
import sentinel_launch as launch  # noqa: E402
import sentinel_lock as lk  # noqa: E402
import sentinel_logging as logmod  # noqa: E402
import sentinel_notify as notify  # noqa: E402

CREATE_NO_WINDOW = 0x08000000
PROCESS_TERMINATE = 0x0001
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
STILL_ACTIVE = 259


def progress_path() -> Path:
    return sc.SENTINEL_DIR / "watchdog.json"


def decide(armed: bool, hb_age: int | None, misses: int,
           stale_seconds: int = 180, max_misses: int = 3) -> str:
    """纯判定，便于单测：`reset` / `observe` / `restart` / `lock`。

    `observe` 是**一次宽限**：心跳刚过期时先不动手，避免把"恰好卡在写心跳/短暂
    系统卡顿"当成核心已死，进而杀掉一个其实还在保护你的进程。
    """
    if not armed:
        return "reset"
    if hb_age is not None and hb_age <= stale_seconds:
        return "reset"
    if misses <= 1:
        return "observe"
    return "lock" if misses >= max_misses else "restart"


def _pid_alive(pid: Any) -> bool:
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return False
    if pid <= 0:
        return False
    k = ctypes.windll.kernel32
    h = k.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        return False
    try:
        code = ctypes.c_ulong()
        if not k.GetExitCodeProcess(h, ctypes.byref(code)):
            return False
        return code.value == STILL_ACTIVE
    finally:
        k.CloseHandle(h)


def _kill(pid: Any) -> bool:
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return False
    if pid <= 0 or pid == os.getpid():
        return False
    k = ctypes.windll.kernel32
    h = k.OpenProcess(PROCESS_TERMINATE, False, pid)
    if not h:
        return False
    try:
        return bool(k.TerminateProcess(h, 1))
    finally:
        k.CloseHandle(h)


def _stale_pids(state: dict[str, Any], hb: dict[str, Any]) -> list[int]:
    out: list[int] = []
    for raw in (state.get("core_pid"), hb.get("pid")):
        try:
            pid = int(raw)
        except (TypeError, ValueError):
            continue
        if pid > 0 and pid != os.getpid() and pid not in out:
            out.append(pid)
    return out


def _proc_image(pid: int) -> str:
    """进程映像名（小写）。取不到返回空串。"""
    k = ctypes.windll.kernel32
    h = k.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        return ""
    try:
        buf = ctypes.create_unicode_buffer(1024)
        size = ctypes.c_uint32(1024)
        if k.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
            return buf.value.rsplit("\\", 1)[-1].lower()
    finally:
        k.CloseHandle(h)
    return ""


def _cmdline(pid: int) -> str:
    """进程命令行（小写）。用于确认 PID 确实是哨兵核心；读不到返回空串。"""
    ps = "(Get-CimInstance Win32_Process -Filter 'ProcessId=%d').CommandLine" % int(pid)
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
                           capture_output=True, timeout=15, creationflags=CREATE_NO_WINDOW)
        return r.stdout.decode("utf-8", "replace").strip().lower()
    except Exception:
        return ""


def _core_state(pid: Any) -> str:
    """`core` = 确认是哨兵核心进程；`other` = 不存在/不是它；`unknown` = 无法确认。

    必须先确认身份再杀：state.core_pid 可能指向一个已被回收、又被无关程序复用的 PID。
    误杀别的进程属于不可接受的"误判伤害"。
    """
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return "other"
    if pid <= 0 or pid == os.getpid() or not _pid_alive(pid):
        return "other"
    image = _proc_image(pid)
    # 开发态是 python.exe；打包态是 SentinelTask.exe
    if not (image.startswith("python") or image == "sentineltask.exe"):
        return "other"
    cmd = _cmdline(pid)
    if not cmd:
        return "unknown"
    if "sentinel_core.py" in cmd:
        return "core"
    if image == "sentineltask.exe" and "core" in cmd.replace('"', " ").split():
        return "core"
    return "other"


def _spawn_core() -> int | None:
    try:
        p = subprocess.Popen(launch.command("core", "run"),
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             creationflags=CREATE_NO_WINDOW)
        return p.pid
    except Exception:
        return None


def run_once(dry_run: bool = False) -> dict[str, Any]:
    st = sc.load_state()
    cfg = sc.load_config()
    session = st.get("session") or "no-session"
    armed = bool(st.get("armed"))

    hb = sc.read_json(sc.HEARTBEAT_PATH, default={}) or {}
    # 只认**本周期的**心跳：上一周期遗留的心跳不能被当成本周期还活着（否则静默失效）。
    if hb.get("session") != session:
        hb = {}
    beat = sc.parse_iso(hb.get("ts", ""))
    age = int((sc.now() - beat).total_seconds()) if beat else None
    brain_beat = sc.parse_iso(hb.get("brain_ts", ""))
    brain_age = int((sc.now() - brain_beat).total_seconds()) if brain_beat else None

    stale = max(int(cfg.get("watchdog_stale_seconds", 180)),
                int(cfg.get("heartbeat_seconds", 60)) * 2)
    # 大脑单轮可能被 IMAP 拖到 ~110s，阈值要留出余量；
    # 旧版本心跳没有 brain_ts，视为"无此信号"，不做惩罚。
    brain_stale = max(int(cfg.get("watchdog_brain_stale_seconds", 300)), stale)
    max_misses = max(1, int(cfg.get("watchdog_max_misses", 3)))
    start_grace = max(30, int(cfg.get("watchdog_start_grace_seconds", 120)))

    armed_at = sc.parse_iso(st.get("armed_at", ""))
    armed_age = int((sc.now() - armed_at).total_seconds()) if armed_at else None
    # 刚武装、核心还在启动：没有心跳是正常的，此时重启会杀掉正在启动的进程。
    starting = (armed and age is None and armed_age is not None and armed_age < start_grace)

    prog = sc.read_json(progress_path(), default={}) or {}
    if prog.get("session") != session:
        prog = {"session": session, "misses": 0, "locked": False, "last_alert": ""}

    # 睡眠/休眠恢复：整机挂起时核心进程也一起被挂起，旧心跳必然"过期"。
    # 如果两次看门狗运行之间的墙钟间隔远大于计划周期，先认定是"系统刚恢复"，
    # 清零 miss 并只观察一轮——否则会在唤醒后的第一分钟就杀掉一个其实健康的核心。
    last_check = sc.parse_iso(prog.get("last_check", ""))
    check_gap = int((sc.now() - last_check).total_seconds()) if last_check else None
    resumed = check_gap is not None and check_gap > 300
    if resumed:
        prog["misses"] = 0

    hb_ok = age is not None and age <= stale
    brain_ok = brain_age is None or brain_age <= brain_stale
    if not armed or starting or resumed or (hb_ok and brain_ok):
        # 未武装时一律 reset：睡眠恢复的 resume 只在"确实处于武装态"时才有意义。
        action = ("starting" if starting else ("resume" if (resumed and armed) else "reset"))
        prog.update({"requested": False, "misses": 0, "locked": False, "lock_suppressed": False,
                     "last_check": sc.iso(),
                     "heartbeat_age": age, "brain_age": brain_age, "action": action})
        sc.write_json_atomic(progress_path(), prog)
        return {"ok": True, "action": action, "armed": armed,
                "heartbeat_age": age, "brain_age": brain_age, "resumed": resumed}

    misses = int(prog.get("misses", 0)) + 1
    # 已确认不健康（心跳或大脑其一过期），这里不再让 decide 走 reset 分支
    action = decide(True, None, misses, stale, max_misses)
    prog.update({"misses": misses, "last_check": sc.iso(),
                 "heartbeat_age": age, "brain_age": brain_age, "action": action})
    sc.write_json_atomic(progress_path(), prog)
    sc.record_event(session, "watchdog_miss", heartbeat_age=age, brain_age=brain_age,
                    misses=misses, action=action)

    if dry_run:
        sc.record_event(session, "watchdog_dry_run", action=action)
        return {"ok": True, "action": action, "dry_run": True,
                "misses": misses, "heartbeat_age": age, "brain_age": brain_age}

    if action == "observe":
        # 第一次发现过期只观察：给写心跳/系统卡顿留一个周期的余地。
        return {"ok": True, "action": action, "misses": misses,
                "heartbeat_age": age, "brain_age": brain_age,
                "killed": [], "new_pid": None}

    def same_cycle():
        live = sc.load_state()
        return live.get("armed") is True and live.get("session") == session

    def may_lock():
        live = sc.load_state()
        if (not sd.current(live, session, cfg) or live.get("locked")
                or live.get("shutdown_commit") or live.get("shutdown_pending_at")):
            return False
        # A different/recovered core may already have issued a request.
        last = live.get("last_lock") or {}
        sent = sc.parse_iso(last.get("at"))
        if last.get("ok") and sent and 0 <= time.time() - sent.timestamp() < 4:
            return False
        seat = live.get("windows_session")
        if seat is not None and sd.session_status(seat) == "locked":
            return False
        return True

    if not same_cycle():
        return {"ok":True, "action":"cancelled", "locked":False}
    # 无论重启还是锁屏，先把"看起来还活着但心跳停了"的旧进程杀掉，避免双核心。
    # 杀之前必须确认这个 PID 真的是 sentinel_core.py；宁可少杀，绝不误杀。
    killed: list[int] = []
    unverified = False
    for pid in _stale_pids(st, hb):
        kind = _core_state(pid)
        if kind == "core":
            if not same_cycle():
                return {"ok":True, "action":"cancelled", "locked":False}
            if _kill(pid):
                killed.append(pid)
                sc.record_event(session, "watchdog_killed", pid=pid)
        elif kind == "unknown":
            unverified = True
            sc.record_event(session, "watchdog_pid_unverified", pid=pid)

    # 无法确认旧 PID 身份时不起新进程：双核心会抢同一份状态、双臂钩子、重复告警。
    if not same_cycle():
        return {"ok":True, "action":"cancelled", "locked":False}
    new_pid = None if unverified else _spawn_core()

    if action == "lock":
        if not prog.get("requested") and not prog.get("locked") and not prog.get("lock_suppressed"):
            seat = st.get("windows_session")
            if not sd.current(sc.load_state(), session, cfg):
                return {"ok":True, "action":"cancelled", "locked":False}
            already_locked = seat is not None and sd.session_status(seat) == "locked"
            if already_locked:
                # Keep the outage alert even when no new lock request is needed.
                res = {}
            elif may_lock():
                res = lk.do_lock(session, None, cfg, permitted=may_lock)
            else:
                return {"ok":True, "action":"cancelled", "locked":False}
            if res.get("cancelled") or not same_cycle():
                return {"ok":True, "action":"cancelled", "locked":False}
            suppressed = bool(res.get("suppressed"))
            prog["requested"] = bool(res.get("locked"))
            prog["locked"] = already_locked or bool(prog["requested"] and seat is not None and sd.session_status(seat)=="locked")
            prog["lock_suppressed"] = suppressed
            if prog["locked"]:
                # 让重启后的核心知道"我们锁过"，从而能在 5 秒后发现你已经解锁并自动解除；
                # 否则新核心会把解锁后的第一条输入当成入侵，再次锁屏（无限循环）。
                with sd.transaction():
                    cur = sc.load_state()
                    if not sd.current(cur, session, cfg) or sd.session_status(seat) != "locked":
                        return {"ok":True,"action":"cancelled","locked":False}
                    if not cur.get("locked"):
                        cur["locked"] = True
                        cur["last_lock"] = {"at": sc.iso(), "reason": "watchdog_lock",
                                            "suppressed": False, "ok": True}
                        sc.save_state(cur)
            sc.write_json_atomic(progress_path(), prog)
            sc.record_event(session, "watchdog_lock", ok=prog["locked"],
                            suppressed=suppressed, paused=res.get("paused"))
            last_alert = sc.parse_iso(prog.get("last_alert", ""))
            due = (not last_alert) or ((sc.now() - last_alert).total_seconds() > 600)
            if due:
                prog["last_alert"] = sc.iso()
                sc.write_json_atomic(progress_path(), prog)
                try:
                    last = f"距上次报告约 {age} 秒。" if age is not None else "上次报告时间未知。"
                    if suppressed:
                        status = "自动锁屏已关闭，未执行锁屏"
                    elif prog["locked"]:
                        status = "系统已确认锁屏"
                    elif prog["requested"]:
                        status = "已请求锁屏，尚未确认结果"
                    else:
                        status = "锁屏失败，请尽快在本机按 Win + L"
                    notify.notify_custom(
                        "【哨兵·监控中断】" + status,
                        f"连续 {misses} 次未收到监控进程的状态报告。{last}\n{status}。请在本机检查哨兵是否恢复。", cfg)
                except Exception:
                    pass
        # 锁屏后仍尝试把核心拉回来；起不来也不会每分钟重复锁屏/告警
        if new_pid is not None:
            sc.record_event(session, "watchdog_restart", pid=new_pid)
    else:
        sc.record_event(session, "watchdog_restart", pid=new_pid)

    return {"ok": True, "action": action, "misses": misses, "heartbeat_age": age,
            "brain_age": brain_age, "killed": killed, "new_pid": new_pid,
            "unverified_pid": unverified, "locked": bool(prog.get("locked"))}


def main(argv: list[str] | None = None) -> int:
    argv = list(argv or [])
    res = run_once(dry_run=(os.environ.get("SENTINEL_DRY_RUN") == "1" or "--dry-run" in argv))
    if os.environ.get("SENTINEL_DRY_RUN") != "1" and "--dry-run" not in argv:
        notify.retry_undelivered(sc.load_config())
    if res.get("action") not in ("reset", "starting", "resume"):
        try:
            logmod.get_logger("watchdog").warning(
                "action=%s misses=%s heartbeat_age=%s brain_age=%s killed=%s new_pid=%s",
                res.get("action"), res.get("misses"), res.get("heartbeat_age"),
                res.get("brain_age"), res.get("killed"), res.get("new_pid"))
        except Exception:
            pass
    if sys.stdout:   # pythonw 下没有标准流，不能直接写
        sys.stdout.write(json.dumps(res, ensure_ascii=False) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
