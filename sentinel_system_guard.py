#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""系统级哨兵守护（SYSTEM）：登录界面（尚未登录）阶段的失败登录关机兜底。

与用户会话核心的分工（两者**不会同时计数**）：
  * 已有用户登录（含锁屏）→ 本进程完全让位，由用户核心处理；
  * 登录界面（没有任何已登录会话）→ 本进程接管 4625 计数、通知、豁免与关机。

为什么需要它：用户核心是用户会话进程，重启后停在登录界面时根本不会启动，
而"重启后反复输错密码"正是最需要兜底的阶段。

行为：
  1. 只统计 `armed=true` 时、**当前账户**、LogonType 2/7/11 的 4625；
  2. 按已同步的本机策略计数，日常模式缺少有效邮件通道时暂停关机；
  3. 期间收到邮箱数字口令、或有人成功登录 → 立即取消；
  4. 仅在本轮策略、采集、登录状态及模式对应的最终检查全部通过后才提交。

证据与状态写在 ProgramData（SYSTEM 可写），**不写用户目录**，避免文件属主变成 SYSTEM。
正常用户登录后，本进程退出，由用户核心接管。
"""
from __future__ import annotations

import ctypes
import json
import os
import subprocess
import sys
import time
from ctypes import wintypes
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import sentinel_common as sc  # noqa: E402
import sentinel_ack as ack  # noqa: E402
import sentinel_mail_copy as copytext
import sentinel_authorization as auth
import sentinel_shutdown as sd
import sentinel_delivery as delivery
import sentinel_guard_policy as policy
import sentinel_notify as notify  # noqa: E402

DATA_DIR = sc.PROGRAMDATA_DIR
GUARD_STATE = DATA_DIR / "system-guard.json"
GUARD_EVENTS = DATA_DIR / "system-events.jsonl"
FEED_FILE = DATA_DIR / "security-events.jsonl"
COLLECTOR_STATUS = DATA_DIR / "collector-status.json"
BOOT_FILE = DATA_DIR / "boot.json"

CREATE_NO_WINDOW = 0x08000000
INTERACTIVE_LOGON_TYPES = ("2", "7", "11")
LOCK_COMMAND = ("shutdown", "/s", "/t", "0", "/f")

wtsapi32 = ctypes.WinDLL("wtsapi32", use_last_error=True)
WTSUserName = 5


class WTS_SESSION_INFO(ctypes.Structure):
    _fields_ = [("SessionId", wintypes.DWORD),
                ("pWinStationName", wintypes.LPWSTR),
                ("State", ctypes.c_int)]


def _setup_wts() -> None:
    wtsapi32.WTSEnumerateSessionsW.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD,
        ctypes.POINTER(ctypes.POINTER(WTS_SESSION_INFO)),
        ctypes.POINTER(wintypes.DWORD)]
    wtsapi32.WTSEnumerateSessionsW.restype = wintypes.BOOL
    wtsapi32.WTSQuerySessionInformationW.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, ctypes.c_int,
        ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.DWORD)]
    wtsapi32.WTSQuerySessionInformationW.restype = wintypes.BOOL
    wtsapi32.WTSFreeMemory.argtypes = [ctypes.c_void_p]
    wtsapi32.WTSFreeMemory.restype = None


_setup_wts()


# ------------------------------------------------------------------ 基础工具
def boot_marker() -> float:
    """本次开机的近似时刻（GetTickCount64 回退）；仅用于识别"新一次开机"。"""
    try:
        up = ctypes.windll.kernel32.GetTickCount64() / 1000.0
        return time.time() - up
    except Exception:
        return 0.0


def last_boot_marker() -> float:
    """精确的开机时刻（WMI LastBootUpTime，休眠恢复不会变化）；失败回退。"""
    try:
        ps = "(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToFileTimeUtc()"
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive",
                            "-Command", ps],
                           capture_output=True, timeout=25,
                           creationflags=CREATE_NO_WINDOW)
        ft = int(r.stdout.decode("ascii", "ignore").strip())
        if ft > 0:
            return ft / 1e7 - 11644473600.0      # FILETIME(1601) -> Unix 秒
    except Exception:
        pass
    return boot_marker()


def write_boot_marker(marker: float) -> None:
    if marker <= 0:
        return
    try:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        sc.write_json_atomic(BOOT_FILE, {"marker": marker, "at": _now_iso()})
    except Exception:
        pass


def any_user_logged_on() -> bool:
    """是否存在已登录的用户会话。登录界面（Winlogon）所有会话用户名都为空。"""
    pp = ctypes.POINTER(WTS_SESSION_INFO)()
    count = wintypes.DWORD()
    if not wtsapi32.WTSEnumerateSessionsW(None, 0, 1, ctypes.byref(pp),
                                          ctypes.byref(count)):
        return True   # 探测失败按"有人在用"处理，宁可不接管也不误关机
    try:
        for i in range(count.value):
            sid = int(pp[i].SessionId)
            if sid == 0:
                continue        # 服务会话（本进程所在）不代表有人登录
            buf = ctypes.c_void_p()
            n = wintypes.DWORD()
            if wtsapi32.WTSQuerySessionInformationW(
                    None, sid, WTSUserName, ctypes.byref(buf), ctypes.byref(n)):
                try:
                    name = ctypes.wstring_at(buf.value) if buf.value else ""
                finally:
                    wtsapi32.WTSFreeMemory(buf)
                if name.strip() and name.strip().upper() not in (
                        "SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE"):
                    return True
            else:
                return True
    finally:
        wtsapi32.WTSFreeMemory(pp)
    return False


def _now_iso() -> str:
    return sc.iso()


def glog(kind: str, **fields: Any) -> None:
    """证据写 ProgramData（ASCII 键 + UTF-8 JSON），不碰用户 evidence 目录。"""
    try:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        line = json.dumps({"ts": _now_iso(), "kind": kind, **fields},
                          ensure_ascii=False)
        with GUARD_EVENTS.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")
    except Exception:
        pass


def load_guard_state() -> dict[str, Any]:
    data = sc.read_json(GUARD_STATE, default={}) or {}
    return data if isinstance(data, dict) else {}


def save_guard_state(st: dict[str, Any]) -> bool:
    """Only acknowledge a completed write. Retry a failed snapshot next cycle."""
    try:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        sc.write_json_atomic(GUARD_STATE, {**st, "_dirty": False})
    except OSError:
        st["_dirty"] = True
        return False
    st["_dirty"] = False
    return True


def _reset_pending(st: dict[str, Any]) -> None:
    st["pending_at"] = 0.0
    st["reason"] = ""
    st.pop("ticket",None)
    st.pop("exempt_at",None)
    st["scan_ok"] = False
    st["shutdown_attempts"] = 0


def _reset_counts(st: dict[str, Any]) -> None:
    st["failed_ts"] = []
    st["failed_rids"] = []
    st["suppressed_notified"] = False


# ------------------------------------------------------------------ 判定
def target_users(state: dict[str, Any], config: dict[str, Any]) -> set[str]:
    """允许匹配的账户名：武装者账户 + 应答邮箱（微软账户可能以邮箱出现）。"""
    out: set[str] = set()
    raw = [state.get("owner_user") or "", config.get("ack_email_account") or ""]
    for name in raw:
        n = str(name).strip().lower().rsplit("\\", 1)[-1]
        if n:
            out.add(n)
    return out


def resolve_owner(state: dict[str, Any]) -> str:
    """旧状态没有 owner_user 时，尝试从 state.json 的路径推断（C:\\Users\\<name>）。"""
    owner = str(state.get("owner_user") or "").strip()
    if owner:
        return owner
    parts = Path(sc.STATE_PATH).parts
    if "Users" in parts:
        i = parts.index("Users")
        if i + 1 < len(parts):
            return parts[i + 1]
    return ""


def matches_user(target: str, users: set[str]) -> bool:
    tu = (target or "").strip().lower().rsplit("\\", 1)[-1]
    return bool(users) and tu in users


def note_failed(st: dict[str, Any], event: dict[str, Any],
                config: dict[str, Any], nowt: float | None = None) -> int:
    """按 4625 事件计数，返回当前窗口内次数。只做纯判定，不做 IO。"""
    if str(event.get("logon_type") or "") not in INTERACTIVE_LOGON_TYPES:
        return len(st.get("failed_ts") or [])
    if not matches_user(str(event.get("user") or ""),
                        set(st.get("users") or [])):
        return len(st.get("failed_ts") or [])
    nowt = time.time() if nowt is None else nowt
    try:
        window = float(config.get("shutdown_failed_window_seconds", 600) or 600)
    except (TypeError, ValueError):
        window = 600.0
    rid = str(event.get("rid") or "").strip()
    rids = [str(x) for x in (st.get("failed_rids") or [])][-50:]
    if rid:
        if rid in rids:
            return len(st.get("failed_ts") or [])
        rids.append(rid)
    st["failed_rids"] = rids[-50:]
    event_dt = sc.parse_iso(str(event.get("ts") or ""))
    ref = event_dt.timestamp() if event_dt else nowt
    if ref > nowt + 2 or nowt - ref > window:
        return len(st.get("failed_ts") or [])       # 迟到旧事件不计
    ts = [t for t in (st.get("failed_ts") or []) if nowt - float(t) <= window]
    ts.append(ref)
    st["failed_ts"] = ts[-50:]
    return len(ts)


# ------------------------------------------------------------------ feed
import sentinel_feed


def read_feed_lines(cursor=None):
    return sentinel_feed.records(FEED_FILE, cursor if cursor is not None else {})


def consume_feed(st: dict[str, Any], config: dict[str, Any],
                 nowt: float | None = None) -> list[str]:
    """处理本次开机后的新增安全事件；返回动作列表（便于测试）。"""
    nowt = time.time() if nowt is None else nowt
    armed = sc.parse_iso(str(st.get("armed_at") or ""))
    armed_ts = armed.timestamp() if armed else 0.0
    boot_ts = float(st.get("boot_marker") or 0.0)
    last = sc.parse_iso(str(st.get("feed_last") or ""))
    last_ts = last.timestamp() if last else 0.0
    # 基线：不得早于武装时刻、也不得早于本次开机（重启前的旧 4625 不能算）。
    floor = max(armed_ts, boot_ts)
    baseline_ts = max(floor, last_ts)
    seen = set(st.get("feed_seen") or [])
    actions: list[str] = []
    for rec in read_feed_lines(st.setdefault("feed_cursor", {})):
        tdt = sc.parse_iso(str(rec.get("ts") or ""))
        if tdt is None:
            continue
        ts = tdt.timestamp()
        if ts < floor:
            continue
        key = "%s|%s|%s|%s" % (rec.get("ts"), rec.get("id"),
                               rec.get("logon_type"), rec.get("rid"))
        if ts < baseline_ts:
            continue
        if ts == baseline_ts and key in seen:
            continue
        if ts > baseline_ts:
            seen.clear()
        seen.add(key)
        baseline_ts = ts
        st["feed_last"] = str(rec.get("ts") or "")
        eid = str(rec.get("id") or "")
        if eid == "4625":
            if st.get("owner_sid") and not sd.belongs(st,rec):
                continue
            before = len(st.get("failed_ts") or [])
            n = note_failed(st, rec, config, nowt)
            if n > before:
                actions.append("failed_login")
        # A successful interactive logon vetoes pre-login shutdown. It does
        # not authenticate an unlock or disarm the separate desktop core.
        elif ((eid == "4801" and sd.belongs(st,rec)) or
              (eid == "4624" and st.get("owner_sid") and rec.get("sid") == st["owner_sid"]
               and str(rec.get("logon_type")) in INTERACTIVE_LOGON_TYPES)):
            _reset_counts(st)
            actions.append("successful_login")
    st["feed_seen"] = sorted(seen)
    return actions


def send_alert(config: dict[str, Any], count: int, grace: int) -> dict[str, Any]:
    deadline = config.get("_mail_deadline") or time.time() + grace
    subject, body = copytext.pending(f"failed_logons={count}", config, deadline, prelogin=True)
    return notify.send_plain_mail(
        subject, body, config,
        extra_headers=delivery.headers(config.get("_ticket")))


def send_failure_alert(config: dict[str, Any], attempts: int) -> dict[str, Any]:
    """关机命令连续失败：如实告警并停止重试，避免无限重试循环。"""
    subject = "【哨兵·关机失败】登录前保护已停止重试"
    body = f"Windows 登录前，关机命令连续 {attempts} 次未能执行。请在本机检查电脑和系统策略。"
    return notify.send_plain_mail(
        subject, body, config,
        extra_headers={"X-Sentinel-Incident": "SYSTEM-GUARD-FAIL"})


def execute_shutdown() -> dict[str, Any]:
    if os.environ.get("SENTINEL_DRY_RUN") == "1":
        glog("shutdown_dry_run")
        return {"shutdown": False, "dry_run": True}
    try:
        r = subprocess.run(list(LOCK_COMMAND), capture_output=True, timeout=20,
                           creationflags=CREATE_NO_WINDOW)
        if r.returncode == 0:
            glog("shutdown_executed")
        return {"shutdown": r.returncode == 0, "rc": r.returncode,
                "detail": (r.stderr or r.stdout).decode("utf-8", "replace")[:200]}
    except Exception as exc:
        return {"shutdown": False, "error": "%s: %s" % (type(exc).__name__, exc)}


def scan_exempt(config: dict[str, Any], st: dict[str, Any]) -> bool:
    t = st.get("ticket") or {}
    st["scan_ok"] = False
    if not t or not config.get("remote_cancel", True):
        return False
    try:
        res, since, valid, note = ack.scan_mail(dict(config,imap_timeout_seconds=3),[t],
            st.get("since_uid"), st.get("uidvalidity",""))
        st.update(since_uid=since,uidvalidity=valid,scan_ok=sd.complete(note))
        for a in res.get(t["token"],[]):
            if not a.get("source") or a["source"] in t.get("seen",[]):
                continue
            t["seen"] = (t.get("seen",[]) + [a["source"]])[-128:]
            decision=auth.accept(t,a,st.setdefault("remote_failures",{}))
            if decision=="allow":
                t["answer_route"]=auth.response_route(t,a)
                t["parent"]=a.get("parent")
                glog("exempt_email",ref=t["ref"])
                return True
    except Exception:
        glog("mail_scan_error")
        st["scan_ok"] = False
    return False


def tick(st: dict[str, Any], config: dict[str, Any],
         logged_on: bool, nowt: float | None = None,
         logged_on_fn: Any = None) -> str:
    """推进待关机窗口；返回动作："" / cancelled_* / shutdown。"""
    nowt = time.time() if nowt is None else nowt
    pending = float(st.get("pending_at") or 0.0)
    if not pending:
        return ""
    if logged_on:
        _reset_pending(st)
        _reset_counts(st)
        glog("cancelled", reason="user_logged_in")
        return "cancelled_login"
    if not st.get("armed"):
        _reset_pending(st)
        glog("cancelled", reason="disarmed")
        return "cancelled_disarmed"
    ticket = st.get("ticket") or {}
    if not ticket or ticket.get("session") != st.get("session") or st.get("commit"):
        _reset_pending(st)
        return "cancelled_stale"
    if nowt < pending and nowt - st.get("mail_poll_at",0) < 3:
        return ""
    st["mail_poll_at"] = nowt
    if scan_exempt(config,st):
        _reset_pending(st)
        glog("cancelled",reason="email_code",ref=ticket["ref"])
        if save_guard_state(st) and os.environ.get("SENTINEL_DRY_RUN") != "1":
            delivery.send(*copytext.cancelled(ticket["ref"], deadline=ticket["deadline"],cfg=config,prelogin=True),
                          routes=ticket.get("answer_route",ticket["routes"]),parent=ticket.get("parent"))
        return "cancelled_email"
    if nowt < pending:
        return ""
    try:
        logged = logged_on_fn is None or logged_on_fn()
    except Exception:
        logged = True
    if logged:
        _reset_pending(st)
        _reset_counts(st)
        return "cancelled_login"
    current, latest = policy.inputs()
    if (not sd.current(current, st.get("session"), latest)
        or not latest.get("shutdown_enabled") or time.time() - pending > 12
        or time.time() < pending or not sd.mail_ready(ticket,latest,st.get("scan_ok"),st.get("remote_failures"))
        or not st.get("owner_sid") or not collector_ready()):
        _reset_pending(st)
        glog("paused",ref=ticket["ref"])
        return "paused"
    st["commit"] = ticket["nonce"]
    st["pending_at"] = 0
    # The marker only belongs to this request. A login or expiry while the
    # file was being written must not leave the next round blocked.
    ready = False
    try:
        if save_guard_state(st):
            current, latest = policy.inputs()
            ready = (sd.current(current, st["session"], latest)
                     and latest.get("shutdown_enabled") is True
                     and 0 <= time.time() - pending <= 12
                     and sd.mail_ready(ticket, latest, st.get("scan_ok"), st.get("remote_failures"))
                     and collector_ready() and not logged_on_fn()
                     and not sd.expired(current, latest))
    except Exception:
        ready = False
    if not ready:
        st.pop("commit", None)
        _reset_pending(st)
        save_guard_state(st)
        glog("paused", ref=ticket["ref"])
        return "paused"
    res = execute_shutdown()
    glog("shutdown_result",attempt=1,**res)
    _reset_pending(st)
    st["done"] = True
    if res.get("shutdown") or res.get("dry_run"):
        return "shutdown"
    if not config.get("_guard_local_only"):
        send_failure_alert(config,1)
    return "shutdown_failed"


def collector_ready():
    doc = sc.read_json(COLLECTOR_STATUS,{}) or {}
    ts = sc.parse_iso(doc.get("ts"))
    return bool(ts and 0 <= time.time()-ts.timestamp() <= 30 and
                not any(doc.get(k) for k in ("error","paused","truncated")))


def step(st: dict[str, Any], state: dict[str, Any],
         config: dict[str, Any], logged_on: bool,
         nowt: float | None = None, logged_on_fn: Any = None) -> list[str]:
    """一次循环的纯编排（IO 由调用方/被调函数完成），返回动作列表。"""
    nowt = time.time() if nowt is None else nowt
    actions: list[str] = []
    if st.get("session") != state.get("session"):
        _reset_pending(st)
        _reset_counts(st)
        st.pop("commit",None)
        st["done"] = False
    for key in ("owner_sid","owner_user","owner_domain","windows_session"):
        st[key] = state.get(key)
    st["armed"] = bool(state.get("armed")) and not sd.expired(state, config, nowt)
    st["armed_at"] = str(state.get("armed_at") or "")
    st["session"] = str(state.get("session") or "")
    st["users"] = sorted(target_users(state, config))
    if not st["users"]:
        owner = resolve_owner(state)
        if owner:
            st["users"] = [owner.lower()]
    if not st.get("armed"):
        _reset_pending(st)
        _reset_counts(st)
        return actions
    if logged_on:
        if st.get("pending_at"):
            _reset_pending(st)
            _reset_counts(st)
            glog("cancelled", reason="user_logged_in")
            actions.append("cancelled_login")
        # 已登录：用户核心接管；本次开机内的历史失败不再计数。
        _reset_counts(st)
        st["done"] = False
        return actions
    try:
        actions.extend(consume_feed(st, config, nowt))
        st.pop("feed_error", None)
    except OSError as exc:
        problem = type(exc).__name__
        if st.get("feed_error") != problem:
            glog("feed_error", error=problem)
        st["feed_error"] = problem
    if st.get("feed_error") or (st.get("pending_at") and not config.get("shutdown_enabled")):
        _reset_pending(st)
        _reset_counts(st)
        return actions
    if "successful_login" in actions:
        _reset_pending(st)
        st["done"] = False
    if not st.get("pending_at") and not st.get("done"):
        try:
            limit = int(config.get("shutdown_after_failed_logons", 4) or 4)
        except (TypeError, ValueError):
            limit = 4
        try:
            grace = int(config.get("shutdown_grace_seconds", 90) or 90)
        except (TypeError, ValueError):
            grace = 90
        if limit > 0 and len(st.get("failed_ts") or []) >= limit:
            if not config.get("shutdown_enabled", False):
                if not st.get("suppressed_notified"):
                    st["suppressed_notified"] = True
                    glog("shutdown_suppressed",
                         count=len(st.get("failed_ts") or []))
                return actions
            # Deliver first. The first scan can only accept this new request.
            st["since_uid"] = None
            st["uidvalidity"] = ""
            grace = max(30,min(600,grace))
            st["pending_at"] = nowt + grace
            st["ticket"] = auth.ticket("B",st["session"],st["pending_at"])
            st["ticket"].update(direct_only=True,min_reply_window=min(30,grace/2))
            st["shutdown_attempts"] = 0
            st["mail_poll_at"] = 0.0
            st["reason"] = "failed_logons=%d" % len(st.get("failed_ts") or [])
            glog("pending", reason=st["reason"], grace=grace,
                 users=st["users"])
            count = len(st["failed_ts"])
            st["failed_ts"] = []
            if not save_guard_state(st):
                _reset_pending(st)
                return actions
            res = ({"status":"local_only"} if config.get("_guard_local_only") else
                   send_alert({**config, "_mail_deadline":st["pending_at"], "_ticket":st["ticket"]},count,grace))
            auth.posted(st["ticket"],res or {})
            glog("alert_mail",status=(res or {}).get("status"))
            actions.append("pending")
    act = tick(st, config, logged_on, nowt, logged_on_fn=logged_on_fn)
    if act:
        actions.append(act)
    return actions


# ------------------------------------------------------------------ 主循环
def run_loop(interval: float = 2.0) -> int:
    global GUARD_STATE
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    folder = policy.root()
    if (getattr(sys,"frozen",False) and not os.getenv("SENTINEL_DRY_RUN")
            and folder.resolve()==folder and (folder/"policy.json").is_file()):
        GUARD_STATE = folder/"guard-state.json"
    st = load_guard_state()
    computed = last_boot_marker()
    boot_doc = sc.read_json(BOOT_FILE, default={}) or {}
    old = float(st.get("boot_marker") or 0.0)
    file_marker = float(boot_doc.get("marker") or 0.0)
    marker = computed
    for cand in (file_marker, old):
        if cand > 0 and abs(computed - cand) <= 120:
            marker = cand            # 同一次开机内的守护重启：沿用原标记
            break
    new_boot = (not old) or abs(marker - old) > 120
    if new_boot:
        # 新一次开机：清空上一次开机的计数/待关机（武装状态仍以 state.json 为准）。
        _reset_counts(st)
        _reset_pending(st)
        st.pop("commit",None)
        st["done"] = False
        st["feed_last"] = ""
        st["feed_seen"] = []
        st.pop("feed_cursor", None)
    st["boot_marker"] = marker
    save_guard_state(st)
    write_boot_marker(marker)
    retry_reported = False
    glog("guard_start", pid=os.getpid(), boot_marker=marker, new_boot=new_boot, policy=policy.readiness())
    while True:
        try:
            state, config = policy.inputs()
            logged = any_user_logged_on()
            before = {k: v for k, v in st.items() if k != "_dirty"}
            before = json.dumps(before, sort_keys=True)
            step(st, state, config, logged,
                 logged_on_fn=any_user_logged_on)
            after = json.dumps({k: v for k, v in st.items() if k != "_dirty"}, sort_keys=True)
            if before != after or st.get("_dirty"):
                if not save_guard_state(st) and not retry_reported:
                    retry_reported = True
                    glog("guard_save_failed", error="state write pending")
                elif not st.get("_dirty"):
                    retry_reported = False
            # 已有人登录：核心已接管，登录界面兜底无事可做。守护退场，避免常驻空转；
            # 注销/切回登录界面时由任务的 ConsoleDisconnect 触发器重新拉起。
            if logged and not st.get("pending_at"):
                glog("guard_exit", reason="user_logged_in")
                return 0
        except Exception as exc:
            glog("guard_error", error="%s: %s" % (type(exc).__name__, exc))
        time.sleep(max(1.0, interval))


def status() -> dict[str, Any]:
    state = sc.load_state()
    st = load_guard_state()
    return {
        "armed": bool(state.get("armed")),
        "owner_user": state.get("owner_user") or resolve_owner(state),
        "logged_on": any_user_logged_on(),
        "failed": len(st.get("failed_ts") or []),
        "pending_in": round(float(st.get("pending_at") or 0) - time.time(), 1)
        if st.get("pending_at") else None,
        "done": bool(st.get("done")),
        "boot_marker": st.get("boot_marker"),
        "guard_pid": os.getpid(),
    }


def main(argv: list[str] | None = None) -> int:
    argv = list(argv or [])
    if "--status" in argv or "--once" in argv:
        out = status()
        if "--once" in argv:
            state, cfg = policy.inputs()
            st = load_guard_state()
            st["boot_marker"] = float(st.get("boot_marker") or boot_marker())
            out["actions"] = step(st, state, cfg, any_user_logged_on())
            save_guard_state(st)
        if sys.stdout:
            sys.stdout.write(json.dumps(out, ensure_ascii=False, indent=2) + "\n")
        return 0
    return run_loop()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
