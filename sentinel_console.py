#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""哨兵桌面控制台：启用 / 解除 / 状态 / 事件处理 / 配置。

设计原则：
- **不重造 owner**：武装、解除、链路自检都走 `sentinel_cli.py` 子进程；
  本机裁决写 `answers/local-*.json`，与应答器走同一条通道，**"允许"仍必须先过 Windows 凭据**。
- **界面线程不阻塞**：武装要探测 IMAP，自检要发信，全部放后台线程，结果回主线程。
- **武装期禁止改配置**：改 `sentinel_config.json` 会改变配置哈希，哨兵核心会判 R6（哨兵失效）。
  白名单在 `whitelist.json`，不在哈希内，可随时改。
- 所有读取路径都来自 `sentinel_common`，因此测试可重定向到临时目录。
"""
from __future__ import annotations
from dataclasses import dataclass, field
from difflib import SequenceMatcher
import json
import hashlib
import os
import queue
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import tkinter as tk
from tkinter import messagebox, simpledialog, ttk, font as tkfont

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import sentinel_authorization as auth
import sentinel_common as sc  # noqa: E402
import sentinel_device_inventory as inventory
import sentinel_beep as beepmod  # noqa: E402
import sentinel_launch as launch  # noqa: E402
import sentinel_logging as logmod  # noqa: E402
import sentinel_paths as paths
import sentinel_onboarding as onboarding
from sentinel_history import HistoryReader
from sentinel_presentation import DeviceNames, device_kind, present_event, session_label, connection_label, scrub


class _MailModule:
    """Defer the mail/SSL imports to the first status read or setup operation."""
    def __getattr__(self, name):
        import sentinel_mail
        return getattr(sentinel_mail, name)


mail = _MailModule()


def verify_windows_credential(username, password):
    from sentinel_responder import verify_windows_credential as verify
    return verify(username, password)

CREATE_NO_WINDOW = 0x08000000


def mark_console_action() -> None:
    """标记“用户刚在控制台里点了按钮”。

    核心只在前台 PID 就是控制台、且这个标记新鲜（60s）时才豁免输入。
    这样：日常在控制台窗口里乱点乱动仍会触发 R1；而点“解除/裁决”后
    紧接着输入的 Windows 密码不会被当成入侵。
    """
    try:
        sc.write_json_atomic(sc.SENTINEL_DIR / "console-action.json",
                             {"ts": sc.iso(), "pid": os.getpid()})
    except Exception:
        pass

# 心跳 60s；超过 2.5 个周期没有心跳就认为核心停摆（进程在但判定不转也算）
HEARTBEAT_STALE_SECONDS = 150


# ================================================================== 无界面逻辑（可单测）
def _run_cli(args: list[str], timeout: int = 240) -> dict[str, Any]:
    """跑 sentinel_cli 并解析其 JSON 输出（开发态走脚本，打包态走 Sentinel.exe）。"""
    try:
        r = subprocess.run(launch.command("cli", *args),
                           capture_output=True, timeout=timeout,
                           creationflags=CREATE_NO_WINDOW)
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "timeout", "detail": "%ds 未返回" % timeout}
    except Exception as exc:
        return {"ok": False, "error": type(exc).__name__, "detail": str(exc)}
    out = r.stdout.decode("utf-8", "replace").strip()
    try:
        data = json.loads(out)
        if isinstance(data, dict):
            return data
    except Exception:
        pass
    err = r.stderr.decode("utf-8", "replace").strip() or out
    return {"ok": False, "error": "cli_failed", "detail": err[:400], "code": r.returncode}


def collector_health(armed, armed_at, nowt, report):
    if not armed:
        return "待启用", "idle"
    stamp = sc.parse_iso(report.get("ts")) if isinstance(report,dict) else None
    age = (nowt - stamp).total_seconds() if stamp else None
    if not stamp or (armed_at and stamp < armed_at):
        if armed_at and 0 <= (nowt - armed_at).total_seconds() < 60:
            return "等待本次采集", "idle"
        return "本次尚无采集记录", "warn"
    if age < -5 or age > 180:
        return "状态已过期，请检查采集任务", "warn"
    if report.get("error"):
        return "采集失败，请查看活动记录", "bad"
    if report.get("truncated"):
        return "正在补读积压记录", "warn"
    return "最近更新 " + stamp.astimezone(nowt.tzinfo).strftime("%H:%M:%S"), "ok"


def snapshot() -> dict[str, Any]:
    """汇总一次界面所需的全部只读状态。"""
    st = sc.checked_document(sc.STATE_PATH, state=True)
    try:
        # 口令以 DPAPI 密文保存，必须解码后再判断是否可用，否则会把正常口令误报成读取失败。
        cfg = auth.decode({**sc.DEFAULT_CONFIG, **sc.checked_document(sc.CONFIG_PATH)})
        config_problem = False
    except (ValueError, OSError, RecursionError):
        cfg = dict(sc.DEFAULT_CONFIG)
        config_problem = True
    hb = sc.read_json(sc.HEARTBEAT_PATH, default={}) or {}
    nowt = sc.now()

    armed = bool(st.get("armed"))
    session = st.get("session") or ""
    armed_at = sc.parse_iso(st.get("armed_at", ""))
    expire_at = sc.parse_iso(st.get("expire_at", ""))
    elapsed = int((nowt - armed_at).total_seconds()) if armed_at else None
    expire_left = int((expire_at - nowt).total_seconds()) if expire_at else None

    hb_at = sc.parse_iso(hb.get("ts", ""))
    hb_age = int((nowt - hb_at).total_seconds()) if hb_at else None
    brain_at = sc.parse_iso(hb.get("brain_ts", ""))
    brain_age = int((nowt - brain_at).total_seconds()) if brain_at else None
    try:
        expected_pid = int(st.get("core_pid") or 0)
        heartbeat_pid = int(hb.get("pid") or 0)
    except (TypeError, ValueError):
        expected_pid = heartbeat_pid = 0
    heartbeat_current = bool(
        session and hb.get("session") == session and hb.get("armed") is True
        and expected_pid > 0 and heartbeat_pid == expected_pid
    )
    try:
        brain_stale_seconds = max(
            HEARTBEAT_STALE_SECONDS,
            int(cfg.get("watchdog_brain_stale_seconds", 300) or 300),
        )
    except (TypeError, ValueError):
        brain_stale_seconds = 300
    core_alive = bool(
        armed and heartbeat_current
        and hb_age is not None and 0 <= hb_age <= HEARTBEAT_STALE_SECONDS
        and brain_age is not None and 0 <= brain_age <= brain_stale_seconds
    )
    # 刚武装时旧会话的心跳不能算当前核心；首次心跳到达前保留短暂启动态。
    core_starting = bool(
        armed and not hb.get("ts") and elapsed is not None and 0 <= elapsed < 30
    )

    incidents: list[dict[str, Any]] = []
    if session:
        data = sc.read_json(sc.incidents_path(session), default={}) or {}
        t2 = int(cfg.get("T2_seconds", 600))
        for inc in (data.get("incidents") or {}).values():
            state = inc.get("state")
            if (state not in ("OPEN", "ESCALATED", "LOCKED")
                    or inc.get("decision") in ("allowed","denied","unconfirmed")
                    or (state=="LOCKED" and inc.get("lock_reason")!="lock_on_alarm")):
                continue
            created = sc.parse_iso(inc.get("created_at", "")) or nowt
            left = t2 - int((nowt - created).total_seconds())
            deadline = (inc.get("ticket") or {}).get("deadline")
            if isinstance(deadline, (float, int)):
                left = int(deadline-nowt.timestamp())
            elif state == "LOCKED":
                left = 600-int((nowt-created).total_seconds())
            incidents.append({
                "token": inc.get("token", ""),
                "incident_id": inc.get("incident_id", ""),
                "rule": inc.get("rule_id", ""),
                "severity": inc.get("severity", ""),
                "summary": inc.get("summary", ""),
                "state": state,
                "lock_reason": inc.get("lock_reason", ""),
                "seconds_left": max(0, left),
                "created_at": inc.get("created_at", ""),
            })
    incidents.sort(key=lambda i: (0 if i["state"] in ("OPEN", "ESCALATED") else 1,
                                  i["seconds_left"]))

    # 独立看门狗最后一次运行的痕迹（每分钟一次；未注册/未运行则 age=None）
    wd = sc.read_json(sc.SENTINEL_DIR / "watchdog.json", default={}) or {}
    wd_at = sc.parse_iso(wd.get("last_check", ""))
    wd_age = int((nowt - wd_at).total_seconds()) if wd_at else None

    ll = st.get("last_lock") or {}
    ll_at = sc.parse_iso(ll.get("at", ""))
    last_lock = ({**ll, "age": int((nowt - ll_at).total_seconds())} if ll_at else {})

    setup = sc.read_json(sc.SENTINEL_DIR / "setup.json", default={}) or {}
    return {
        "local_key_confirmed": bool(sc.parse_local_key(cfg.get("local_disarm_key", "") or sc.DEFAULT_CONFIG["local_disarm_key"])),
        "config_problem": config_problem,
        "collector": collector_health(armed, armed_at, nowt,
            sc.read_json(sc.PROGRAMDATA_DIR / "collector-status.json") if armed else None),
        "feed_invalid": (st.get("feed_cursor") or {}).get("invalid", 0),
        "checked_at": nowt.strftime("%H:%M:%S"),
        "local_only": bool(isinstance(setup, dict) and setup.get("completed")
                           and setup.get("mail_skipped") and not mail.config_path().exists()),
        "setup_confirmed": bool((isinstance(setup, dict) and setup.get("completed")) or session),
        "alarm_beep_enabled": bool(cfg.get("alarm_beep_enabled", False)),
        "capture_on_alarm": bool(cfg.get("capture_on_alarm", False)),
        "capture_webcam": bool(cfg.get("capture_webcam", False)),
        "armed": armed,
        "locked": bool(st.get("locked")),
        "session": session,
        "armed_at": st.get("armed_at"),
        "disarmed_at": st.get("disarmed_at"),
        "disarm_reason": st.get("disarm_reason", ""),
        "immediate_arm": bool(armed and st.get("immediate_arm")),
        "grace_seconds": 0 if armed and st.get("immediate_arm") else int(cfg.get("grace_seconds", 30)),
        "blackout_on_arm": bool(cfg.get("blackout_on_arm", False)),
        "blackout": __import__('sentinel_blackout').status(session),
        "T2_seconds": int(cfg.get("T2_seconds", 600)),
        "elapsed": elapsed,
        "expire_left": expire_left,
        "core_alive": core_alive,
        "core_starting": core_starting,
        "heartbeat_age": hb_age,
        "brain_age": brain_age,
        "brain_stale_seconds": brain_stale_seconds,
        "heartbeat_session_current": bool(session and hb.get("session") == session),
        "heartbeat_pid_matches": bool(expected_pid > 0 and heartbeat_pid == expected_pid),
        "heartbeat_pid": hb.get("pid"),
        "core_pid": st.get("core_pid"),
        "watchdog_age": wd_age,
        "watchdog_current": bool(session and wd.get("session") == session),
        "watchdog_action": wd.get("action"),
        "channels": st.get("channel_health") or {},
        "incidents": incidents,
        "lock_enabled": bool(cfg.get("lock_enabled", True)),
        "lock_on_alarm": bool(cfg.get("lock_on_alarm", False)),
        "shutdown_enabled": bool(cfg.get("shutdown_enabled", False)),
        "shutdown_after_failed_logons": int(cfg.get("shutdown_after_failed_logons", 4) or 4),
        "shutdown_grace_seconds": int(cfg.get("shutdown_grace_seconds", 30) or 30),
        "reply_code_default": cfg.get("reply_code")==sc.FACTORY_REPLY_CODE,
        # 保存过口令却解不出来：与"尚未设置"不同，这是需要处理的配置故障。
        "reply_code_broken": bool(cfg.get("reply_protected")) and not auth.usable(cfg.get("reply_code")),
        "reply_unavailable": not auth.usable(cfg.get("reply_code")),
        "remote_health": st.get("remote_health",{}),
        "remote_confirm": cfg.get("remote_confirm",True),
        "remote_cancel": cfg.get("remote_cancel",True),
        "shutdown_strict": cfg.get("shutdown_strict",False),
        "shutdown_outcome": st.get("shutdown_outcome",{}),
        "pending_until": st.get("shutdown_pending_at",0),
        "last_lock": last_lock,
        "dry_run": os.environ.get("SENTINEL_DRY_RUN") == "1",
    }


def reply_code_unchanged(code: str) -> bool:
    return str(sc.load_config().get("reply_code", "")) == (code or "").strip()


def trust_connected_device(device: dict[str, Any]) -> dict[str, Any]:
    paths = list(dict.fromkeys(device.get("interfaces") or []))
    if not paths or any(not p.startswith("\\\\?\\") for p in paths):
        return {"ok": False, "error": "没有可豁免的设备接口，请刷新后重试。"}
    wl = sc.read_json(sc.WHITELIST_PATH, default={}) or {}
    devices = list(wl.get("devices") or [])
    for path in paths:
        if path.lower() not in [v.lower() for v in devices]:
            devices.append(path)
    groups = dict(wl.get("device_groups") or {})
    previous = groups.get(device['id'], {})
    groups[device['id']] = {**previous, "name": previous.get('name') or device['name'], "interfaces": paths,
                            "kind": device.get('kind', ''), "detected_kind": device.get('kind', ''),
                            "detected_functions": device.get('detected_functions', []),
                            "classification_basis": device.get('classification_basis', ''),
                            "connection": device.get('connection', '')}
    wl.update(devices=devices, device_groups=groups)
    sc.write_json_atomic(sc.WHITELIST_PATH, wl)
    return {"ok": True, "interfaces": len(paths)}


def untrust_device_paths(paths: list[str]) -> None:
    wl = sc.read_json(sc.WHITELIST_PATH, default={}) or {}
    remove = {p.lower() for p in paths}
    wl['devices'] = [p for p in wl.get('devices', []) if p.lower() not in remove]
    groups = dict(wl.get('device_groups') or {})
    wl['device_groups'] = {key: value for key, value in groups.items()
                           if any(p in wl['devices'] for p in value.get('interfaces', []))}
    sc.write_json_atomic(sc.WHITELIST_PATH, wl)


def set_reply_code(code: str, verified: bool = False) -> dict[str, Any]:
    """改数字口令。武装期间必须由调用方先完成 Windows 凭据校验（verified=True）。

    武装期修改时同步更新 state.config_hash，让核心把这次变更视为"已授权"，
    而不是外部篡改触发 R6。
    """
    code = (code or "").strip()
    if not code.isdigit() or not (4 <= len(code) <= 8):
        return {"ok": False, "error": "口令必须是 4-8 位数字"}
    if reply_code_unchanged(code):
        return {"ok": True, "changed": False}
    st = sc.load_state()
    if st.get("armed") and not verified:
        return {"ok": False, "error": "武装期间修改口令需要先验证 Windows 密码"}
    raw = sc.read_json(sc.CONFIG_PATH, default={}) or {}
    if not isinstance(raw, dict):
        raw = {}
    if not auth.usable(code):
        return {"ok":False, "error":"请使用 4–8 位半角数字。"}
    try:
        auth.store_pin(raw, code)
    except Exception:
        return {"ok":False,"error":"Windows 未能保护口令，未保存。"}
    sc.write_json_atomic(sc.CONFIG_PATH, raw)
    if st.get("armed"):
        st["config_hash"] = sc.config_hash()
        sc.save_state(st)
    return {"ok": True}


def set_local_key(spec: str, verified: bool = False, setup: bool = False) -> dict[str, Any]:
    """设置本机静默撤防单键。

    武装期一律拒绝：设置页要捕获一次真实按键，钩子会把那次按键当入侵。
    设置页改键必须 verified=True；首次向导 setup=True 时豁免凭据但仍需未武装。
    """
    key = sc.parse_local_key(spec)
    if not key:
        return {"ok": False,
                "error": "不支持该键：请用 Delete、F1–F24、字母/数字、方向键等非修饰键"}
    st = sc.load_state()
    if st.get("armed"):
        return {"ok": False, "error": "请先解除哨兵保护，再修改本机口令键"}
    if not setup and not verified:
        return {"ok": False, "error": "修改本机口令键需要先验证 Windows 密码"}
    current = sc.parse_local_key(sc.load_config().get("local_disarm_key", ""))
    if current and current["vk"] == key["vk"]:
        return {"ok": True, "changed": False, "name": key["name"]}
    raw = sc.read_json(sc.CONFIG_PATH, default={}) or {}
    if not isinstance(raw, dict):
        raw = {}
    raw["local_disarm_key"] = key["name"]
    sc.write_json_atomic(sc.CONFIG_PATH, raw)
    return {"ok": True, "name": key["name"]}


def set_lock_enabled(enabled: bool) -> dict[str, Any]:
    """演练开关：关闭后只开单/告警/弹应答窗，绝不真正锁屏。武装期拒绝（会触发 R6）。"""
    if sc.load_state().get("armed"):
        return {"ok": False, "error": "请先解除保护再修改设置。"}
    raw = sc.read_json(sc.CONFIG_PATH, default={}) or {}
    if not isinstance(raw, dict):
        raw = {}
    raw["lock_enabled"] = bool(enabled)
    sc.write_json_atomic(sc.CONFIG_PATH, raw)
    return {"ok": True, "lock_enabled": bool(enabled)}


def set_blackout_enabled(enabled: bool) -> dict[str, Any]:
    if sc.load_state().get('armed'):
        return {'ok': False, 'error': '请先解除保护，再修改黑屏伪装设置'}
    raw = sc.read_json(sc.CONFIG_PATH, default={}) or {}
    if not isinstance(raw, dict):
        return {'ok': False, 'error': '配置格式异常，未保存'}
    raw['blackout_on_arm'] = bool(enabled)
    sc.write_json_atomic(sc.CONFIG_PATH, raw)
    return {'ok': True, 'blackout_on_arm': bool(enabled)}


def set_shutdown_enabled(enabled: bool) -> dict[str, Any]:
    """关机兜底开关：关闭后只告警、不执行关机。武装期拒绝（会触发 R6）。"""
    if sc.load_state().get("armed"):
        return {"ok": False, "error": "请先解除保护再修改设置。"}
    raw = sc.read_json(sc.CONFIG_PATH, default={}) or {}
    if not isinstance(raw, dict):
        raw = {}
    raw["shutdown_enabled"] = bool(enabled)
    sc.write_json_atomic(sc.CONFIG_PATH, raw)
    return {"ok": True, "shutdown_enabled": bool(enabled)}


def set_beep_enabled(enabled):
    try:
        if sc.checked_document(sc.STATE_PATH, state=True).get("armed"):
            return {"ok":False,"error":"请先解除保护。"}
        raw = sc.checked_document(sc.CONFIG_PATH)
        raw["alarm_beep_enabled"] = bool(enabled)
        sc.write_json_atomic(sc.CONFIG_PATH,raw)
        return {"ok":True}
    except (OSError,ValueError):
        return {"ok":False,"error":"无法保存鸣笛设置，请检查配置文件。"}


def set_beep_device(name: str) -> dict[str, Any]:
    """保存蜂鸣输出设备（按设备名）。武装期也允许：同步 config_hash，避免误报 R6。"""
    name = (name or "").strip()
    raw = sc.read_json(sc.CONFIG_PATH, default={}) or {}
    if not isinstance(raw, dict):
        raw = {}
    raw["alarm_beep_device"] = name
    sc.write_json_atomic(sc.CONFIG_PATH, raw)
    st = sc.load_state()
    if st.get("armed"):
        st["config_hash"] = sc.config_hash()
        sc.save_state(st)
    return {"ok": True, "device": name}


def set_beep_volume(volume: int) -> dict[str, Any]:
    """保存蜂鸣音量百分比（5-100）。武装期也允许：同步 config_hash，避免误报 R6。"""
    try:
        vol = int(volume)
    except (TypeError, ValueError):
        return {"ok": False, "error": "音量必须是数字"}
    vol = max(5, min(100, vol))
    raw = sc.read_json(sc.CONFIG_PATH, default={}) or {}
    if not isinstance(raw, dict):
        raw = {}
    raw["alarm_beep_volume"] = vol
    sc.write_json_atomic(sc.CONFIG_PATH, raw)
    st = sc.load_state()
    if st.get("armed"):
        st["config_hash"] = sc.config_hash()
        sc.save_state(st)
    return {"ok": True, "volume": vol}


def mail_summary() -> dict[str, Any]:
    """邮箱完成度（不含任何凭据），供 UI 直接显示。"""
    try:
        return mail.status()
    except Exception as exc:
        return {"ok": False, "detail": "%s: %s" % (type(exc).__name__, exc)}


def _email_ok(value):
    from email.headerregistry import Address
    value = str(value or "").strip()
    if value.count("@") != 1 or any(c.isspace() or ord(c) < 32 for c in value):
        return False
    try:
        address = Address(addr_spec=value)
        labels = address.domain.encode("idna").decode("ascii").split(".")
        return bool(address.username and all(part and not part.startswith("-")
                    and not part.endswith("-") and part.replace("-", "").isalnum()
                    for part in labels))
    except Exception:
        return False


def save_mail_settings(patch: dict[str, Any], auth_code: str = "",
                       imap_auth_code: str = "") -> dict[str, Any]:
    """保存邮箱设置；首次配置必须同时给出授权码（DPAPI 加密，不落明文）。"""
    clean = dict(patch or {})
    for key in ("smtp_encryption", "imap_encryption"):
        if key in clean:
            try:
                clean[key] = mail.normalize_encryption(clean[key])
            except ValueError:
                return {"ok":False,"error":key[:4].upper() + " 加密方式无效，请重新选择 SSL/TLS 或 STARTTLS。"}
    for key in ("smtp_port", "imap_port"):
        try:
            port = int(str(clean.get(key) or 0))
        except (TypeError, ValueError):
            return {"ok": False, "error": "SMTP/IMAP 端口必须是数字"}
        if not 1 <= port <= 65535:
            return {"ok": False, "error": "端口必须在 1-65535 之间"}
        clean[key] = port
    recipient = str(clean.get("recipient") or "").strip()
    if recipient and not _email_ok(recipient):
        return {"ok": False, "error": "告警收件人必须是邮箱地址"}
    for key, label in (("account", "发件账号"), ("ack_account", "应答账号")):
        value = str(clean.get(key) or "").strip()
        if value and not _email_ok(value):
            return {"ok": False, "error": label + "需要填写完整的邮箱地址"}
    allowed = clean.get("ack_allowed_from") or []
    if not isinstance(allowed, (list, tuple)) or any(not _email_ok(a) for a in allowed):
        return {"ok": False, "error": "请检查应答白名单中的邮箱地址"}
    clean["ack_allowed_from"] = list(dict.fromkeys(str(a).strip() for a in allowed))
    if not (auth_code or "").strip() and not mail.has_secret():
        return {"ok": False, "error": "首次配置请填写邮箱授权码"}
    if clean.get('enabled', True):
        for key, label in [('account', '发件账号'), ('smtp_host', 'SMTP 服务器'),
                           ('recipient', '告警收件人'), ('imap_host', 'IMAP 服务器')]:
            if not str(clean.get(key) or '').strip():
                return {'ok': False, 'error': '启用前请填写' + label}
    try:
        before = mail.profile_snapshot()
        mail.save_mail_config(clean)
        after = mail.profile_snapshot()
    except (OSError, ValueError, TypeError):
        return {"ok": False, "error": "邮箱配置无法写入，请检查文件后重试。"}
    if (auth_code or "").strip() or (imap_auth_code or "").strip():
        try:
            previous = mail.load_secret()
            res = mail.set_secret((auth_code or '').strip() or previous.get('auth_code', ''),
                                  (imap_auth_code or '').strip() or previous.get('imap_auth_code', ''))
        except (OSError, ValueError, RuntimeError):
            res = {"ok": False, "error": "保存授权信息失败"}
        if not res.get("ok"):
            try:
                restored = mail.restore_profile_if_current(before, after)
            except (OSError, ValueError):
                restored = False
            if not restored:
                return {"ok": False, "error": "保存失败，配置可能已变化。请重新打开并核对当前设置。"}
            return res
    return {"ok": True, "status": mail.status()}



def submit_answer(token: str, verdict: str, credential_ok: bool = False,
                  session: str = "") -> dict[str, Any]:
    """写本机裁决文件，由哨兵核心下一轮结算。

    `allow` 必须显式 `credential_ok=True`（fail-closed，与回环口一致）；
    `deny` 不需要凭据——它是 fail-safe 方向。
    """
    token = (token or "").strip()
    if verdict not in ("allow", "deny"):
        return {"ok": False, "error": "verdict 必须是 allow/deny"}
    if not token:
        return {"ok": False, "error": "缺少事件编号"}
    st = sc.load_state()
    session = session or st.get("session") or ""
    if not session:
        return {"ok": False, "error": "当前没有哨兵会话"}
    if verdict == "allow" and credential_ok is not True:
        return {"ok": False, "error": "允许必须先通过 Windows 凭据校验"}
    d = sc.answers_dir(session)
    p = d / ("local-console-%s-%s-%03d.json"
             % (time.strftime("%H%M%S"), token[-4:], int(time.time() * 1000) % 1000))
    sc.write_json_atomic(p, {"ts": sc.iso(), "at": sc.iso(), "token": token,
                             "verdict": verdict, "credential_ok": credential_ok is True,
                             "session": session, "by": "console"})
    return {"ok": True, "path": str(p)}


def list_devices() -> list[str]:
    wl = sc.read_json(sc.WHITELIST_PATH, default={}) or {}
    return [d for d in (wl.get("devices") or []) if d]


def add_device(name: str) -> dict[str, Any]:
    name = (name or "").strip()
    if not name:
        return {"ok": False, "error": "设备标识不能为空"}
    wl = sc.read_json(sc.WHITELIST_PATH, default={}) or {}
    devices = list(wl.get("devices") or [])
    if name not in devices:
        devices.append(name)
        wl["devices"] = devices
        sc.write_json_atomic(sc.WHITELIST_PATH, wl)
    return {"ok": True, "devices": devices}


def remove_device(name: str) -> dict[str, Any]:
    wl = sc.read_json(sc.WHITELIST_PATH, default={}) or {}
    devices = [d for d in (wl.get("devices") or []) if d != name]
    wl["devices"] = devices
    sc.write_json_atomic(sc.WHITELIST_PATH, wl)
    return {"ok": True, "devices": devices}


def load_events(session: str, limit: int = 400) -> list[dict[str, Any]]:
    """读最近事件记录（只取文件尾部 128KB，避免日志变大后拖慢界面）。

    返回结构化记录，由 `build_timeline` 翻译成用户能看懂的时间线；
    原始 JSONL 只作为「显示全部」时的兜底。
    """
    if not session:
        return []
    p = sc.EVIDENCE_DIR / session / "events.jsonl"
    if not p.exists():
        return []
    try:
        with p.open("rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            fh.seek(max(0, size - 131072))
            raw = fh.read().decode("utf-8", "replace")
    except Exception:
        return []
    out: list[dict[str, Any]] = []
    for line in raw.splitlines()[-limit:]:
        try:
            rec = json.loads(line)
        except Exception:
            continue
        if isinstance(rec, dict):
            out.append(rec)
    return out


# ================================================================== 用户语言（可单测）
RULE_TITLES = {
    "R1": "有人正在使用键盘或鼠标",
    "R2": "接入了外置存储、手机或 USB 网卡",
    "R3": "接入了外接控制设备",
    "R4": "锁屏被解除或在登录界面操作",
    "R5": "切换到了未登记的程序",
    "R6": "哨兵自身状态异常",
}

RULE_HINTS = {
    "R1": "保护期间检测到未被豁免的输入，系统按当前策略处理；锁屏后使用 Windows 正常解锁。",
    "R2": "有外置存储、手机或 USB 网络设备接入。如果这是你自己的设备，可把它加入白名单。",
    "R3": "有外接控制设备接入，可能是键鼠，也可能是音频设备的控制按键。可在设备页辨认并设置豁免。",
    "R4": "锁屏被解除或登录界面出现活动。若凭据校验已通过，通常是你本人回来了。",
    "R5": "前台切换到了白名单之外的程序，仅作提醒，不会单独锁屏。",
    "R6": "哨兵配置在武装期间被改动，或监控核心曾中断运行，保护可能已失效。",
}

INCIDENT_STATE_TEXT = {
    "OPEN": "等待你确认",
    "ESCALATED": "等待超时，即将锁屏",
    "LOCKED": "已触发锁屏保护",
    "UNCONFIRMED": "未确认，事件已结束",
    "ALLOWED": "已确认允许",
    "DENIED": "已判定为异常",
}

SEVERITY_TEXT = {
    "S0": "提示",
    "S1": "提醒",
    "S2": "需要处理",
    "S3": "严重",
}

# 常见邮箱服务商：账号后缀 → 服务器参数（只在对应输入框为空时自动填充）
MAIL_PROVIDERS = (
    (("qq.com", "foxmail.com"), "smtp.qq.com", 465, "SSL/TLS",
     "imap.qq.com", 993, "SSL/TLS"),
    (("163.com",), "smtp.163.com", 465, "SSL/TLS", "imap.163.com", 993, "SSL/TLS"),
    (("126.com",), "smtp.126.com", 465, "SSL/TLS", "imap.126.com", 993, "SSL/TLS"),
    (("gmail.com",), "smtp.gmail.com", 465, "SSL/TLS", "imap.gmail.com", 993, "SSL/TLS"),
    (("outlook.com", "hotmail.com", "live.com"),
     "smtp.office365.com", 587, "STARTTLS", "outlook.office365.com", 993, "SSL/TLS"),
)


def rule_title(rule_id: str) -> str:
    return RULE_TITLES.get(str(rule_id or "").upper(), "未知事件")


def rule_hint(rule_id: str) -> str:
    return RULE_HINTS.get(str(rule_id or "").upper(), "")


def incident_state_text(state: str) -> str:
    return INCIDENT_STATE_TEXT.get(str(state or "").upper(), "已结束")


def severity_text(severity: str) -> str:
    return SEVERITY_TEXT.get(str(severity or "").upper(), "")


def guess_mail_servers(account: str) -> dict[str, Any]:
    """按邮箱后缀猜服务商参数；不认识返回空字典（绝不猜测第三方域名）。"""
    acc = str(account or "").strip().lower()
    if "@" not in acc:
        return {}
    domain = acc.rsplit("@", 1)[1]
    for suffixes, smtp_host, smtp_port, smtp_enc, imap_host, imap_port, imap_enc in MAIL_PROVIDERS:
        if any(domain == s or domain.endswith("." + s) for s in suffixes):
            return {
                "smtp_host": smtp_host, "smtp_port": smtp_port, "smtp_encryption": smtp_enc,
                "imap_host": imap_host, "imap_port": imap_port, "imap_encryption": imap_enc,
            }
    return {}


def short_clock(ts: str) -> str:
    """当天只显示时分秒，跨天补上日期。"""
    dt = sc.parse_iso(ts)
    if dt is None:
        return str(ts or "")[11:19] or "—"
    if dt.date() == sc.now().date():
        return dt.strftime("%H:%M:%S")
    return dt.strftime("%m-%d %H:%M")


def fmt_countdown(seconds: int | None) -> str:
    seconds = max(0, int(seconds or 0))
    m, s = seconds // 60, seconds % 60
    if m >= 60:
        return "%d:%02d:%02d" % (m // 60, m % 60, s)
    return "%d:%02d" % (m, s)


def _event(rec: dict[str, Any], level: str, title: str,
           detail: str = "") -> dict[str, Any]:
    ts = str(rec.get("ts") or "")
    return {"ts": ts, "time": short_clock(ts), "level": level, "title": title,
            "detail": str(detail or "").strip(), "kind": rec.get("kind", ""), "count": 1,
            "evidence": str(rec.get("path") or "") if rec.get("kind") in ("screen_captured", "webcam_captured") else ""}


# 不需要附加字段的简单事件：kind → (级别, 标题)
SIMPLE_EVENTS: dict[str, tuple[str, str]] = {
    "armed": ("ok", "哨兵已启用"),
    "blackout_waiting": ("info", "黑屏伪装等待离开倒计时结束"),
    "blackout_starting": ("info", "正在启动黑屏伪装"),
    "blackout_active": ("ok", "黑屏伪装已生效"),
    "blackout_ended": ("info", "黑屏伪装已结束"),
    "blackout_skipped": ("warn", "黑屏伪装未启动，警备仍继续"),
    "blackout_failed": ("warn", "黑屏伪装异常，警备仍继续"),
    "core_start": ("ok", "监控核心已启动"),
    "core_stop": ("info", "监控核心已停止"),
    "core_stopping": ("info", "监控核心正在停止"),
    "disarmed": ("ok", "哨兵已解除"),
    "login_disarm": ("ok", "通过登录解除了哨兵"),
    "reboot_login_disarm": ("ok", "重启后登录，哨兵已自动解除"),
    "auto_disarm_on_verify": ("ok", "本机验证通过，已自动解除哨兵"),
    "auto_disarm_requested": ("info", "正在自动解除哨兵"),
    "owner_unlocked": ("ok", "Windows 已解锁，保护自动解除"),
    "session_locked": ("info", "系统已锁屏"),
    "locked": ("danger", "屏幕已锁定"),
    "lock_failed": ("danger", "锁屏失败"),
    "lock_suppressed": ("info", "本次锁屏已跳过"),
    "lock_dry_run": ("info", "演练：本次不会真的锁屏"),
    "lock_loop_guard": ("warn", "短时间内反复锁屏，已暂停"),
    "escalate": ("warn", "等待超时，事件已升级"),
    "mail_sent": ("ok", "邮件服务器已接受报警邮件"),
    "mail_resent": ("ok", "邮件服务器已接受补发的报警邮件"),
    "mail_queue_failed": ("danger", "告警邮件保存失败，请检查磁盘与权限"),
    "mail_partial": ("warn", "部分邮箱发送失败，请检查邮箱设置"),
    "mail_repeat": ("ok", "提醒邮件已重发"),
    "mail_dry_run": ("info", "演练：未真实发送邮件"),
    "mail_failed": ("danger", "告警邮件发送失败"),
    "mail_held": ("warn", "邮件发送异常，已暂停向故障邮箱补发"),
    "mail_repeat_error": ("warn", "提醒邮件发送失败"),
    "resend_error": ("warn", "补发告警邮件失败"),
    "notify_error": ("danger", "告警通知发送失败"),
    "notify_custom_error": ("warn", "自定义通知发送失败"),
    "screen_captured": ("info", "已保存屏幕截图"),
    "screen_capture_failed": ("muted", "屏幕截图失败"),
    "webcam_captured": ("info", "已保存摄像头抓拍"),
    "webcam_capture_failed": ("muted", "摄像头抓拍失败"),
    "webcam_start_failed": ("muted", "摄像头不可用，未抓拍"),
    "shutdown_paused": ("warn","本轮关机已暂停"),
    "priority_delivery": ("info","重要通知投递结果"),
    "shutdown_requested": ("danger", "正在执行关机兜底"),
    "shutdown_executed": ("danger", "已提交关机请求"),
    "shutdown_dry_run": ("info", "演练：未真的关机"),
    "shutdown_exempt_email": ("ok", "收到豁免口令，取消关机"),
    "shutdown_aborted": ("ok", "关机已取消"),
    "shutdown_cancelled": ("ok", "关机已取消"),
    "shutdown_ignored": ("info", "关机请求已忽略"),
    "shutdown_suppressed": ("info", "关机已抑制"),
    "shutdown_skipped": ("info", "本次关机已跳过"),
    "watchdog_miss": ("warn", "监控核心疑似停摆"),
    "watchdog_restart": ("warn", "看门狗已重启监控核心"),
    "watchdog_lock": ("danger", "看门狗已锁定屏幕"),
    "watchdog_dry_run": ("info", "演练：看门狗未真的锁屏"),
    "watchdog_killed": ("warn", "已结束无响应的监控进程"),
    "watchdog_pid_unverified": ("muted", "看门狗无法确认核心进程"),
    "sentinel_down_detected": ("warn", "检测到哨兵曾中断运行"),
    "core_exited_on_start": ("danger", "监控核心启动后立即退出"),
    "core_spawn_failed": ("danger", "监控核心启动失败"),
    "responder_launch_failed": ("warn", "应答窗口启动失败"),
    "responder_skipped": ("info", "本次未启动应答窗口"),
    "auto_paused": ("info", "锁屏前已暂停桌面自动化任务"),
    "auto_restored": ("ok", "桌面自动化任务已恢复"),
    "paused_restored": ("ok", "桌面自动化任务已恢复"),
    "auto_pause_failed": ("muted", "暂停桌面自动化任务失败"),
    "auto_restore_failed": ("muted", "恢复桌面自动化任务失败"),
    "auto_restore_error": ("muted", "恢复桌面自动化任务出错"),
    "hook_install_failed": ("warn", "输入监控未能完全启用"),
    "fg_hook_install_failed": ("warn", "前台窗口监控未能启用"),
    "loopback_failed": ("warn", "本机应答通道异常"),
    "queue_overflow": ("warn", "事件队列已满，部分实时事件未记录"),
    "collector_error": ("warn", "状态采集出错"),
    "brain_error": ("danger", "监控逻辑出错"),
    "security_log_unavailable": ("muted", "无法读取系统安全日志"),
    "security_log_error": ("muted", "读取系统安全日志出错"),
    "unlock_not_detected": ("muted", "未检测到解锁事件"),
    "beep_skipped": ("muted", "本次未蜂鸣"),
    "beep_start": ("info", "开始播放警报声"),
    "beep_done": ("ok", "警报声播放完毕，已恢复音量和静音状态"),
    "beep_error": ("warn", "警报声播放或恢复异常"),
    "shutdown_probe_suspect": ("muted", "关机探测结果存疑"),
    "shutdown_final_scan_error": ("muted", "关机前检查出错"),
}

# 正常视图下直接隐藏的内部噪声
NOISE_KINDS = {
    "core_spawned", "responder_launched", "lock_snapshot", "portable_baseline",
    "mail_scan_note", "shutdown_result", "failed_logon_stale",
}


def _translate_event(rec: dict[str, Any], include_all: bool = False) -> dict[str, Any] | None:
    """把一条 events.jsonl 记录翻译成用户语言；噪声返回 None。

    `include_all=True` 时保留未识别的系统记录，供排查使用。
    """
    kind = str(rec.get("kind") or "")

    if kind == "event":
        event_kind = str(rec.get("event_kind") or "")
        if event_kind == "device":
            name = str(rec.get("name") or rec.get("device") or "未知设备")
            action = str(rec.get("action") or "")
            if action in ("departure", "removal"):
                return _event(rec, "info", "设备已移除：%s" % name)
            return _event(rec, "info", "设备已接入：%s" % name)
        return None

    if kind == "rule_hit":
        rule = str(rec.get("rule_id") or "")
        severity = str(rec.get("severity") or "")
        level = "danger" if severity == "S3" else ("warn" if severity == "S2" else "info")
        return _event(rec, level, rule_title(rule), rec.get("summary") or rule_hint(rule))

    if kind == "notice_only":
        rule = str(rec.get("rule_id") or "")
        return _event(rec, "info", "仅提醒：%s" % rule_title(rule), rule_hint(rule))

    if kind == "incident_open":
        rule = str(rec.get("rule_id") or "")
        token = str(rec.get("token") or "")
        return _event(rec, "warn", "已触发告警：%s" % rule_title(rule),
                      ("事件编号 %s。" % token if token else "") + rule_hint(rule))

    if kind == "settle":
        verdict = str(rec.get("verdict") or "")
        if verdict == "unconfirmed":
            return _event(rec, "warn", "本次操作未确认，事件已结束")
        if verdict == "allow":
            if rec.get("face") == "local" and rec.get("why") == "windows_unlock":
                return _event(rec, "ok", "本机解锁，已确认本次操作", "Windows 解锁时，此报警仍在确认期限内。")
            if rec.get("why") in ("owner_unlocked","workstation_unlocked","unlock_not_detected","disarmed","local_disarm"):
                return _event(rec, "info", "保护已结束，旧版自动关闭了事件")
            return _event(rec, "ok", "已确认本次操作获得允许")
        if verdict == "deny":
            return _event(rec, "danger", "已判定为异常并处理")
        return _event(rec, "info", "事件已结算", verdict)

    if kind == "local_answer":
        verdict = str(rec.get("verdict") or "")
        return _event(rec, "info", "本机提交了处理结果",
                      "允许" if verdict == "allow" else "判为异常")

    if kind == "failed_logon":
        count = rec.get("count")
        return _event(rec, "warn", "检测到 Windows 登录失败%s" % (" %s 次" % count if count else ""),
                      rec.get("detail") or "达到设定次数时可能触发关机保护")

    if kind == "shutdown_pending":
        delay = rec.get("delay")
        return _event(rec, "warn", "已启动关机倒计时", ("等待 %s 秒。可解锁电脑，或用数字口令回复本轮关机预警。" % delay)
                      if delay else "可解锁电脑，或用数字口令回复本轮关机预警。")

    if kind in NOISE_KINDS:
        if not include_all:
            return None

    simple = SIMPLE_EVENTS.get(kind)
    if simple:
        title = simple[1]
        if kind in ("auto_paused", "auto_restored", "paused_restored") and rec.get("task"):
            title = "%s：%s" % (title, rec.get("task"))
        if kind == "shutdown_aborted":
            reason = str(rec.get("reason") or "")
            title += {"workstation_unlocked": "（屏幕已解锁）",
                      "email_code": "（收到豁免口令）"}.get(reason, "")
        if kind == "watchdog_miss" and rec.get("heartbeat_age") is not None:
            title += "（心跳 %s 秒未更新）" % rec.get("heartbeat_age")
        detail = ""
        for key in ("detail", "error", "reason", "hint", "gap_seconds", "why"):
            if rec.get(key):
                detail = str(rec.get(key))
                break
        if kind.startswith("beep_") and rec.get("device"):
            detail = "%s · %s%% · %s 秒" % (rec["device"], rec.get("volume"), rec.get("seconds"))
            if rec.get("original_muted"):
                detail += " · 播放前已静音"
            if rec.get("restored") is False:
                detail += " · 恢复失败，请检查系统音量和静音开关"
            elif rec.get("volume_error"):
                detail += " · 无法确认音量或解除静音"
            elif kind == "beep_error":
                detail += " · 播放未完成"
        if kind == "shutdown_aborted":
            detail = ""      # 原因已写进标题，不再显示内部代号
        return _event(rec, simple[0], title, detail)

    if include_all:
        extra = " ".join("%s=%s" % (k, v) for k, v in rec.items()
                         if k not in ("ts", "session", "kind"))
        return _event(rec, "muted", "系统记录：%s" % kind, extra)
    return None


def saved_device_names(connected=None):
    saved = sc.read_json(sc.WHITELIST_PATH, default={}) or {}
    return DeviceNames(saved.get('device_groups') or {}, connected)


def translate_event(rec: dict[str, Any], include_all: bool = False,
                    device_names=None) -> dict[str, Any] | None:
    entry = _translate_event(rec, include_all)
    if entry is None and rec.get('kind') == 'device':
        entry = _event(rec, 'info', '设备状态发生变化')
    if entry is None:
        return None
    return present_event(rec, entry, device_names if device_names is not None else saved_device_names())


def build_timeline(records: list[dict[str, Any]], include_all: bool = False,
                   limit: int | None = 80, device_names=None, record_ids=None) -> list[dict[str, Any]]:
    """把原始记录翻译、合并重复项，返回最新的时间线（最新在前）。"""
    out: list[dict[str, Any]] = []
    names = device_names if device_names is not None else saved_device_names()
    failures = {}
    for index, rec in enumerate(records):
        rid = record_ids[index] if record_ids is not None else None
        # Retry rows stay in the raw log. Keep one item at the original alert,
        # with the first and most recent attempt available in technical details.
        group = None
        if rec.get("kind") == "mail_failed" and rec.get("incident_id"):
            group = (str(rec.get("session")), str(rec["incident_id"]), str(rec.get("error")))
            if group in failures:
                entry = failures[group]
                entry["count"] += 1
                if rid:
                    entry["sources"].append(rid)
                entry["_last_attempt"] = rec
                continue
        ent = translate_event(rec, include_all=include_all, device_names=names)
        if ent is None:
            continue
        if rid:
            ent["sources"] = [rid]
        if group:
            failures[group] = ent
            out.append(ent)
            continue
        if out:
            prev = out[-1]
            same = (prev["level"], prev["title"], prev["detail"], prev.get('identity')) == (
                ent["level"], ent["title"], ent["detail"], ent.get('identity'))
            gap = 10 ** 9
            a, b = sc.parse_iso(prev["ts"]), sc.parse_iso(ent["ts"])
            if a and b:
                gap = (b - a).total_seconds()
            if same and gap <= 120 and not ent.get("evidence") and not prev.get("evidence"):
                if rid:
                    prev["sources"].append(rid)
                prev["count"] += 1
                prev["ts"] = ent["ts"]
                prev["time"] = ent["time"]
                prev.setdefault('technical', []).extend(ent.get('technical', []))
                continue
        out.append(ent)
    for entry in failures.values():
        last = entry.pop("_last_attempt", None)
        if last:
            recent = translate_event(last, include_all=include_all, device_names=names)
            entry["technical"].extend(recent.get("technical", []))
            entry["detail"] = "同一告警共失败 %d 次，最后一次 %s。详情显示首次和末次记录。" % (
                entry["count"], recent["time"])
    return list(reversed(out if limit is None else out[-limit:]))


def hidden_events():
    path = sc.SENTINEL_DIR / "hidden-events.json"
    if not path.exists():
        return frozenset()
    values = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
        raise ValueError("活动列表设置异常")
    return frozenset(values)


def history_timeline(page, include_all=False, device_names=None, hidden=frozenset()):
    """Translate every record in the expanded sessions; never merge across them."""
    entries = []
    names = device_names if device_names is not None else saved_device_names()
    for group in page['groups']:
        # Identify original rows before grouping. Later retries of the same alert must stay visible.
        rows, occurrences = [], {}
        for row in group['records']:
            raw = json.dumps([group['session'], row], sort_keys=True, ensure_ascii=False, default=str)
            digest = hashlib.sha256(raw.encode('utf-8', 'surrogatepass')).hexdigest()
            occurrence = occurrences.get(digest, 0)
            occurrences[digest] = occurrence + 1
            rid = '%s-%d' % (digest, occurrence)
            if rid not in hidden:
                rows.append((dict(row, session=row.get('session') or group['session']), rid))
        rows.sort(key=lambda pair: str(pair[0].get('ts', '')))
        entries.extend(dict(entry, session=group['session']) for entry in
                       build_timeline([r for r, _ in rows], include_all=include_all, limit=None,
                                      device_names=names, record_ids=[key for _, key in rows]))
    return entries


def history_devices(page, device_names=None):
    """Keep each actual arrival, including repeated arrivals of the same device."""
    rows = []
    names = device_names if device_names is not None else saved_device_names()
    for group in page['groups']:
        for index, record in reversed(list(enumerate(group['records']))):
            device = record.get('kind') == 'device' or (
                record.get('kind') == 'event' and record.get('event_kind') == 'device')
            if device and record.get('action') == 'arrival' and record.get('name'):
                name = str(record['name'])
                rows.append(dict(id=name, history_id='%s:%d' % (group['session'], index),
                                 name=names.describe(name), original_name=name, interfaces=[name],
                                 kind=names.category(name), session=group['session'],
                                 connection=str(record.get('ts') or '')[:19].replace('T', ' ')))
    return rows



def recent_devices(session: str, limit: int = 6) -> list[str]:
    """最近一次会话里接入过的设备名（供白名单一键添加，免去手抄长路径）。"""
    if not session:
        return []
    p = sc.EVIDENCE_DIR / session / "events.jsonl"
    if not p.exists():
        return []
    try:
        with p.open("rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            fh.seek(max(0, size - 131072))
            raw = fh.read().decode("utf-8", "replace")
    except Exception:
        return []
    names: list[str] = []
    for line in raw.splitlines():
        try:
            rec = json.loads(line)
        except Exception:
            continue
        if (rec.get("kind") == "device" or (rec.get("kind") == "event" and rec.get("event_kind") == "device")) and rec.get("action") == "arrival" and rec.get("name"):
            name = str(rec["name"])
            if name not in names:
                names.append(name)
    return names[-limit:]


def _fmt_dur(seconds: int | None) -> str:
    if seconds is None:
        return "—"
    seconds = max(0, int(seconds))
    h, m, s = seconds // 3600, (seconds % 3600) // 60, seconds % 60
    return ("%dh%02dm" % (h, m)) if h else ("%dm%02ds" % (m, s))


# ================================================================== 界面
def fit_window(win: tk.Misc, width: int, height: int, min_w: int, min_h: int,
               margin_w: int = 80, margin_h: int = 80) -> tuple[int, int]:
    """按屏幕可用区域收敛窗口尺寸并居中，避免小屏/高缩放下按钮被挤出屏幕。"""
    try:
        sw, sh = win.winfo_screenwidth(), win.winfo_screenheight()
        w = max(480, min(width, sw - margin_w))
        h = max(360, min(height, sh - margin_h))
        x = max(0, (sw - w) // 2)
        y = max(0, (sh - h) // 2)
        win.geometry("%dx%d+%d+%d" % (w, h, x, y))
        win.minsize(min(min_w, w), min(min_h, h))
    except tk.TclError:
        w, h = width, height
        win.geometry("%dx%d" % (width, height))
    return w, h


def protection_policy(snap: dict[str, Any]) -> str:
    if snap.get("dry_run"):
        return "隔离演练，不执行真实锁屏、关机、抓拍或发信。"
    if not snap.get("lock_enabled", True):
        return "不执行真实锁屏。"
    if snap.get("lock_on_alarm"):
        return "报警后立即锁屏，Windows 解锁后自动解除保护。"
    return "报警后 %s 内未应答将锁屏，Windows 解锁后自动解除保护。" % fmt_countdown(snap.get("T2_seconds", 600))


def arm_confirmation(snap: dict[str, Any]) -> str:
    grace = max(0, int(snap.get("grace_seconds", 30)))
    lines = ["立即进入警戒状态？" if not grace else "%d 秒后进入警戒状态？" % grace]
    if snap.get("config_problem"):
        return lines[0] + "\n配置读取失败，请检查设置。"
    if snap.get("local_only"):
        lines.append("仅本机保护，无法收取邮件告警或远程应答。")
    lines.append(protection_policy(snap))
    if snap.get("reply_unavailable") and not snap.get("local_only"):
        lines.append("当前口令不可用，邮件应答暂停。")
    if not snap.get("dry_run"):
        if snap.get("blackout_on_arm"):
            lines.append(("黑屏伪装将立即启动。" if not grace else "倒计时结束后黑屏。") +
                         "点击、滚轮或按键可能触发报警。")
        if snap.get("shutdown_enabled"):
            lines.append("登录失败达到 %d 次后，%d 秒内未取消可能关机。" % (
                snap.get("shutdown_after_failed_logons", 4), snap.get("shutdown_grace_seconds", 30)))
            lines.append("严格模式：邮件故障时仍可能强制关机。" if snap.get("shutdown_strict") else "日常模式：无法远程取消时暂停本轮关机。")
        effects = []
        if snap.get("capture_on_alarm"):
            effects.append("截图")
        if snap.get("capture_webcam"):
            effects.append("尝试相机抓拍")
        if snap.get("alarm_beep_enabled"):
            effects.append("鸣笛")
        if not snap.get("local_only"):
            effects.append("按邮箱设置发送告警" + ("及图片" if snap.get("capture_on_alarm") or snap.get("capture_webcam") else ""))
        if effects:
            lines.append("报警时" + "、".join(effects) + "。")
    lines.append("返回时先按本机解除键，或在控制台解除保护。")
    return "\n".join(lines)


def _blackout_reason_text(reason: str) -> str:
    return {
        'desktop_or_hooks_unavailable': '键盘鼠标监控或桌面状态不可用',
        'startup_timeout': '黑屏程序启动超时',
        'core_unresponsive': '监控核心无响应',
        'missing_armed_at': '缺少启用时间',
        'already_attempted': '本次已尝试过',
        'helper_error': '黑屏程序异常',
        'stop_timeout': '黑屏程序未能退出',
        'dry_run': '隔离演练',
    }.get(reason or '') or '详见活动记录'


def home_presentation(snap: dict[str, Any], mail_status=None) -> dict[str, Any]:
    armed = bool(snap["armed"])
    locked = bool(snap["locked"])
    elapsed = snap.get("elapsed")
    grace = max(0, int(snap.get("grace_seconds", 30)))
    if not armed:
        next_text = "可以正常使用电脑。"
    elif locked:
        next_text = "使用 Windows 解锁后，保护会自动解除。"
    elif snap.get("core_starting"):
        next_text = "正在启动监控…"
    elif not snap.get("core_alive"):
        next_text = "监控异常，请先解除保护并检查运行详情。"
    elif elapsed is not None and 0 <= elapsed < grace:
        next_text = "%d 秒后进入警戒状态。" % (grace-elapsed)
    else:
        next_text = "按本机解除键，或点击「解除保护」。"
    warnings = []
    if snap.get("config_problem"):
        warnings.append("配置无法读取。请修复配置后按 F5 刷新。")
    if armed and snap.get("collector", ("", ""))[1] in ("warn", "bad"):
        warnings.append("安全日志：" + snap["collector"][0] + "。")
    if armed and snap.get("feed_invalid"):
        warnings.append("日志中有 %s 行格式异常，已跳过。" % snap["feed_invalid"])
    blackout = snap.get('blackout') or {}
    blackout_status = ''
    blackout_tone = 'idle'
    if armed and snap.get('blackout_on_arm'):
        phase = blackout.get('phase') or ''
        reason = blackout.get('reason') or ''
        if phase == 'active':
            blackout_status, blackout_tone = '黑屏伪装：已生效', 'ok'
        elif phase == 'starting':
            blackout_status, blackout_tone = '黑屏伪装：正在启动', 'wait'
        elif phase in ('failed', 'skipped'):
            blackout_status = '黑屏伪装：未生效（%s）' % _blackout_reason_text(reason)
            blackout_tone = 'bad'
            warnings.append('黑屏伪装未生效（%s），警戒仍继续。' % _blackout_reason_text(reason))
        else:
            if snap.get('immediate_arm'):
                blackout_status, blackout_tone = '黑屏伪装：正在启动', 'wait'
            else:
                left = max(0, int(grace) - int(elapsed or 0))
                blackout_status = ('黑屏伪装：%d 秒后启动' % left) if left else '黑屏伪装：正在启动'
                blackout_tone = 'wait'
    mail_action = False
    if snap.get("local_only") and not (mail_status or {}).get("ok"):
        pass
    elif mail_status and mail_status.get("configuration_error"):
        warnings.append(mail_status["configuration_error"] + " 请在设置中检查邮箱。")
        mail_action = True
    elif mail_status and mail_status.get("partial"):
        warnings.append("部分邮箱配置未完成。")
        mail_action = True
    elif mail_status is not None and not mail_status.get("ok"):
        warnings.append("邮箱未配置完整或已停用，可能收不到告警。")
        mail_action = True
    elif armed:
        ch = (snap.get("channels") or {}).get("mail") or {}
        if not ch.get("ok") and not ch.get("initializing"):
            warnings.append("邮件通道当前异常，可能收不到告警；本机仍按当前策略保护。")
    if snap.get("reply_code_broken") and not snap.get("local_only"):
        warnings.append("口令读取失败或格式不正确，请在设置中重新保存。")
    if armed and snap.get("pending_until"):
        import sentinel_mail_copy as copytext
        instruction = ("如需取消，用数字口令回复本轮关机预警，或在本机解锁。"
                       if snap.get("remote_cancel",True) and not snap.get("reply_unavailable") and not snap.get("local_only")
                       else "如需取消，请在本机解锁。")
        warnings.append("关机等待至 " + copytext.deadline_text(snap["pending_until"]) + "。" + instruction)
    if snap.get("dry_run"):
        warnings.append("当前为隔离演练，不发送真实邮件，也不执行真实锁屏。")
    policy = "无法确认生效策略，请检查配置文件。" if snap.get("config_problem") else protection_policy(snap)
    if not snap.get("config_problem") and not snap.get("dry_run"):
        if snap.get("shutdown_enabled"):
            policy += "\n登录失败达到 %d 次后，%d 秒内未取消可能关机。" % (
                snap.get("shutdown_after_failed_logons", 4), snap.get("shutdown_grace_seconds", 30))
        features = []
        if snap.get("blackout_on_arm"):
            features.append("黑屏伪装")
        if snap.get("capture_on_alarm"):
            features.append("屏幕截图")
        if snap.get("capture_webcam"):
            features.append("相机抓拍")
        if snap.get("alarm_beep_enabled"):
            features.append("报警鸣笛")
        if features:
            policy += "\n已开启  " + "  ·  ".join(features)
    session = snap.get("session")
    if not session:
        review = "暂无记录"
    else:
        at = sc.parse_iso(snap.get("armed_at") or "")
        start = at.strftime("%m月%d日 %H:%M") if at else "时间未记录"
        if armed:
            review = "%s 启用，已运行 %s。" % (start, _fmt_dur(elapsed))
        else:
            why = {"owner_unlocked": "Windows 解锁后已自动解除", "local_verified": "本机验证后已解除",
                   "cli": "已手动解除", "owner_logged_in": "登录后已自动解除",
                   "owner_logged_in_after_reboot": "重启登录后已自动解除"}.get(snap.get("disarm_reason"), "已结束")
            review = "%s 启用；%s。" % (start, why)
        lock = snap.get("last_lock") or {}
        lock_at = sc.parse_iso(lock.get("at") or "")
        if lock and (not at or not lock_at or lock_at >= at):
            review += "\n" + ("记录到一次演练锁屏（未执行真实锁屏）。" if lock.get("suppressed") else
                                "曾触发锁屏。" if lock.get("ok") else "曾尝试锁屏，但未成功；请查看活动记录。")
        if not armed and snap.get("incidents"):
            review += " 历史告警无需逐条处理。"
    return {"next": next_text, "warning": "\n".join(warnings), "mail_action": mail_action,
            "policy": policy, "review": review,
            "blackout_status": blackout_status, "blackout_tone": blackout_tone}


def device_label(identifier: str) -> str:
    return device_kind(identifier)


@dataclass
class _EventRow:
    """UI resources for one visible event, including an optional session heading."""
    entry: dict
    heading: bool
    expanded: bool
    lines: int = 0
    offset: int = 0
    record: str = ""
    pick: ttk.Checkbutton | None = None
    variable: tk.BooleanVar | None = None
    bindings: list = field(default_factory=list)
    evidence_tag: str = ""
    detail_tag: str = ""

    def identity(self):
        return tuple(self.entry.get("sources") or ()) or self.entry.get("key")


def _set_changed(widget, **options):
    """Compare actual Tk values so actions, errors and restore can override a previous render."""
    delta = {k: v for k, v in options.items() if str(widget.cget(k)) != str(v)}
    if delta:
        widget.configure(**delta)


class Console:
    REFRESH_MS = 2000
    IDLE_REFRESH_MS = 15000       # 未映射的开发窗口
    WATCHED_REFRESH_MS = 30000    # 文件变化即时通知，空闲时仅定期复核
    DISARMED_REFRESH_MS = 4000    # 未启用且窗口可见：降低无意义的全量刷新
    EVENT_RENDER_LIMIT = 50  # 单页显示上限，原始数据在分页前完整筛选
    HEALTH_TITLES = {"core": "核心", "mail": "邮件", "wd": "看门狗", "hb": "心跳", "collector": "安全日志", "cfg": "配置"}

    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self._desktop = getattr(root, "_desktop_events", None)
        self._suspended = False
        self._poll_after = self._tick_after = self._change_after = None
        self._polling = False
        self._poll_delay = 15
        self._last_render = None
        self._events_sig = None
        self._filter_pending = False
        self._event_page = 0
        self._timeline_entries = []
        self._event_checks = {}
        self._event_rows = []
        self._event_serial = 0
        self._hidden_events = frozenset()
        try:
            self._hidden_events = hidden_events()
        except (OSError, ValueError):
            pass  # Leave evidence visible. Re-read before every write and refuse invalid files.
        self._refresh_problem = ""
        self._mail_revision = 0
        self._device_search_job = None
        self._side_snapshot_busy = False
        self._refresh_started = 0.0
        self._snapshot_number = 0
        self._state_unknown = True
        self._mail_checked_at = None
        self._device_error = None
        self._busy = False
        self._closed = False
        self._refreshing = False
        self._pending = set()
        self._results = queue.Queue()
        self._last_snapshot = None
        self._mail_status = None
        self._last_local_only = None
        self._mail_test_status = ""
        self._guide = None
        self._details_open = False
        self._write_controls = []
        self._lock_controls = []
        self._device_values = {}
        self._connected = []
        self._trusted = []
        self._recent = []
        self._device_groups = {}
        self._inventory_at = self._identity_at = float("-inf")
        self._inventory_requested = False
        self._device_scan_busy = False
        self._wheel_remainder = 0
        self._history_reader = HistoryReader(sc.EVIDENCE_DIR)
        self._history_limits = {'devices': 1, 'events': None}
        self._history_revisions = {'devices': 0, 'events': 0}
        self._history_meta = {'devices': {}, 'events': {}}
        self._history_controls = {}
        self._history_session = None
        self._identity_devices = []
        self._expanded_event_details = set()
        self._displayed_entries = []
        self._event_blocks: list[tuple[int, int, str]] = []
        self._event_action_job = None
        self._event_action_until = 0.0
        root.title("哨兵控制台 v%s" % sc.app_version().get("version", ""))
        # 仅文字随 DPI 放大，边距仍为像素。为设备列表和底栏保留最小可用空间。
        extra = max(0, round(root.winfo_fpixels("1i")) / 96 - 1)
        min_w, min_h = 700 + round(400 * extra), 520 + round(260 * extra)
        fit_window(root, max(930, min_w), max(770, min_h), min_w, min_h)
        root.configure(bg="#F4F6F8")
        root.option_add("*Font", ("Microsoft YaHei UI", 10))
        root.option_add("*Background", "#f4f6f8")
        style = ttk.Style(root)
        try:
            style.theme_use("vista")
        except tk.TclError:
            pass
        style.configure("TNotebook.Tab", padding=(17, 8), font=("Microsoft YaHei UI", 10))
        style.map("TNotebook.Tab", foreground=[("selected", "#104D39"), ("!selected", "#43566B")])
        style.configure("Treeview", rowheight=max(32, tkfont.nametofont("TkDefaultFont").metrics("linespace")+12),
                        font=("Microsoft YaHei UI", 10), background="#ffffff", fieldbackground="#ffffff", foreground="#24374A")
        style.configure("Treeview.Heading", font=("Microsoft YaHei UI", 10, "bold"))
        style.configure("TLabelframe.Label", foreground="#20384C", font=("Microsoft YaHei UI", 11, "bold"))
        style.configure("TButton", padding=(8, 4))
        style.configure("TCheckbutton", padding=(0, 3))
        self._build_header()
        self._build_actions()
        # pack 按顺序分配空间，先为底栏留足行高，再让标签页填满余下区域。
        self._build_feedback()
        self._build_tabs()
        for widget in (*self._write_controls, *self._lock_controls):
            _set_changed(widget, state="disabled")
        root.protocol("WM_DELETE_WINDOW", self._close)
        root.bind("<F5>", lambda _e: self.refresh_now())
        for index in range(4):
            root.bind("<Control-Key-%d>" % (index + 1), lambda _e, n=index: self._select_tab(n))
        root.bind("<Control-Next>", lambda _e: self._move_events(1) if self.nb.index(self.nb.select()) == 3 else None)
        root.bind("<Control-Prior>", lambda _e: self._move_events(-1) if self.nb.index(self.nb.select()) == 3 else None)
        root.bind("<Map>", self._mapped, add="+")
        root.bind("<Unmap>", self._unmapped, add="+")
        root.bind("<<SentinelChanged>>", self._changed, add="+")
        self._tick()

    def _close(self) -> None:
        if self._busy and not messagebox.askyesno(
                "操作仍在执行", "关闭窗口不代表取消操作，结果可能稍后生效。确认关闭吗？",
                parent=self.root, default="no"):
            return
        self._closed = True
        for name in ("_poll_after", "_tick_after", "_change_after", "_device_search_job", "_event_action_job"):
            handle = getattr(self, name, None)
            if handle:
                self.root.after_cancel(handle)
        self.root.destroy()

    def _build_feedback(self) -> None:
        footer = tk.Frame(self.root, bg="#EAF0F5", highlightthickness=0)
        footer.pack(fill="x", side="bottom")
        pad = 16
        style = dict(bg="#EAF0F5", fg="#43566B", font=("Microsoft YaHei UI", 9),
                     padx=pad, pady=6, bd=0, highlightthickness=0)
        self.refresh_status = tk.Label(footer, text="正在读取", **style)
        self.refresh_status.pack(side="right")
        self.feedback = tk.Label(footer, text="Ctrl + 1–4 切换页面", anchor="w",
                                 justify="left", wraplength=500, **style)
        self.feedback.pack(fill="x", expand=True)
        self.feedback.bind("<Configure>", lambda e: _set_changed(
            self.feedback, wraplength=max(160, e.width - 2 * pad)))

    def _notice(self, text: str, error: bool = False) -> None:
        _set_changed(self.feedback, text=text, fg="#9B241C" if error else "#155D40",
                             bg="#FDECE9" if error else "#E8F4EE")

    def _build_header(self) -> None:
        self.header = tk.Frame(self.root, bg="#253746")
        self.header.pack(fill="x")
        self.state_label = tk.Label(self.header, text="正在读取状态…", bg="#253746", fg="white",
                                    font=("Microsoft YaHei UI", 19, "bold"), anchor="w")
        self.state_label.pack(fill="x", padx=22, pady=(14, 3))
        self.sub_label = tk.Label(self.header, text="", bg="#253746", fg="#e2eaf0",
                                  font=("Microsoft YaHei UI", 10), anchor="w", justify="left")
        self.sub_label.pack(fill="x", padx=22, pady=(0, 14))
        self.header.bind("<Configure>", self._resize_header)

    def _resize_header(self, event) -> None:
        width = max(250, event.width - 44)
        _set_changed(self.state_label, wraplength=width, justify="left")
        _set_changed(self.sub_label, wraplength=width)

    def _build_actions(self) -> None:
        bar = tk.Frame(self.root)
        bar.pack(fill="x", padx=16, pady=(10, 0))
        self.btn_arm = action_button(bar, "启用保护", self.on_arm, True)
        self.btn_immediate = action_button(bar, "立即警戒", lambda: self.on_arm(immediate=True))
        self.btn_disarm = action_button(bar, "解除保护", self.on_disarm, True)
        for button in (self.btn_arm, self.btn_immediate):
            button.configure(state="disabled")
            button.pack(side="left", padx=(0, 8))
        self.refresh_button = action_button(bar, "刷新  F5", self.refresh_now)
        self.refresh_button.pack(side="right")
        self.guide_button = action_button(bar, "使用指南", self.on_guide)
        self.guide_button.pack(side="right", padx=8)
        for button in (self.refresh_button, self.guide_button):
            button.configure(bg=bar.cget("bg"), fg="#365163", padx=8, font=("Microsoft YaHei UI", 10))

    def _guide_context(self):
        cfg = dict(sc.load_config())
        cfg["dry_run"] = os.environ.get("SENTINEL_DRY_RUN") == "1"
        marker = sc.read_json(sc.SENTINEL_DIR / "setup.json", default={}) or {}
        confirmed = bool(marker.get("completed") or sc.load_state().get("session"))
        return cfg, self._mail_status or {}, confirmed, self._mail_test_status

    def on_guide(self) -> None:
        if self._guide is not None and self._guide.winfo_exists():
            self._guide.lift()
            return
        self._guide = onboarding.GuideDialog(self.root, self._guide_context, fit_window)

    def _build_health(self) -> None:
        box = self.health_box = ttk.LabelFrame(self.overview, text="运行详情")
        box.pack(fill="x", padx=16, pady=8)
        self.health_labels = {}
        for i, (key, title) in enumerate(self.HEALTH_TITLES.items()):
            chip = tk.Label(box, text=title + " —", padx=12, pady=8, anchor="w",
                            bg="#E9EEF2", fg="#344D60", justify="left")
            chip.grid(row=i // 2, column=i % 2, sticky="nsew", padx=8, pady=5)
            chip.bind("<Configure>", lambda e, w=chip: w.configure(wraplength=max(90, e.width - 26)))
            self.health_labels[key] = chip
        box.columnconfigure((0, 1), weight=1)

    def _build_tabs(self) -> None:
        self.nb = ttk.Notebook(self.root)
        self.nb.pack(fill="both", expand=True, padx=14, pady=(10, 0))
        self.overview, canvas = self._scrollable_tab(self.nb, "总览", bg="#f4f6f8")
        self.next_step = self._wrapped_label(self.overview, "正在读取保护状态…")
        self.next_step.configure(font=("Microsoft YaHei UI", 11, "bold"), fg="#173E50")
        self.next_step.pack(fill="x", padx=16, pady=(13, 7))
        self.blackout_hint = tk.Label(self.overview, text="", anchor="w", justify="left",
                                      padx=10, pady=6, font=("Microsoft YaHei UI", 9))
        self.blackout_hint.bind(
            "<Configure>", lambda e: self.blackout_hint.config(wraplength=max(200, e.width - 20)))
        self.home_warning = tk.Frame(self.overview, bg="#fff1dc")
        self.warning_label = tk.Label(self.home_warning, text="", bg="#fff1dc", fg="#8d4c00",
                                      anchor="w", justify="left", wraplength=600)
        self.warning_label.pack(fill="x", padx=12, pady=10)
        self.warning_label.bind("<Configure>", lambda e: self.warning_label.config(wraplength=max(200, e.width-8)))
        self.warning_button = ttk.Button(self.home_warning, text="检查邮箱设置…", command=self.on_mail_settings)
        def section(title, action=None, command=None):
            box = tk.Frame(self.overview, bg="white", padx=18, pady=12)
            box.pack(fill="x", padx=16, pady=6)
            if action:
                action_button(box, action, command).pack(side="right", padx=(12, 0))
            title_label = tk.Label(box, text=title, fg="#183549", bg="white", anchor="w",
                                   font=("Microsoft YaHei UI", 11, "bold"))
            title_label.pack(fill="x")
            label = self._wrapped_label(box, "")
            label.configure(bg="white")
            label.pack(fill="x", pady=(4, 0))
            return box, title_label, label

        self.policy_box, _, self.policy_label = section("保护策略")
        _, _, self.preparation_label = section("邮件通知")
        self.review_box, self.review_title, self.review_label = section(
            "上次保护", "活动记录", lambda: self._select_tab(3))
        self.details_button = action_button(self.overview, "运行详情", self._toggle_details)
        self.details_button.pack(anchor="w", padx=16, pady=8)
        self._build_health()
        self.health_box.pack_forget()
        self._bind_wheel_tree(self.overview, canvas)
        self._build_device_tab(self.nb)
        self._build_config_tab(self.nb)
        self._build_event_tab(self.nb)
        self._selected_tab = 0
        self.nb.bind("<<NotebookTabChanged>>", self._tab_changed)

    def _toggle_details(self) -> None:
        self._details_open = not self._details_open
        self.details_button.configure(text="收起详情" if self._details_open else "运行详情")
        if self._details_open:
            self.health_box.pack(fill="x", padx=16, pady=(0, 8))
        else:
            self.health_box.pack_forget()

    def _render_home(self, snap) -> None:
        view = home_presentation(snap, self._mail_status)
        _set_changed(self.next_step, text="操作中…" if self._busy else view["next"])
        status = view.get("blackout_status") or ""
        if status:
            bg, fg = {"ok": ("#e8f5e9", "#1b5e20"), "wait": ("#e3f2fd", "#0d47a1"),
                      "bad": ("#fff3e0", "#b45309")}.get(
                          view.get("blackout_tone"), ("#eceff1", "#546e7a"))
            _set_changed(self.blackout_hint, text=status, bg=bg, fg=fg)
            if not self.blackout_hint.winfo_manager():
                self.blackout_hint.pack(fill="x", padx=16, pady=(0, 6), after=self.next_step)
        elif self.blackout_hint.winfo_manager():
            self.blackout_hint.pack_forget()
        _set_changed(self.policy_label, text=view["policy"])
        info = self._mail_status or {}
        if snap.get("local_only") and not info.get("ok"):
            summary = "仅本机保护。可在「设置」中添加邮箱。"
        elif self._mail_status is None:
            summary = "正在读取…"
        elif not info.get("ok"):
            summary = "未就绪"
        else:
            summary = {"sent": "测试邮件已发送，请检查收件箱。", "partial": "部分测试邮件发送失败。",
                       "failed": "测试邮件发送失败。", "dry_run": "演练完成，未发信。"}.get(
                           self._mail_test_status, "已配置 %d 个邮箱" % info.get("complete_count", 1))
        _set_changed(self.preparation_label, text=summary)
        if view["warning"]:
            _set_changed(self.warning_label, text=view["warning"])
            if not self.home_warning.winfo_manager():
                self.home_warning.pack(fill="x", padx=16, pady=6, before=self.policy_box)
            if view["mail_action"] and not snap["armed"]:
                if not self.warning_button.winfo_manager():
                    self.warning_button.pack(anchor="w", padx=12, pady=(0, 10))
            elif self.warning_button.winfo_manager():
                self.warning_button.pack_forget()
        elif self.home_warning.winfo_manager():
            self.home_warning.pack_forget()
        _set_changed(self.review_title, text="本次保护" if snap["armed"] else "上次保护")
        _set_changed(self.review_label, text=view["review"])

    def _select_tab(self, index: int) -> None:
        self.nb.select(index)

    def _wrapped_label(self, parent, text: str, color: str = "#394F60") -> tk.Label:
        label = tk.Label(parent, text=text, fg=color, anchor="w", justify="left", wraplength=550, pady=2)
        label.bind("<Configure>", lambda e: _set_changed(label, wraplength=max(120, e.width - 4)))
        return label

    def _tree(self, parent, columns, headings, height=5):
        wrap = ttk.Frame(parent)
        wrap.pack(fill="both", expand=True, padx=10, pady=6)
        tree = ttk.Treeview(wrap, columns=columns, show="headings", height=height, selectmode="browse")
        for i, (key, title) in enumerate(zip(columns, headings)):
            tree.heading(key, text=title)
            tree.column(key, width=300 if i == 0 else 150, minwidth=100, stretch=True)
        y = ttk.Scrollbar(wrap, orient="vertical", command=tree.yview)
        x = ttk.Scrollbar(wrap, orient="horizontal", command=tree.xview)
        tree.configure(yscrollcommand=y.set, xscrollcommand=x.set)
        tree.grid(row=0, column=0, sticky="nsew")
        y.grid(row=0, column=1, sticky="ns")
        x.grid(row=1, column=0, sticky="ew")
        wrap.columnconfigure(0, weight=1)
        wrap.rowconfigure(0, weight=1)
        return tree

    def _scrollable_tab(self, nb: ttk.Notebook, title: str,
                        bg: str | None = None) -> tuple[tk.Frame, tk.Canvas]:
        """可纵向滚动的标签页：内容高于窗口时仍能滚到底，不再被裁掉。

        滚动区域始终以 (0,0) 为左上角，并在内容变短时回到顶部；
        避免窗口缩放或历史滚动后顶部残留一大片空白。
        """
        page = ttk.Frame(nb)
        nb.add(page, text=title)
        if bg is None:
            bg = ttk.Style().lookup("TFrame", "background") or "#f0f0f0"
        canvas = tk.Canvas(page, highlightthickness=0, bd=0, bg=bg)
        bar = ttk.Scrollbar(page, orient="vertical", command=canvas.yview)
        canvas.configure(yscrollcommand=bar.set)
        canvas.pack(side="left", fill="both", expand=True)
        inner = tk.Frame(canvas, bg=bg)
        win = canvas.create_window((0, 0), window=inner, anchor="nw")

        # A Configure burst should settle before measuring. Running update_idletasks
        # inside Configure used to re-enter layout and paint intermediate sizes.
        pending = None
        region = None

        def sync():
            nonlocal pending, region
            pending = None
            if not canvas.winfo_ismapped():
                return
            width = canvas.winfo_width()
            if int(float(canvas.itemcget(win, "width"))) != width:
                canvas.itemconfigure(win, width=width)
            box = canvas.bbox(win)
            if not box:
                return
            if box != region:
                region = box
                canvas.configure(scrollregion=box)
            if box[3] <= canvas.winfo_height():
                if canvas.yview()[0]:
                    canvas.yview_moveto(0)
                if bar.winfo_manager():
                    bar.pack_forget()
            elif not bar.winfo_manager():
                bar.pack(side="right", fill="y", before=canvas)

        def schedule(_event):
            nonlocal pending
            if pending is None:
                pending = canvas.after_idle(sync)

        def cancel(_event):
            if pending is not None:
                canvas.after_cancel(pending)

        inner.bind("<Configure>", schedule)
        canvas.bind("<Configure>", schedule)
        canvas.bind("<Map>", schedule)
        canvas.bind("<Destroy>", cancel)
        return inner, canvas

    def _bind_wheel_tree(self, widget: tk.Misc, canvas: tk.Canvas) -> None:
        def wheel(e):
            if not e.delta:
                return
            units = -max(1, abs(e.delta) // 120) if e.delta > 0 else max(1, abs(e.delta) // 120)
            canvas.yview_scroll(units, "units")
            return "break"
        stack = [widget]
        while stack:
            w = stack.pop()
            # Lists, text and menus retain their native scroll/focus behavior.
            if not isinstance(w, (tk.Listbox, tk.Text, ttk.Treeview, ttk.Combobox, tk.Menubutton, ttk.Scrollbar)):
                w.bind("<MouseWheel>", wheel, add="+")
            stack.extend(w.winfo_children())

    def _build_config_tab(self, nb: ttk.Notebook) -> None:
        tab, canvas = self._scrollable_tab(nb, "设置", bg="#f4f6f8")
        self.config_canvas = canvas
        self.settings_context = self._wrapped_label(tab, "")
        self.settings_context.pack(fill="x", padx=14, pady=(12, 4))

        safety_box = ttk.LabelFrame(tab, text="保护策略")
        safety_box.pack(fill="x", padx=10, pady=8)
        safety_row = tk.Frame(safety_box)
        safety_row.pack(fill="x", padx=8, pady=(6, 0))
        initial = sc.load_config()
        self.lock_var = tk.BooleanVar(value=bool(initial.get("lock_enabled", True)))
        self.lock_check = ttk.Checkbutton(safety_row,
                        text="报警时允许锁屏",
                        variable=self.lock_var, command=self.on_toggle_lock)
        self.lock_check.pack(anchor="w", pady=4)
        self.shutdown_var = tk.BooleanVar(
            value=bool(initial.get("shutdown_enabled", False)))
        self.shutdown_check = ttk.Checkbutton(safety_row,
                        text="多次登录失败后允许关机",
                        variable=self.shutdown_var, command=self.on_toggle_shutdown)
        self.shutdown_check.pack(anchor="w", pady=4)
        self.photo_options = {}
        for key, text in (("capture_on_alarm", "报警时保存屏幕截图"), ("capture_webcam", "报警时尝试用摄像头拍照")):
            var = tk.BooleanVar(value=bool(initial.get(key, False)))
            self.photo_options[key] = var
            box = ttk.Checkbutton(safety_row, text=text, variable=var,
                                  command=lambda k=key: self.on_photo_option(k))
            box.pack(anchor="w", pady=4)
            self._lock_controls.append(box)
        self._wrapped_label(safety_row, "图片保存在本机。启用邮件通知后，图片可能随告警发给所设的收件人。").pack(fill="x")
        ttk.Button(safety_row, text="Windows 相机隐私设置", command=self.open_camera_settings).pack(anchor="w", pady=4)
        self.siren_var = tk.BooleanVar(value=bool(initial.get("alarm_beep_enabled",False)))
        self.siren_check = ttk.Checkbutton(safety_row,text="报警时鸣笛（可选）",variable=self.siren_var,command=self.on_siren)
        self.siren_check.pack(anchor="w",pady=4)
        self._lock_controls.append(self.siren_check)
        self.blackout_var = tk.BooleanVar(value=bool(initial.get('blackout_on_arm', False)))
        self.blackout_check = ttk.Checkbutton(safety_row, text='进入警戒状态时黑屏',
                        variable=self.blackout_var, command=self.on_toggle_blackout)
        self.blackout_check.pack(anchor='w', pady=4)
        self._wrapped_label(safety_box, '移动鼠标不会退出黑屏。点击、滚轮或按键可能触发报警。').pack(fill='x', padx=8, pady=4)
        self._lock_controls.extend([self.lock_check, self.shutdown_check, self.blackout_check])
        # 口令只有这一个入口：配置页。主页面不再放第二个「修改口令」按钮。
        code_box = ttk.LabelFrame(tab, text="远程应答口令")
        code_box.pack(fill="x", padx=10, pady=8)
        code_row = tk.Frame(code_box)
        code_row.pack(fill="x", padx=8, pady=(8, 2))
        tk.Label(code_row, text="新口令", font=("Microsoft YaHei UI", 9)).pack(side="left")
        self.code_var = tk.StringVar()
        ttk.Entry(code_row, textvariable=self.code_var, width=16,
                  show="•").pack(side="left", padx=(6, 8))
        ttk.Button(code_row, text="保存", command=self.on_save_code).pack(side="left")
        ttk.Button(code_row, text="应答与关机设置", command=self.on_remote_options).pack(side="left",padx=6)
        ttk.Button(code_row, text="测试远程应答", command=self.on_remote_test).pack(side="left")
        hint = "口令已设置。" if auth.usable(initial.get("reply_code")) else "尚未设置口令，远程应答不可用。"
        self.code_state = self._wrapped_label(code_box, hint)
        self.code_state.pack(fill="x", padx=8, pady=4)
        tk.Label(code_box, text="本机解锁会确认有效期内的报警并撤防。远程确认请直接回复原报警邮件，只填 4–8 位数字口令。取消关机请回复对应预警。",
                 font=("Microsoft YaHei UI", 9), fg="#777",
                 anchor="w", wraplength=560, justify="left").pack(fill="x", padx=8, pady=(0, 8))

        # 本机口令：与远程口令并列的第二条撤防通道，用单键而不是邮件。
        key_box = ttk.LabelFrame(tab, text="本机解除键")
        key_box.pack(fill="x", padx=10, pady=8)
        key_row = tk.Frame(key_box)
        key_row.pack(fill="x", padx=8, pady=(8, 2))
        tk.Label(key_row, text="按键已隐藏",
                 font=("Microsoft YaHei UI", 9)).pack(side="left")
        ttk.Button(key_row, text="设置新键…",
                   command=self.on_set_local_key).pack(side="left", padx=(8, 0))
        self.local_key_state = self._wrapped_label(key_box, "")
        self.local_key_state.pack(fill="x", padx=8, pady=4)
        tk.Label(key_box,
                 text="按一次即可解除保护，默认 Delete。锁屏后请用 Windows 解锁。修改需验证 Windows 密码。",
                 font=("Microsoft YaHei UI", 9), fg="#777",
                 anchor="w", wraplength=560, justify="left").pack(fill="x", padx=8, pady=(0, 8))

        mail_box = ttk.LabelFrame(tab, text="邮件通知")
        mail_box.pack(fill="x", padx=10, pady=8)
        mail_row = tk.Frame(mail_box)
        mail_row.pack(fill="x")
        ttk.Button(mail_row, text="邮箱设置…",
                   command=self.on_mail_settings).pack(side="left", padx=8, pady=8)
        self.mail_smtp_chip = tk.Label(mail_row, text="发送 未配置", padx=8, pady=2, bd=0,
                                       font=("Microsoft YaHei UI", 9), bg="#eceff1", fg="#546e7a")
        self.mail_smtp_chip.pack(side="left", padx=(0, 4))
        self.mail_imap_chip = tk.Label(mail_row, text="接收 未配置", padx=8, pady=2, bd=0,
                                       font=("Microsoft YaHei UI", 9), bg="#eceff1", fg="#546e7a")
        self.mail_imap_chip.pack(side="left")
        self.mail_hint = self._wrapped_label(mail_box, "")
        self.mail_hint.pack(fill="x", padx=10, pady=(0, 8))

        beep_box = ttk.LabelFrame(tab, text="报警声音")
        beep_box.pack(fill="x", padx=10, pady=8)
        beep_row = tk.Frame(beep_box)
        beep_row.pack(fill="x")
        self.beep_var = tk.StringVar(value=self._beep_label())
        self.beep_btn = tk.Menubutton(beep_row, textvariable=self.beep_var, width=36,
                                      relief="raised", anchor="w",
                                      font=("Microsoft YaHei UI", 9))
        self.beep_menu = tk.Menu(self.beep_btn, tearoff=0,
                                 postcommand=self._refresh_beep_menu)
        self.beep_btn.configure(menu=self.beep_menu)
        self.beep_btn.pack(anchor="w", padx=8, pady=8)
        tk.Label(beep_row, text="音量", font=("Microsoft YaHei UI", 9)).pack(
            side="left", padx=(2, 2))
        cur_vol = beepmod._norm_volume(initial.get("alarm_beep_volume", 30))
        self.vol_var = tk.StringVar(value="%d%%" % cur_vol)
        self.vol_btn = tk.Menubutton(beep_row, textvariable=self.vol_var, width=6,
                                     relief="raised", font=("Microsoft YaHei UI", 9))
        self.vol_menu = tk.Menu(self.vol_btn, tearoff=0)
        for v in sorted(set(range(10, 101, 10)) | {cur_vol}):
            self.vol_menu.add_radiobutton(label="%d%%" % v, variable=self.vol_var,
                                          value="%d%%" % v,
                                          command=lambda n=v: self._on_beep_volume(n))
        self.vol_btn.configure(menu=self.vol_menu)
        self.vol_btn.pack(side="left", pady=8)
        self.beep_test = ttk.Button(beep_row, text="测试警报声", command=self.on_test_beep)
        self.beep_test.pack(side="left", padx=12, pady=6)
        self.beep_hint = self._wrapped_label(beep_box, "")
        self.beep_hint.pack(fill="x", padx=8, pady=(0, 8))

        test_box = ttk.LabelFrame(tab, text="测试邮件")
        test_box.pack(fill="x", padx=10, pady=(0, 10))
        self.test_button = ttk.Button(test_box, text="发送测试邮件…", command=self.on_test_notify)
        self.test_button.pack(side="left", padx=8, pady=8)
        self._write_controls.append(self.test_button)
        self.test_hint = tk.Label(test_box, text="", font=("Microsoft YaHei UI", 9), fg="#666")
        self.test_hint.pack(side="left", padx=8)

        test_box.pack_configure(after=mail_box)

        for frame in (code_box, key_box, mail_box, beep_box):
            stack = list(frame.winfo_children())
            while stack:
                w = stack.pop()
                if isinstance(w, (ttk.Button, ttk.Entry, tk.Menubutton)):
                    self._write_controls.append(w)
                stack.extend(w.winfo_children())
        self._sound_buttons = (self.beep_btn, self.vol_btn, self.beep_test)
        self._generic_controls = [w for w in self._write_controls + self._lock_controls
                                  if w not in self._device_controls + self._sound_buttons]
        self._bind_wheel_tree(tab, canvas)

    def _history_bar(self, parent, page):
        bar = ttk.Frame(parent)
        label = ttk.Label(bar, text="正在读取历史…")
        label.pack(side='left', fill='x', expand=True)
        reset = ttk.Button(bar, text="最近一次", command=lambda: self._expand_history(page, 'reset'))
        reset.pack(side='right', padx=(4, 0))
        all_button = ttk.Button(bar, text="全部记录", command=lambda: self._expand_history(page, 'all'))
        all_button.pack(side='right', padx=(4, 0))
        more = ttk.Button(bar, text="再展开 5 次", command=lambda: self._expand_history(page, 'more'))
        more.pack(side='right', padx=(4, 0))
        self._history_controls[page] = (bar, label, more, all_button, reset)
        return bar

    def _expand_history(self, page, action):
        assert page == "devices"
        current = self._history_limits[page]
        self._history_limits[page] = (1 if action == 'reset' else None if action == 'all'
                                      else (current or 1) + 5)
        self._history_revisions[page] += 1
        self._history_controls[page][1].configure(text="正在读取历史…")
        if action == 'reset':
            self.device_tree.yview_moveto(0)
        self._request_refresh(devices=True)

    def _set_history_meta(self, page, meta):
        self._history_meta[page] = meta
        if page == "events":
            issues = len(meta["errors"]) + meta["invalid_lines"]
            hint = "全部 %d 次保护" % meta["total"]
            hint += (" · %d 处读取异常" % issues if issues else " · 每页 50 条")
            _set_changed(self.history_hint, text=hint, foreground="#93370D" if issues else "#526478")
            return
        bar, label, more, all_button, reset = self._history_controls[page]
        shown, total = meta['shown'], meta['total']
        text = ("最近一次" if self._history_limits[page] == 1 else
                "全部记录" if self._history_limits[page] is None else "已展开")
        text += " · %d/%d 次保护" % (shown, total)
        if page == 'devices':
            text += ' · %d 次接入' % len(self._recent)
        if meta['errors']:
            text += " · %d 个日志读取失败" % len(meta['errors'])
        if meta['invalid_lines']:
            text += " · 跳过 %d 条损坏记录" % meta['invalid_lines']
        _set_changed(label, text=text)
        _set_changed(more, state='normal' if meta['more'] else 'disabled')
        _set_changed(all_button, state='normal' if meta['more'] else 'disabled')
        _set_changed(reset, state='disabled' if self._history_limits[page] == 1 else 'normal')

    def _device_view_changed(self):
        self._render_device_list()
        if self.device_view.get() == 'recent':
            self._request_refresh(devices=True)

    def _build_device_tab(self, nb: ttk.Notebook) -> None:
        tab = ttk.Frame(nb, padding=(12, 6))
        nb.add(tab, text="设备")
        toolbar = ttk.Frame(tab)
        toolbar.pack(fill="x", pady=(0, 8))
        self.device_view = tk.StringVar(value="connected")
        for title, key in (("当前连接", "connected"), ("已豁免", "trusted"), ("历史接入", "recent")):
            ttk.Radiobutton(toolbar, text=title, variable=self.device_view, value=key,
                            command=self._device_view_changed).pack(side="left", padx=(0, 12))
        self.scan_button = ttk.Button(toolbar, text="刷新设备", command=self._scan_devices)
        self.scan_button.pack(side="right")
        search = ttk.Frame(tab)
        search.pack(fill="x", pady=(0, 4))
        self.device_context = self._wrapped_label(search, "")
        self.device_context.pack(side="right", padx=(12, 0))
        ttk.Label(search, text="查找设备").pack(side="left", padx=(0, 8))
        self.device_search = tk.StringVar()
        ttk.Entry(search, textvariable=self.device_search).pack(side="left", fill="x", expand=True)
        self.device_search.trace_add("write", self._schedule_device_filter)
        self.device_history_scope = self._history_bar(tab, 'devices')
        self.device_status = self._wrapped_label(tab, "切换到设备页后自动读取，无需先启用保护。")
        self.device_status.pack(fill="x", pady=(0, 5))
        self.device_tree = self._tree(tab, ("name", "kind", "connection", "status"), ("设备 / 备注名", "实际功能", "连接位置", "豁免状态"), height=6)
        self.device_tree.column("name", width=280, minwidth=160)
        self.device_tree.column("kind", width=210, minwidth=130)
        self.device_tree.column("status", width=110, minwidth=90)
        self.device_tree.column("connection", width=150, minwidth=100)
        self.device_tree.tag_configure("stripe", background="#F2F6F9")
        self.device_tree.bind("<<TreeviewSelect>>", self._device_selected)
        self.device_tree.bind("<MouseWheel>", self._device_wheel)
        footer = ttk.Frame(tab)
        footer.pack(fill="x", side="bottom", before=self.device_tree.master, pady=(2, 0))
        self.device_detail = self._wrapped_label(footer, "选择设备以查看详情。")
        self.device_detail.pack(fill="x", pady=(0, 6))
        self.device_add = ttk.Button(footer, text="豁免所选设备", command=self.on_add_connected)
        self.device_add.pack(side="left")
        self.device_remove = ttk.Button(footer, text="取消所选豁免…", command=self.on_remove_device)
        self.device_remove.pack(side="left", padx=8)
        self.device_rename = ttk.Button(footer, text="重命名…", command=self.on_rename_device)
        self.device_rename.pack(side="left")
        self.device_technical = ttk.Button(footer, text="技术详情…", command=self._show_device_details)
        self.device_technical.pack(side='left', padx=8)
        ttk.Button(footer, text="手动添加标识…", command=self.on_manual_device).pack(side="right")
        self._device_controls = (self.device_add, self.device_remove, self.device_rename)
        self._write_controls.extend(self._device_controls)

    def _device_wheel(self, event):
        # One scrolling surface, including high-resolution wheel deltas.
        self._wheel_remainder += event.delta
        units = int(self._wheel_remainder / 120)
        self._wheel_remainder -= units * 120
        if units:
            self.device_tree.yview_scroll(-units * 3, "units")
        return "break"

    def _scan_devices(self) -> None:
        self._inventory_requested = True
        self._request_refresh(devices=True)

    def _schedule_device_filter(self, *_):
        if self._device_search_job:
            self.root.after_cancel(self._device_search_job)
        def apply_filter():
            self._device_search_job = None
            if not self._closed:
                self._render_device_list()
        self._device_search_job = self.root.after(135, apply_filter)
    def _render_device_list(self) -> None:
        mode = self.device_view.get()
        if self._device_values.get('mode') != mode:
            if mode == 'recent':
                self.device_status.pack_forget()
                self.device_history_scope.pack(fill='x', pady=(0, 6), before=self.device_tree.master)
            else:
                self.device_history_scope.pack_forget()
                self.device_status.pack(fill='x', pady=(0, 5), before=self.device_tree.master)
            self.device_tree.heading('connection', text='接入时间' if mode == 'recent' else '连接位置')
            # Keep the full arrival timestamp readable at the minimum window
            # size. Change widths only when switching views, not every refresh.
            widths = {'name': 220, 'kind': 100, 'connection': 190} if mode == 'recent' else {
                'name': 280, 'kind': 210, 'connection': 150}
            for column, width in widths.items():
                self.device_tree.column(column, width=width, minwidth=90 if column == 'kind' else 150)
            self._device_values['mode'] = mode
        trusted = self._trusted
        trusted_lower = [x.lower() for x in trusted]
        rows = []
        seen = set()
        for item in self._connected:
            paths = item['interfaces']
            matches = [any(v in path.lower() for v in trusted_lower if v) for path in paths]
            state = "已豁免" if all(matches) else "部分豁免" if any(matches) else "未豁免"
            if mode == "connected" or (mode == "trusted" and any(matches)):
                group = self._device_groups.get(item['id'], {})
                display_name = group.get('name') or item['name']
                rows.append(dict(item, name=display_name, original_name=item.get('system_name') or item['name'], system_kind=item.get('kind', ''), kind=item.get('kind') or " / ".join(item['categories']), status=state,
                                 remove_paths=[v for v in trusted if any(v.lower() in p.lower() for p in paths)]))
                if mode == "trusted":
                    seen.update(v for v in trusted if any(v.lower() in p.lower() for p in paths))
        if mode == "trusted":
            for key, item in self._device_groups.items():
                paths = [p for p in item.get('interfaces', []) if p in trusted and p not in seen]
                if paths:
                    rows.append(dict(id=key, name=item['name'], interfaces=paths, kind=item.get('kind') or "已保存设备", connection="未连接", status="已豁免", remove_paths=paths))
                    seen.update(paths)
            for name in trusted:
                if name not in seen:
                    rows.append(dict(id=name, name=device_label(name), interfaces=[name], kind="手动 / 历史标识", status="已豁免", remove_paths=[name]))
        elif mode == "recent":
            for item in self._recent:
                row = dict(item) if isinstance(item, dict) else dict(id=item, name=device_label(item), interfaces=[item], kind='历史接入')
                name = row['interfaces'][0]
                group = self._device_groups.get(row['id'], {})
                row.update(name=group.get('name') or row['name'],
                           status='已豁免' if any(v in name.lower() for v in trusted_lower if v) else '未豁免',
                           remove_paths=[v for v in trusted if v.lower() in name.lower()])
                rows.append(row)
        query = self.device_search.get().strip().casefold()
        for row in rows:
            row['kind'] = device_kind(row['id'], row['kind'])
            row['connection'] = connection_label(row.get('connection', ''))
        if query:
            rows = [r for r in rows if query in (r['name']+' '+r['kind']+' '+r['id']+' '+r.get('session', '')+' '+r.get('connection', '')).casefold()]
        if mode == 'recent' and self._history_meta['devices']:
            self._set_history_meta('devices', self._history_meta['devices'])
        if rows != self._device_values.get('rows'):
            selection = self.device_tree.selection()
            chosen = self._device_rows.get(selection[0], {}) if selection and hasattr(self, '_device_rows') else {}
            keep = chosen.get('history_id') or chosen.get('id')
            # Reuse existing Treeview slots, including focus and scroll position.
            tree = self.device_tree
            old = getattr(self, "_device_rows", {})
            self._device_rows = {str(i): row for i, row in enumerate(rows)}
            if len(rows) < len(old):
                tree.delete(*(str(i) for i in range(len(rows), len(old))))
            target = None
            for key, row in self._device_rows.items():
                if old.get(key) != row:
                    values = (row["name"], row["kind"], row.get("connection") or "历史标识", row["status"])
                    if key in old:
                        tree.item(key, values=values)
                    else:
                        tree.insert("", "end", iid=key, tags=("stripe",) if int(key) % 2 else (), values=values)
                if (row.get("history_id") or row["id"]) == keep:
                    target = key
            if selection and target != selection[0]:
                if target is None:
                    tree.selection_remove(*tree.selection())
                    tree.focus("")
                else:
                    tree.selection_set(target)
                    tree.focus(target)
            self._device_values['rows'] = rows
        if not self._device_scan_busy and self._device_error:
            _set_changed(self.device_status, text="读取当前设备失败：%s；请点击刷新重试。" % self._device_error)
        elif not self._device_scan_busy:
            title = {"connected": "当前可热插拔设备", "trusted": "已豁免设备", "recent": "历史接入记录"}[mode]
            empty = "。可查看更早的保护记录。" if mode == 'recent' else "。可连接设备后点击刷新。"
            _set_changed(self.device_status, text="%s：%d 项%s" % (title, len(rows), "；可按名称、标识或时间查找。" if rows else empty))
        self._device_selected()

    def _device_selected(self, _event=None) -> None:
        selection = self.device_tree.selection()
        row = getattr(self, '_device_rows', {}).get(selection[0]) if selection else None
        snap = self._last_snapshot or {}
        editable = not (self._busy or self._state_unknown or snap.get("armed") or snap.get("config_problem"))
        _set_changed(self.device_add, state="normal" if editable and row and row['status'] != '已豁免' else "disabled")
        _set_changed(self.device_remove, state="normal" if editable and row and row['remove_paths'] else "disabled")
        _set_changed(self.device_rename, state="normal" if editable and row else "disabled")
        _set_changed(self.device_technical, state='normal' if row else 'disabled')
        if row:
            detail = "%s · %s\n%s · %d 个接口" % (row['name'], row['kind'], row.get('connection') or '历史连接', len(row['interfaces']))
            if row.get('session'):
                detail += '\n' + session_label(row['session'])
            _set_changed(self.device_detail, text=detail)
        else:
            _set_changed(self.device_detail, text="请选择设备。当前连接列表仅包含可移除的存储、输入及手机相机类设备；不会列出整机内部硬件。")

    def _show_device_details(self):
        selection = self.device_tree.selection()
        row = self._device_rows.get(selection[0]) if selection else None
        if not row:
            return
        dialog = tk.Toplevel(self.root)
        dialog.title('设备技术详情')
        dialog.transient(self.root)
        fit_window(dialog, 700, 460, 500, 320)
        ttk.Label(dialog, text='完整标识仅用于排查问题，不会修改设备或豁免设置。', padding=10).pack(anchor='w')
        text = tk.Text(dialog, wrap='word', font=('Consolas', 10))
        scrollbar = ttk.Scrollbar(dialog, command=text.yview)
        text.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side='right', fill='y')
        text.pack(fill='both', expand=True)
        text.insert('1.0', json.dumps(scrub(row), ensure_ascii=False, indent=2))
        text.configure(state='disabled')

    def on_rename_device(self) -> None:
        if self._busy or sc.load_state().get('armed'):
            return
        selection = self.device_tree.selection()
        row = self._device_rows.get(selection[0]) if selection else None
        if not row:
            return
        value = simpledialog.askstring("设备备注名", "输入你容易识别的名称，例如“桌面鼠标”或“键盘接收器”：", initialvalue=row['name'], parent=self.root)
        if not value or not value.strip():
            return
        wl = sc.read_json(sc.WHITELIST_PATH, default={}) or {}
        groups = dict(wl.get('device_groups') or {})
        previous = groups.get(row['id'], {})
        groups[row['id']] = dict(previous, name=value.strip()[:80], interfaces=row['interfaces'], kind=row['kind'],
                                detected_kind=row.get('system_kind') or previous.get('detected_kind', ''), connection=row.get('connection', ''))
        wl['device_groups'] = groups
        sc.write_json_atomic(sc.WHITELIST_PATH, wl)
        self._device_groups = groups
        self._render_device_list()
        self._notice("已保存设备备注名。备注不会自动改变豁免状态。")

    def on_add_connected(self) -> None:
        if self._busy or sc.load_state().get('armed'):
            self._notice("请先解除保护再修改设备豁免。", True)
            return
        selection = self.device_tree.selection()
        row = self._device_rows.get(selection[0]) if selection else None
        if not row:
            return
        mark_console_action()
        if self.device_view.get() == 'connected':
            try:
                fresh = inventory.connected_devices()
            except Exception as exc:
                self._notice("设备复核失败：%s；请刷新后重试。" % exc, True)
                return
            device = next((d for d in fresh if d['id'] == row['id']), None)
            if not device:
                self._notice("设备已拔出或发生变化，请刷新后重新选择。", True)
                self._scan_devices()
                return
            result = trust_connected_device(device)
        else:
            result = add_device(row['interfaces'][0])
        self._notice("已豁免所选设备，下次接入时按此白名单识别。" if result.get('ok') else str(result.get('error')), not result.get('ok'))
        self._scan_devices()

    def on_manual_device(self) -> None:
        if self._busy or sc.load_state().get('armed'):
            self._notice("请先解除保护再修改设备豁免。", True)
            return
        value = simpledialog.askstring("手动添加设备标识", "通常直接从当前连接列表选择即可。若已知完整设备标识，请填写：", parent=self.root)
        if value:
            result = add_device(value)
            self._notice("设备标识已添加。" if result.get('ok') else str(result.get('error')), not result.get('ok'))
            self._scan_devices()

    def _build_event_tab(self, nb: ttk.Notebook) -> None:
        tab = ttk.Frame(nb)
        nb.add(tab, text="活动记录")
        bar = tk.Frame(tab)
        bar.pack(fill="x", padx=8, pady=(8, 0))
        tools = ttk.Frame(bar)
        tools.pack(fill="x", pady=(0, 5))
        self.show_all_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(tools, text="包含后台运行记录", variable=self.show_all_var,
                        command=self._render_events).pack(side="left")
        ttk.Button(tools, text="打开证据目录", command=self.on_open_evidence).pack(side="right")
        self.history_hint = ttk.Label(tools, text="正在读取全部保护周期…", foreground="#526478")
        self.history_hint.pack(side="left", padx=10)
        pager = ttk.Frame(bar)
        pager.pack(fill="x", pady=(0, 2))
        self._page_info = ttk.Label(pager, text="正在读取记录…", foreground="#173E50")
        self._first = ttk.Button(pager, text="首页", width=5, command=lambda: self._move_events(-self._event_page))
        self._newer = ttk.Button(pager, text="上一页", width=7, command=lambda: self._move_events(-1))
        self._older = ttk.Button(pager, text="下一页", width=7, command=lambda: self._move_events(1))
        self._last = ttk.Button(pager, text="末页", width=5, command=lambda: self._move_events(len(self._timeline_entries)))
        for button in (self._last, self._older, self._newer, self._first):
            button.configure(state="disabled")
            button.pack(side="right", padx=(4,0))
        self._page_info.pack(side="left", fill="x", expand=True)

        actions = ttk.Frame(bar)
        actions.pack(fill="x", pady=(4, 0))
        self._pick_all = ttk.Checkbutton(actions, text="全选本页", command=self._select_events)
        self._pick_all.pack(side="left")
        self._remove_selected = ttk.Button(actions, text="删除所选（0）", command=self._remove_events)
        self._remove_selected.pack(side="left", padx=8)
        self._clear_events = ttk.Button(actions, text="清空当前列表", command=lambda: self._remove_events(True))
        self._clear_events.pack(side="right")
        self._restore_events = ttk.Button(actions, text="恢复全部", command=lambda: self._remove_events(restore=True))
        self._restore_events.pack(side="right", padx=8)
        self._sync_picks()
        wrap = tk.Frame(tab)
        wrap.pack(fill="both", expand=True, padx=8, pady=8)
        self.events_text = tk.Text(wrap, height=12, wrap="word", bd=0, relief="flat",
                                   font=("Microsoft YaHei UI", 10), bg="#FFFFFF", padx=12, pady=10,
                                   spacing1=2, spacing3=3,
                                   state="disabled", cursor="arrow", exportselection=False)
        self.events_text.bind("<Double-Button-1>", self._copy_event_record)
        self.events_text.bind("<Control-Next>", lambda e: self._move_events(1))
        self.events_text.bind("<Control-Prior>", lambda e: self._move_events(-1))
        self.events_text.bind("<Triple-Button-1>", lambda _e: "break")
        sb = ttk.Scrollbar(wrap, orient="vertical", command=self.events_text.yview)
        self.events_text.configure(yscrollcommand=sb.set)
        self.events_text.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        for tag, fg, bold in (
                ("time", "#90a4ae", False),
                ("danger", "#b71c1c", True),
                ("warn", "#e65100", True),
                ("ok", "#1b5e20", True),
                ("info", "#37474f", True),
                ("muted", "#78909c", False),
                ("detail", "#607d8b", False)):
            self.events_text.tag_configure(
                tag, foreground=fg,
                font=("Microsoft YaHei UI", 9, "bold" if bold else "normal"))
        self.events_text.tag_configure('session', foreground='#40546b',
                                       font=('Microsoft YaHei UI', 10, 'bold'))
        self.events_text.tag_configure('technical', foreground='#607080', font=('Consolas', 9))

    # ---------------------------------------------------------- 刷新
    def _tab_changed(self, _event):
        selected = self.nb.index(self.nb.select())
        if selected == self._selected_tab:
            return
        self._selected_tab = selected
        if not self._suspended:
            self.refresh_now()
            self._schedule_tick()

    def _unmapped(self, event):
        if self._closed or event.widget is not self.root:
            return
        self._suspended = True
        self._state_unknown = True
        self._pending.clear()
        self._snapshot_number += 1  # a pre-minimize read cannot re-enable controls on restore
        if self._desktop:
            self._desktop.passive = True
        for name in ("_tick_after", "_change_after"):
            handle = getattr(self, name)
            if handle:
                self.root.after_cancel(handle)
                setattr(self, name, None)

    def _mapped(self, event):
        if self._closed or event.widget is not self.root or not self._suspended:
            return
        self._suspended = False
        self._last_render = None
        # Don't enable a stale control if the protection state changed while hidden.
        for widget in (self.btn_arm, self.btn_immediate, self.btn_disarm, *self._write_controls, *self._lock_controls):
            widget.configure(state="disabled")
        self._mail_checked_at = None
        self._tick()

    def _changed(self, _event=None):
        # One redraw per burst of atomic replaces. Continuous writes cannot
        # defer an update indefinitely. The timer survives notification failure.
        if self._closed or self._suspended or self._change_after:
            return
        def update():
            self._change_after = None
            if not self._closed and not self._suspended:
                self.refresh_now()
        self._change_after = self.root.after(120, update)

    def _schedule_tick(self):
        if self._closed or self._suspended:
            return
        if self._tick_after:
            self.root.after_cancel(self._tick_after)
        selected = self.nb.index(self.nb.select())
        armed = bool((self._last_snapshot or {}).get("armed"))
        if self._desktop:
            self._desktop.passive = armed
        if armed or self._busy:
            delay = self.REFRESH_MS
        elif not self._last_snapshot or self._refresh_problem or selected in (1,3):
            delay = self.DISARMED_REFRESH_MS
        elif self._desktop and self._desktop.change:
            delay = self.WATCHED_REFRESH_MS
        else:
            delay = self.DISARMED_REFRESH_MS
        self._tick_after = self.root.after(delay, self._tick)

    def _expect_result(self):
        if getattr(self, "root", None) is None or self._closed or getattr(self, "_polling", False):
            return
        if not getattr(self, "_poll_after", None):
            self._poll_after = self.root.after(getattr(self, "_poll_delay", 15), self._poll_results)

    def refresh_now(self) -> None:
        selected = self.nb.index(self.nb.select())
        self._request_refresh(events=selected == 3, devices=selected == 1, mail_info=True)

    def _request_refresh(self, events=False, devices=False, mail_info=False) -> None:
        if self._closed or getattr(self, "_suspended", False):
            return
        self._expect_result()
        self._pending.add("snapshot")
        for key, wanted in (("events", events), ("devices", devices), ("mail", mail_info)):
            if wanted:
                self._pending.add(key)
        if self._refreshing:
            if time.monotonic() - self._refresh_started >= 2 and not self._side_snapshot_busy:
                self._side_snapshot_busy = True
                self._snapshot_number += 1
                newer = self._snapshot_number
                def lightweight():
                    try:
                        current = snapshot()
                    except Exception:
                        current = None
                    self._results.put(("heartbeat_view", (newer, current)))
                threading.Thread(target=lightweight, daemon=True).start()
            return
        self._snapshot_number += 1
        number = self._snapshot_number
        self._refresh_started = time.monotonic()
        requested = self._pending.copy()
        self._pending.clear()
        include_all = self.show_all_var.get()
        hidden = getattr(self, "_hidden_events", frozenset())
        mail_revision = self._mail_revision
        history_limits = dict(self._history_limits)
        history_revisions = dict(self._history_revisions)
        identity_devices = list(self._identity_devices)
        scan_names = 'events' in requested and time.monotonic() - self._identity_at > 30
        scan = "devices" in requested and (self._inventory_requested or time.monotonic()-self._inventory_at > 5)
        if scan and (self._inventory_requested or (self._inventory_at == float("-inf") and not self._device_error)):
            # Keep the last good list and status stable during automatic scans.
            self._inventory_requested = False
            self._device_scan_busy = True
            self.scan_button.configure(state="disabled")
            _set_changed(self.device_status, text="正在读取当前连接的可热插拔设备…")
        self._refreshing = True
        def work():
            try:
                snap = snapshot()
            except Exception as exc:
                self._results.put(("refresh_error", (number, type(exc).__name__)))
                return
            result = {"number": number, "snapshot": snap, "history": {}, "history_revisions": history_revisions,
                      "mail_revision": mail_revision}
            try:
                if "events" in requested or "devices" in requested:
                    self._results.put(("base", (number, snap)))
                    result["base_sent"] = True
                need_inventory = bool({"devices", "events"} & requested)
                wl = (sc.read_json(sc.WHITELIST_PATH, default={}) or {}) if need_inventory else {}
                discovered, inventory_error = None, None
                if scan or scan_names:
                    try:
                        discovered = inventory.connected_devices()
                        result['identity_devices'] = discovered
                    except Exception as exc:
                        inventory_error = str(exc)
                if need_inventory:
                    groups = wl.get("device_groups") or {}
                    devices_now = discovered if discovered is not None else identity_devices
                    names = DeviceNames(groups, devices_now)
                    name_key = (groups, devices_now)
                if "events" in requested:
                    result["events"], result["history"]["events"] = self._history_reader.projected_page(
                        snap["session"], history_limits["events"], "events", (include_all, hidden, name_key),
                        lambda page: history_timeline(page, include_all=include_all, device_names=names, hidden=hidden))
                if "devices" in requested:
                    recent, result["history"]["devices"] = self._history_reader.projected_page(
                        snap["session"], history_limits["devices"], "devices", name_key,
                        lambda page: history_devices(page, device_names=names))
                    result["devices"] = (list_devices(), recent, discovered if scan else None,
                                         groups, inventory_error if scan else None)
                if "mail" in requested:
                    result["mail"] = mail_summary()
                self._results.put(("refresh", result))
            except Exception as exc:
                result["panel_error"] = type(exc).__name__
                self._results.put(("refresh", result))
        threading.Thread(target=work, daemon=True).start()

    def _refresh_failed(self):
        self._last_render = None
        self._state_unknown = True
        self._refresh_problem = "无法读取当前状态，已暂停修改。请检查文件后按 F5 刷新。"
        self._notice(self._refresh_problem, True)
        _set_changed(self.refresh_status, text="刷新失败", fg="#9B241C")
        _set_changed(self.header, bg="#813A28")
        _set_changed(self.state_label, text="保护状态未知", bg="#813A28")
        _set_changed(self.sub_label, text="下方为上次读取的内容，当前状态尚未确认。", bg="#813A28")
        for widget in (self.btn_arm, self.btn_immediate, self.btn_disarm, *self._write_controls, *self._lock_controls):
            _set_changed(widget, state="disabled")
        for key in self.health_labels:
            self._chip(key, "待刷新", "idle")

    def _poll_results(self) -> None:
        self._poll_after = None
        if self._closed:
            return
        self._polling = True
        previous = self._auto_mode()
        try:
            while True:
                kind, value = self._results.get_nowait()
                if kind in ("base", "heartbeat_view"):
                    if kind == "heartbeat_view":
                        self._side_snapshot_busy = False
                    number, snap = value
                    if number == self._snapshot_number:
                        if snap is None:
                            self._refresh_failed()
                        else:
                            self._last_snapshot = snap
                            self._render_snapshot(snap)
                    continue
                if kind in ("refresh", "refresh_error"):
                    self._refreshing = False
                    if getattr(self, "_suspended", False):
                        self._device_scan_busy = False
                        _set_changed(self.scan_button, state="normal")
                        continue
                    if kind == "refresh_error":
                        failed_number, reason = value
                        if failed_number != self._snapshot_number:
                            self._device_scan_busy = False
                            _set_changed(self.scan_button, state="normal")
                            if self._pending:
                                self._request_refresh()
                            continue
                        self._refresh_failed()
                        self._device_scan_busy = False
                        _set_changed(self.scan_button, state="normal")
                    else:
                        if value.get("number") != self._snapshot_number and (
                                self._state_unknown or not self._last_snapshot or self._last_snapshot.get("session") != value["snapshot"].get("session")):
                            self._device_scan_busy = False
                            _set_changed(self.scan_button, state="normal")
                            self._request_refresh()
                            continue
                        if value.get("number") == self._snapshot_number:
                            if self._refresh_problem and self.feedback.cget("text") == self._refresh_problem:
                                self._notice("已恢复刷新")
                            self._refresh_problem = ""
                        if value.get("panel_error"):
                            self._refresh_problem = "部分面板未更新（%s），按 F5 重试。" % value["panel_error"]
                            self._notice(self._refresh_problem, True)
                            self._device_scan_busy = False
                            _set_changed(self.scan_button, state="normal")
                        session = value['snapshot']['session']
                        if self._history_session is not None and session != self._history_session:
                            for page in self._history_limits:
                                self._history_limits[page] = 1 if page == "devices" else None
                                self._history_revisions[page] += 1
                                if page in value or self._selected_tab == {"events": 3, "devices": 1}[page]:
                                    self._pending.add(page)
                            self._event_page = 0
                            self._cancel_event_action()
                        self._history_session = session
                        if 'identity_devices' in value:
                            self._identity_devices = value['identity_devices']
                            self._identity_at = time.monotonic()
                        if value.get("number") == self._snapshot_number:
                            self._last_snapshot = value["snapshot"]
                        if "mail" in value and value.get("mail_revision") == self._mail_revision:
                            self._mail_checked_at = time.monotonic()
                            changed = self._mail_status != value["mail"]
                            if changed or (self._last_render is None) or self._last_local_only != bool(value["snapshot"].get("local_only")):
                                self._refresh_mail_hint(value["mail"], render=False)
                                self._last_local_only = bool(value["snapshot"].get("local_only"))
                            if value.get("base_sent") and changed:
                                self._render_home(self._last_snapshot)
                        if not value.get("base_sent") and value.get("number") == self._snapshot_number:
                            self._render_snapshot(value["snapshot"])
                        fresh = {page for page in ('events', 'devices') if
                                 value.get('history_revisions', {}).get(page) == self._history_revisions[page]}
                        for page, meta in value.get('history', {}).items():
                            if page in fresh:
                                self._set_history_meta(page, meta)
                        if "events" in value and 'events' in fresh:
                            reset = self._filter_pending
                            if reset:
                                self._event_page = 0
                                self._filter_pending = False
                            self._display_events(value["events"])
                            if reset:
                                self.events_text.yview_moveto(0)
                                self._sync_picks()
                        if "devices" in value and 'devices' in fresh:
                            if value["devices"][2] is not None:
                                self._inventory_at = time.monotonic()
                            self._display_devices(*value["devices"])
                    if self._pending:
                        self._request_refresh()
                elif kind == "action":
                    self._finish(*value)
        except queue.Empty:
            pass
        finally:
            self._polling = False
            if not self._closed:
                waiting = self._refreshing or getattr(self, "_busy", False) or getattr(self, "_side_snapshot_busy", False)
                if waiting or not self._results.empty():
                    self._poll_delay = min(150, getattr(self, "_poll_delay", 15) * 2)
                    self._expect_result()
                else:
                    self._poll_delay = 15
                if previous != self._auto_mode() and hasattr(self, "nb"):
                    self._schedule_tick()

    def _auto_mode(self):
        snap = getattr(self, "_last_snapshot", None)
        return bool(snap), bool((snap or {}).get("armed")), bool(getattr(self, "_refresh_problem", "")), bool(getattr(self, "_busy", False))

    def _tick(self) -> None:
        self._tick_after = None
        if self._closed or self._suspended:
            return
        # Account readiness may involve DPAPI. The health of the active
        # transport still comes from every snapshot. F5, settings updates,
        # tab switches and directory changes always request a fresh summary.
        tab = self.nb.index(self.nb.select())
        mail_due = (self._mail_checked_at is None or time.monotonic() - self._mail_checked_at >= 30
                    or (not (self._last_snapshot or {}).get("armed") and
                        not (self._desktop and self._desktop.change)))
        self._request_refresh(events=tab == 3, devices=tab == 1, mail_info=mail_due)
        self._schedule_tick()

    def _render_snapshot(self, snap):
        if getattr(self, "_suspended", False):
            self._last_render = None
            return
        if not hasattr(self, "_last_render"):
            return self._render(snap)
        # Only display-relevant time changes invalidate the view. Keep the live
        # snapshot intact, including exact ages for diagnostics and state checks.
        fields = dict(snap)
        fields.pop("checked_at", None)
        if not snap.get("armed"):
            for name in ("elapsed", "expire_left", "heartbeat_age", "brain_age"):
                fields.pop(name, None)
            age = snap.get("watchdog_age")
            fields["watchdog_age"] = None if age is None else age > 180
            fields["last_lock"] = {k: v for k, v in (snap.get("last_lock") or {}).items() if k != "age"}
            fields["incidents"] = bool(snap.get("incidents"))
        key = (fields, self._busy,
               self._mail_status, self._mail_test_status, self.device_view.get())
        if self._last_render == key:
            _set_changed(self.refresh_status, text="上次刷新  " + snap.get("checked_at", ""), fg="#43566B")
            return
        self._render(snap)
        self._last_render = key

    def _render(self, s: dict[str, Any]) -> None:
        self._last_render = None
        self._state_unknown = False
        armed, locked = s["armed"], s["locked"]
        if s.get("checked_at"):
            _set_changed(self.refresh_status, text="上次刷新  " + s["checked_at"], fg="#43566B")
        if s.get("config_problem") and not armed:
            bg, title = "#8C381C", "配置读取失败 · 暂不能启用保护"
        elif locked and armed:
            bg, title = "#922f2f", "保护已触发 · 屏幕已锁定"
        elif armed and s["core_starting"]:
            bg, title = "#8B5009", "哨兵启动中…"
        elif armed and not s["core_alive"]:
            bg, title = "#9A3E16", "保护状态待核实 · 核心无心跳"
        elif armed:
            if s["dry_run"]:
                bg, title = "#a85d00", "隔离演练中"
            elif not s.get("lock_enabled", True):
                bg, title = "#a85d00", "保护已启用 · 真实锁屏已关闭"
            else:
                bg, title = "#176344", "正在保护电脑"
        else:
            bg, title = "#253746", "未启用保护"
        _set_changed(self.header, bg=bg)
        _set_changed(self.state_label, text=title, bg=bg)

        parts = ["已启用 %s" % _fmt_dur(s["elapsed"])] if armed else ["启用后有 %d 秒离开时间，立即警戒可跳过倒计时。" % s.get("grace_seconds", 30)
            if s.get("grace_seconds", 30) > 0 else "已关闭离开倒计时。"]
        if armed and s["expire_left"] is not None:
            parts.append("剩余 %s" % _fmt_dur(s["expire_left"]))
        if s["dry_run"]:
            parts.append("隔离演练 · 无真实邮件与锁屏")
        elif not s.get("lock_enabled", True):
            parts.append("真实锁屏已关闭，其他动作按配置执行")
        _set_changed(self.sub_label, bg=bg, text="  ·  ".join(parts))
        for button in (self.btn_arm, self.btn_immediate, self.btn_disarm):
            visible = armed if button is self.btn_disarm else not armed
            if visible and not button.winfo_manager():
                button.pack(side="left", padx=(0, 8), before=self.refresh_button)
            elif not visible and button.winfo_manager():
                button.pack_forget()
        blocked = armed or self._busy or s.get("config_problem")
        for widget in self._generic_controls:
            _set_changed(widget, state="disabled" if blocked else "normal")
        for variable, value in ((self.lock_var, s.get("lock_enabled", True)),
                                (self.blackout_var, s.get("blackout_on_arm", False)),
                                (self.shutdown_var, s.get("shutdown_enabled", False)),
                                (self.siren_var, s.get("alarm_beep_enabled", False))):
            if variable.get() != bool(value):
                variable.set(bool(value))
        for key, var in self.photo_options.items():
            if var.get() != bool(s.get(key)):
                var.set(bool(s.get(key)))
        self._sound_controls(blocked)
        self._render_home(s)
        self._device_selected()
        _set_changed(self.settings_context, text="请先解除保护再修改设置。" if armed else "保护策略和音量会自动保存。")
        _set_changed(self.device_context, text="请先解除保护再修改设备豁免。" if armed else (
            "仅记录保护期间接入的设备。" if self.device_view.get() == "recent"
            else "仅豁免你信任的设备。"))
        for button in (self.btn_arm, self.btn_immediate):
            _set_changed(button, state="disabled" if armed or self._busy or s.get("config_problem") else "normal")
        _set_changed(self.btn_disarm, state="normal" if armed and not self._busy else "disabled")

        # 通道健康（胶囊徽标：一眼看出哪个环节有问题）
        ch = s["channels"] or {}
        mail = ch.get("mail") or {}
        if s["core_alive"]:
            core_txt = "在线"
        elif s["core_starting"]:
            core_txt = "启动中"
        elif not armed:
            core_txt = "未运行"
        elif not s["heartbeat_session_current"]:
            core_txt = "会话不匹配"
        elif not s["heartbeat_pid_matches"]:
            core_txt = "PID 不匹配"
        elif s["heartbeat_age"] is None or s["heartbeat_age"] > HEARTBEAT_STALE_SECONDS:
            core_txt = "心跳过期"
        elif s["brain_age"] is None:
            core_txt = "判定状态未知"
        elif s["brain_age"] > s["brain_stale_seconds"]:
            core_txt = "判定循环停滞"
        else:
            core_txt = "状态不一致"
        self._chip("collector", *s.get("collector", ("待检查", "idle")))
        if s.get("config_problem"):
            self._chip("cfg", "读取失败", "bad")
        else:
            self._chip("cfg", "已读取", "ok")
        self._chip("core", core_txt,
                   "ok" if s["core_alive"] else ("warn" if armed else "idle"))
        mail_txt = ("可用" if mail.get("ok") else "不可用") if armed else "待启用检测"
        if s.get("local_only"):
            self._chip("mail", "未设置", "idle")
        else:
            self._chip("mail", mail_txt, ("ok" if mail.get("ok") else "bad") if armed else "idle")
        wd_age = s["watchdog_age"]
        if wd_age is None:
            self._chip("wd", "未运行", "idle")
        elif wd_age > 180:
            self._chip("wd", "停摆 %d 秒" % wd_age if armed else "最近检查已过期", "bad" if armed else "idle")
        elif armed and not s["watchdog_current"]:
            self._chip("wd", "等待本轮", "idle")
        else:
            self._chip("wd", "正常", "ok" if armed else "idle")
        hb = s["heartbeat_age"]
        # 未武装时核心按设计已退出，残留心跳文件只会显示成"很久没刷新"，容易误判为故障
        if not armed:
            self._chip("hb", "未运行", "idle")
        elif hb is None:
            self._chip("hb", "—", "idle")
        else:
            self._chip("hb", "%d 秒前" % hb, "ok" if s["core_alive"] else "warn")

    def _chip(self, key: str, text: str, tone: str) -> None:
        bg, fg = {"ok": ("#e8f5e9", "#1b5e20"), "bad": ("#ffebee", "#b71c1c"),
                  "warn": ("#fff3e0", "#e65100"), "idle": ("#eceff1", "#546e7a")}.get(
            tone, ("#eceff1", "#546e7a"))
        _set_changed(self.health_labels[key], text="%s %s" % (self.HEALTH_TITLES[key], text),
                                       bg=bg, fg=fg)

    def _sync_picks(self):
        count = sum(var.get() for var in self._event_checks.values())
        total = len(self._event_checks)
        self._pick_all.state(["!alternate", "!selected", "!disabled" if total else "disabled"])
        if count:
            self._pick_all.state(["selected" if count == total else "alternate"])
        self._remove_selected.configure(text="删除所选（%d）" % count, state="normal" if count else "disabled")
        _set_changed(self._clear_events, state="normal" if total and not self._filter_pending else "disabled")
        self._restore_events.configure(state="normal" if self._hidden_events else "disabled")

    def _select_events(self):
        for var in self._event_checks.values():
            var.set(self._pick_all.instate(["selected"]))
        self._sync_picks()

    def _remove_events(self, clear=False, restore=False):
        if clear and self._filter_pending:
            return self._notice("正在更新筛选结果，请稍后重试。")
        if (self._last_snapshot or {}).get("armed") and not restore:
            return self._notice("保护期间不能删除活动记录。", True)
        groups = ([e["sources"] for e in self._timeline_entries if e.get("sources")] if clear
                  else [keys for keys, var in self._event_checks.items() if var.get()])
        if not restore and not groups:
            return
        ids = {key for group in groups for key in group}
        title = "恢复全部活动记录" if restore else ("清空当前列表" if clear else "删除所选记录")
        scope = ("所有页（含后台记录）" if self.show_all_var.get() else "所有页（不含后台记录）") if clear else "本页所选"
        prompt = ("恢复此前从列表移除的所有活动记录？" if restore else
                  "从%s移除 %d 条活动（对应 %d 条原始记录）？" % (scope, len(groups), len(ids)))
        if not messagebox.askyesno(title, prompt + "\n\n仅更改列表显示，保留原始证据、设备历史和邮件队列。",
                                   parent=self.root, default="no"):
            return
        try:
            if not restore and (sc.load_state().get("armed") or (self._last_snapshot or {}).get("armed")):
                return self._notice("保护期间不能删除活动记录。", True)
            current = hidden_events()
            updated = frozenset() if restore else current | ids
            sc.write_json_atomic(sc.SENTINEL_DIR / "hidden-events.json", sorted(updated))
        except (OSError, ValueError):
            return self._notice("无法保存活动列表设置，原记录已保留。", True)
        self._hidden_events = updated
        self._history_revisions["events"] += 1
        self._display_events([e for e in self._timeline_entries if not updated.intersection(e.get("sources", ()))])
        self._sync_picks()
        self._request_refresh(events=True)
        self._notice("已恢复全部活动记录。" if restore else "已从列表移除 %d 条活动，原始证据已保留。" % len(groups))

    def _render_events(self) -> None:
        # Keep the last page visible until the matching filter result arrives.
        self._filter_pending = True
        _set_changed(self._clear_events, state="disabled")
        _set_changed(self.history_hint, text="正在更新筛选结果…")
        self._history_revisions["events"] += 1
        self._request_refresh(events=True)

    def _move_events(self, delta):
        last = max(0, (len(self._timeline_entries) - 1) // self.EVENT_RENDER_LIMIT)
        dest = max(0, min(last, self._event_page + delta))
        if dest != self._event_page:
            self._cancel_event_action()
            self._event_page = dest
            self._display_events(self._timeline_entries)
            self.events_text.yview_moveto(0)
        return "break"

    def _event_window(self, entries):
        self._timeline_entries = entries
        total = len(entries)
        size = self.EVENT_RENDER_LIMIT
        pages = max(1, (total + size - 1) // size)
        self._event_page = min(max(0, self._event_page), pages - 1)
        start = self._event_page * size
        _set_changed(self._page_info, text=("第 %d / %d 页   ·   %d–%d 条，共 %d 条" %
                                  (self._event_page + 1, pages, start + 1, min(total,start+size), total)
                                  if total else "暂无记录"))
        for button in (self._first, self._newer):
            _set_changed(button, state="normal" if start else "disabled")
        for button in (self._older, self._last):
            _set_changed(button, state="normal" if self._event_page + 1 < pages else "disabled")
        return entries[start:start + size]

    def _display_events(self, entries) -> None:
        entries = self._event_window(entries)
        self._displayed_entries = list(entries)
        self._expanded_event_details.intersection_update(e.get('key') for e in entries)
        sig = (entries, frozenset(self._expanded_event_details))
        if sig == self._events_sig:
            return
        text = self.events_text
        prev = text.yview()[0]
        top = text.index("@0,0 linestart")
        anchor = text.get(top, top + " lineend")
        old = self._event_rows
        new = [_EventRow(e, bool(e.get("session") and
                         (i == 0 or entries[i-1].get("session") != e["session"])),
                         e.get("key") in self._expanded_event_details)
               for i, e in enumerate(entries)]
        # Diff only the visible page (at most 50 items). Never reuse an item
        # based solely on its ID: grouping, text or expanded details can change.
        matcher = SequenceMatcher(None, [r.identity() for r in old], [r.identity() for r in new])
        keep = []
        for i, j, count in matcher.get_matching_blocks():
            for n in range(count):
                before, after = old[i+n], new[j+n]
                if (before.entry == after.entry and before.heading == after.heading
                        and before.expanded == after.expanded):
                    keep.append((i+n, j+n))
                    new[j+n] = before
        selected = {keys for keys, var in self._event_checks.items() if var.get()}
        lines = [1]
        for row in old:
            lines.append(lines[-1] + row.lines)
        text.config(state="normal")
        try:
            if not old:
                text.delete("1.0", "end")
            # Edit from bottom to top to preserve indices and existing checkbuttons.
            stop, dest = len(old), len(new)
            for i, j in reversed([(-1, -1)] + keep):
                if i+1 < stop:
                    for row in old[i+1:stop]:
                        self._release_event(row)
                    text.delete("%d.0" % lines[i+1], "%d.0" % lines[stop])
                if j+1 < dest:
                    text.mark_set("event_insert", "%d.0" % lines[i+1])
                    for row in new[j+1:dest]:
                        self._insert_event(row, selected)
                    text.mark_unset("event_insert")
                stop, dest = i, j
            if not entries:
                text.insert("end", "暂无活动记录。可勾选「包含后台运行记录」查看更多信息。", "detail")
        finally:
            text.config(state="disabled")
        self._event_rows = new
        self._events_sig = sig
        self._event_checks = {row.identity(): row.variable for row in new if row.variable is not None}
        self._evidence_tags = [r.evidence_tag for r in new if r.evidence_tag]
        self._detail_tags = [r.detail_tag for r in new if r.detail_tag]
        self._event_blocks = []
        line = 1
        for row in new:
            self._event_blocks.append((line + row.offset, line + row.lines - 1, row.record))
            line += row.lines
        self._sync_picks()
        if prev <= 0.001:
            text.yview_moveto(0)
        elif anchor:
            found = text.search(anchor, "1.0", stopindex="end", exact=True)
            if found:
                text.yview(found)
            else:
                text.yview_moveto(prev)

    def _release_event(self, row):
        # Tcl removing a text range doesn't release Python wrappers/callbacks.
        if row.pick is not None:
            row.pick.destroy()
        for tag, sequence, command in row.bindings:
            self.events_text.tag_unbind(tag, sequence, command)
        for tag in (row.evidence_tag, row.detail_tag):
            if tag:
                self.events_text.tag_delete(tag)

    def _bind_event_link(self, row, tag, action):
        text = self.events_text
        for sequence, callback in (
                ("<Button-1>", lambda _e: self._queue_event_action(action)),
                ("<Enter>", lambda _e: _set_changed(text, cursor="hand2")),
                ("<Leave>", lambda _e: _set_changed(text, cursor="arrow"))):
            row.bindings.append((tag, sequence, text.tag_bind(tag, sequence, callback)))

    def _insert_event(self, row, selected):
        text, ent = self.events_text, row.entry
        at = "event_insert"  # right gravity moves the mark after each insert
        start = self._line_number(at)
        self._event_serial += 1
        if row.heading:
            text.insert(at, '\n%s\n' % session_label(ent['session']), 'session')
        row.offset = self._line_number(at) - start
        if ent.get("sources"):
            row.variable = tk.BooleanVar(master=text, value=row.identity() in selected)
            row.pick = ttk.Checkbutton(text, variable=row.variable, command=self._sync_picks)
            text.window_create(at, window=row.pick, padx=3)
        text.insert(at, "%s  " % ent["time"], "time")
        title = ent["title"] + (" ×%d" % ent["count"] if ent.get("count", 1) > 1 else "")
        row.record = "%s  %s" % (ent["time"], title)
        if ent.get("evidence"):
            tag = row.evidence_tag = "evidence_%d" % self._event_serial
            text.tag_configure(tag, foreground="#1265aa", underline=True, font=("Microsoft YaHei UI", 10, "bold"))
            self._bind_event_link(row, tag, lambda: self._open_evidence_file(ent["evidence"]))
            text.insert(at, "%s · 点击查看证据" % title, tag)
        else:
            text.insert(at, title, ent["level"])
        if ent.get("technical") and ent.get("key"):
            tag = row.detail_tag = "detail_%d" % self._event_serial
            text.tag_configure(tag, foreground="#61758a", underline=True)
            self._bind_event_link(row, tag, lambda: self._toggle_event_details(ent["key"]))
            text.insert(at, "   " + ("收起详情" if row.expanded else "技术详情"), tag)
        text.insert(at, "\n", ())
        if ent.get("detail"):
            text.insert(at, "          %s\n" % ent["detail"], "detail")
            row.record += "\n" + str(ent["detail"])
        if row.expanded and ent.get("technical"):
            technical = "原始记录（敏感信息已隐藏）：\n" + json.dumps(ent["technical"], ensure_ascii=False, indent=2)
            text.insert(at, technical + "\n", "technical")
            row.record += "\n" + technical
        row.lines = self._line_number(at) - start

    def _line_number(self, index: str) -> int:
        return int(self.events_text.index(index).split(".")[0])

    def _queue_event_action(self, action) -> str:
        """链接单击延后执行；双击到达时取消，避免双击顺带展开详情。"""
        self._cancel_event_action()
        if time.monotonic() < self._event_action_until:
            return "break"
        self._event_action_job = self.root.after(260, lambda: self._run_event_action(action))
        return "break"

    def _cancel_event_action(self) -> None:
        job = self._event_action_job
        if job is not None:
            try:
                self.root.after_cancel(job)
            except Exception:
                pass
            self._event_action_job = None

    def _run_event_action(self, action) -> None:
        self._event_action_job = None
        action()

    def _copy_event_record(self, event) -> str:
        self._cancel_event_action()
        self._event_action_until = time.monotonic() + 0.5
        try:
            line = self._line_number("@%d,%d" % (event.x, event.y))
        except Exception:
            return "break"
        self._copy_event_at_line(line)
        return "break"

    def _copy_event_at_line(self, line: int) -> None:
        for start, end, text in self._event_blocks:
            if start <= line <= end:
                self.root.clipboard_clear()
                self.root.clipboard_append(text)
                self._notice("已复制该条活动记录。")
                return

    def _toggle_event_details(self, key):
        if key in self._expanded_event_details:
            self._expanded_event_details.remove(key)
        else:
            self._expanded_event_details.add(key)
        self._display_events(self._timeline_entries)

    def _open_evidence_file(self, filename: str) -> None:
        path = Path(filename)
        if not path.is_absolute():
            path = sc.SENTINEL_DIR / path
        if not path.is_file():
            self._notice("证据文件已移动或不存在，可打开证据目录检查。", True)
            return
        if path.suffix.lower() not in (".jpg", ".jpeg", ".png", ".bmp", ".webp"):
            self._notice("这条记录没有可打开的图片证据。", True)
            return
        try:
            os.startfile(str(path))
        except Exception as exc:
            self._notice("无法打开证据图片：%s" % exc, True)

    def on_open_evidence(self) -> None:
        snap = snapshot()
        session = snap.get("session") or ""
        if not session:
            messagebox.showinfo("哨兵", "当前没有会话证据目录。", parent=self.root)
            return
        p = sc.session_dir(session)
        try:
            os.startfile(str(p))
        except Exception as exc:
            messagebox.showerror("哨兵", "打开证据目录失败：%s" % exc, parent=self.root)

    # ---------------------------------------------------------- 后台任务
    def _bg(self, args: list[str], done) -> None:
        if self._busy or self._closed:
            return
        self._busy = True
        self._expect_result()
        self._schedule_tick()
        self._notice("正在处理…")
        if self._last_snapshot and not self._state_unknown:
            self._render(self._last_snapshot)
        def work():
            try:
                res = _run_cli(args)
            except Exception as exc:
                res = {"ok": False, "error": str(exc)}
            self._results.put(("action", (res, done)))
        threading.Thread(target=work, daemon=True).start()

    def _finish(self, res: dict[str, Any], done) -> None:
        self._busy = False
        if self._closed:
            return
        outcome = res.get("mail") or {}
        ok = bool(res.get("ok", outcome.get("status") in ("sent", "dry_run")))
        if outcome.get("partial"):
            self._notice("仅部分邮箱发送成功，请查看测试结果。", True)
        else:
            self._notice("操作已完成" if ok else "操作未完成，请查看提示。", not ok)
        done(res)
        self.refresh_now()

    def on_arm(self, immediate: bool = False) -> None:
        if self._busy:
            return
        try:
            snap = snapshot()
            if snap.get("config_problem") or snap["armed"]:
                self.refresh_now()
                return
        except (ValueError, OSError, TypeError, RecursionError):
            self._refresh_failed()
            return
        if immediate:
            snap.update(immediate_arm=True, grace_seconds=0)
        dialog = ArmConfirmDialog(self.root, arm_confirmation(snap), immediate=immediate)
        if not dialog.result:
            return
        mark_console_action()
        self._bg(["arm"] + (["--immediate"] if immediate else []),
                 lambda res: self._on_arm_done(res, snap.get("local_only", False)))

    def _on_arm_done(self, res: dict[str, Any], local_only=False) -> None:
        if res.get("ok"):
            msg = "已启用本机保护。" if local_only else "已启用保护。"
            ch = res.get("channels") or {}
            mail_ok = bool((ch.get("mail") or {}).get("ok"))
            if (ch.get("mail") or {}).get("initializing") and not local_only and mail.config_path().exists():
                msg += " 正在检查邮箱。"
            elif not mail_ok and not (local_only and not mail.config_path().exists()):
                # 没有远程通道时，你人在外面收不到告警，超时会直接锁屏。
                # 这是真实误伤路径，必须在启用当场讲清并允许一键撤回。
                cfg = sc.load_config()
                if not cfg.get("lock_enabled", True) or os.environ.get("SENTINEL_DRY_RUN") == "1":
                    detail = "邮件当前不可用，收不到远程告警。当前不执行真实锁屏，请另行核对关机与抓拍设置。"
                elif cfg.get("lock_on_alarm"):
                    detail = ("邮件当前不可用，收不到远程告警。\n"
                              "异常会立即锁屏；请回到电脑使用 Windows 解锁。")
                else:
                    t2 = int(cfg.get("T2_seconds", 600) or 600)
                    t2_txt = fmt_countdown(t2)
                    detail = ("邮件当前不可用，出现异常时只能回本机应答；\n"
                              "如果 %s 内没有处理，哨兵会自动锁屏。" % t2_txt)
                keep = messagebox.askyesno(
                    "邮件应答不可用",
                    detail + "\n\n继续保护这台电脑？", parent=self.root)
                if not keep:
                    self._bg(["disarm"], self._on_disarm_done)
                    return
            self._notice(msg)
        else:
            messagebox.showerror("哨兵启用失败",
                                 "%s\n%s" % (res.get("error"), (res.get("detail") or "")[:300]),
                                 parent=self.root)

    def on_disarm(self) -> None:
        if self._busy:
            return
        # 武装期"解除" = 关掉整台机器的保护。这正是陌生人坐下来的第一目标，
        # 而且他不需要先触发事件（看门狗也还没锁屏时同样能一键解除）。
        # 所以只要处于武装态就必须过 Windows 凭据；未武装则无需操作。
        try:
            snap = snapshot()
        except (ValueError, OSError, TypeError, RecursionError):
            self._refresh_failed()
            return
        if not snap.get("armed"):
            messagebox.showinfo("哨兵", "当前未启用哨兵。", parent=self.root)
            return
        mark_console_action()
        pw = simpledialog.askstring(
            "Windows 凭据校验",
            "输入 Windows 账户密码以解除保护。",
            show="*", parent=self.root)
        if pw is None:
            return
        ok, detail = verify_windows_credential(os.environ.get("USERNAME", ""), pw)
        if not ok:
            messagebox.showerror("哨兵", "凭据校验失败：%s\n（拒绝解除）" % detail, parent=self.root)
            return
        self._bg(["disarm"], self._on_disarm_done)

    def _on_disarm_done(self, res: dict[str, Any]) -> None:
        if res.get("ok"):
            self._notice("保护已解除，可以正常使用电脑。")
        else:
            detail = str(res.get("detail") or "").strip()
            message = str(res.get("error") or "解除请求未成功")
            if detail:
                message += "\n" + detail[:500]
            messagebox.showerror("解除失败", message, parent=self.root)

    def on_toggle_lock(self) -> None:
        mark_console_action()
        want = bool(self.lock_var.get())
        res = set_lock_enabled(want)
        if not res.get("ok"):
            self.lock_var.set(not want)
            messagebox.showwarning("哨兵", str(res.get("error")), parent=self.root)
            return
        self.refresh_now()
        self._notice("已开启真实锁屏。" if want else "只关闭了真实锁屏，其他动作仍按各自设置执行。")

    def open_camera_settings(self):
        try:
            os.startfile("ms-settings:privacy-webcam")
        except OSError:
            self._notice("请在 Windows 设置中打开相机隐私页。", True)

    def on_photo_option(self, key):
        mark_console_action()
        wanted = bool(self.photo_options[key].get())
        camera = key == "capture_webcam"
        if wanted:
            info = ("启用时会注册 SentinelCam 组件，并将其签名证书加入当前用户的受信任人。"
                    "相机权限需在 Windows 中允许。" if camera else "报警时将保存当前屏幕截图。")
            if not messagebox.askyesno("允许报警取证？", info + "\n图片会保存在本机，启用邮件后可能作为附件发出。", parent=self.root):
                self.photo_options[key].set(False)
                return

        def finish(result):
            if not result.get("ok"):
                self._notice(result.get("hint") or result.get("error") or "设置未保存。", True)
                return
            self._notice("已保存取证设置。")
            if camera and wanted:
                self.open_camera_settings()

        self._bg(["photo-option", key, "on" if wanted else "off"], finish)

    def on_toggle_shutdown(self) -> None:
        mark_console_action()
        want = bool(self.shutdown_var.get())
        res = set_shutdown_enabled(want)
        if not res.get("ok"):
            self.shutdown_var.set(not want)
            messagebox.showwarning("哨兵", str(res.get("error")), parent=self.root)
            return
        self.refresh_now()
        self._notice("已开启关机兜底。" if want else "已关闭关机兜底。")

    def on_toggle_blackout(self) -> None:
        want = bool(self.blackout_var.get())
        res = set_blackout_enabled(want)
        if not res.get('ok'):
            self.blackout_var.set(not want)
            messagebox.showwarning('哨兵', str(res.get('error')), parent=self.root)
            return
        self.refresh_now()
        self._notice('下次进入警戒状态时将自动黑屏。' if want else '已关闭黑屏伪装。')

    def _apply_new_code(self, code: str) -> None:
        code = (code or "").strip()
        if not code:
            self.code_state.configure(text="请输入 4-8 位数字口令后再点「保存」。", fg="#b42318")
            messagebox.showinfo("远程应答口令", "请先输入 4-8 位数字口令，再点「保存」。", parent=self.root)
            return
        if not code.isdigit() or not (4 <= len(code) <= 8):
            self.code_state.configure(text="口令必须是 4-8 位数字，未保存。", fg="#b42318")
            messagebox.showerror("哨兵", "口令必须是 4-8 位数字", parent=self.root)
            return
        if not auth.usable(code):
            self.code_state.configure(text="请使用 4–8 位半角数字。", fg="#b42318")
            return
        if reply_code_unchanged(code):
            self.code_var.set("")
            self.code_state.configure(text="与当前口令一致，未作修改。", fg="#176344")
            self._notice("与当前口令一致，未作修改。")
            messagebox.showinfo("口令未修改", "输入的口令与当前口令一致，未作修改。", parent=self.root)
            return
        # 口令等同于远程豁免钥匙：修改前必须验证 Windows 凭据，避免坐在电脑前的人改掉。
        pw = simpledialog.askstring(
            "Windows 凭据校验",
            "请输入当前 Windows 登录账户的密码以确认修改。\n不是远程口令，也不是 Windows Hello PIN：",
            show="*", parent=self.root)
        if pw is None:
            return
        ok, detail = verify_windows_credential(os.environ.get("USERNAME", ""), pw)
        if not ok:
            self.code_var.set("")
            messagebox.showerror("哨兵", "Windows 身份验证未通过：%s\n此处需要 Windows 账户密码，不是远程口令或 PIN。远程口令未修改。" % detail,
                                 parent=self.root)
            return
        res = set_reply_code(code, verified=True)
        if res.get("ok"):
            self.code_var.set("")
            if res.get("changed") is False:
                self.code_state.configure(text="与当前口令一致，未作修改。", fg="#176344")
                self._notice("新口令与当前一致，无需修改。")
                messagebox.showinfo("口令未修改", "新口令与当前口令一致，未作修改。", parent=self.root)
            else:
                self.code_state.configure(text="✓ 口令已更新（不回显），请用新口令回复邮件。", fg="#176344")
                self._notice("远程口令已更新，不会回显；请用新口令回复邮件。")
            self.refresh_now()
        else:
            self.code_state.configure(text="口令未修改：%s" % res.get("error"), fg="#b42318")
            messagebox.showerror("哨兵", str(res.get("error")), parent=self.root)

    def on_set_local_key(self) -> None:
        if snapshot().get("armed"):
            self.local_key_state.configure(text="请先解除保护，再修改本机口令键。", fg="#b42318")
            messagebox.showinfo("哨兵", "请先解除哨兵保护，再修改本机口令键。", parent=self.root)
            return
        # 单键等同于本机撤防钥匙：修改前必须验证 Windows 凭据。
        pw = simpledialog.askstring(
            "Windows 凭据校验",
            "请输入当前 Windows 登录账户的密码以确认修改。\n不是远程口令，也不是 Windows Hello PIN：",
            show="*", parent=self.root)
        if pw is None:
            return
        ok, detail = verify_windows_credential(os.environ.get("USERNAME", ""), pw)
        if not ok:
            messagebox.showerror(
                "哨兵", "Windows 身份验证未通过：%s\n此处需要 Windows 账户密码，不是远程口令或 PIN。本机口令键未修改。" % detail,
                parent=self.root)
            return
        name = KeyCaptureDialog(self.root, "设置本机口令键",
                                "请按下新的本机口令单键（不会显示）。\n"
                                "支持 Delete、F1–F24、字母/数字、方向键等；Ctrl/Alt/Shift/Win 不可用。").result
        if not name:
            return
        res = set_local_key(name, verified=True)
        if res.get("ok"):
            self.local_key_state.configure(text="✓ 本机口令键已更新（不回显）。", fg="#176344")
            self._notice("本机解除口令键已更新（不回显）。")
        else:
            self.local_key_state.configure(text="未保存：%s" % res.get("error"), fg="#b42318")
            messagebox.showerror("哨兵", str(res.get("error")), parent=self.root)

    def _sound_controls(self, blocked=False):
        enabled = self.siren_var.get()
        for widget in self._sound_buttons:
            _set_changed(widget, state="normal" if enabled and not blocked else "disabled")
        _set_changed(self.beep_hint, text="鸣笛时会临时解除静音，其他声音也可能外放。结束后恢复原音量和静音状态。" if enabled else "鸣笛已关闭。截图、锁屏、邮件和远程应答不受影响。")

    def on_test_beep(self):
        if self._busy or not self.siren_var.get() or sc.load_state().get("armed"):
            return
        self._bg(["test-beep"], self._on_beep_done)
        self._notice("正在测试警报声，结束后将恢复原音量和静音状态。")

    def _on_beep_done(self, res):
        if res.get("ok"):
            self._notice("测试播放完毕，音量和静音状态已恢复。设备为 %s。" % res["device"])
        elif res.get("restored") is False:
            self._notice("未能恢复原状态，请立即检查系统音量和静音开关。", True)
        else:
            message = {"dry_run":"演练模式不会播放声音。", "armed":"请先解除保护。",
                       "disabled":"请先开启报警时鸣笛。", "busy":"警报声正在播放。"}
            self._notice(message.get(res.get("error"), "无法确认警报声正常播放，请检查输出设备和音量。"), True)

    def on_siren(self):
        want = self.siren_var.get()
        result = set_beep_enabled(want)
        if not result["ok"]:
            self.siren_var.set(not want)
        self._sound_controls()
        self._notice(("已开启报警鸣笛。" if want else "已关闭报警鸣笛。") if result["ok"] else result["error"],not result["ok"])
        self.refresh_now()

    def _beep_label(self) -> str:
        cur = str(sc.load_config().get("alarm_beep_device") or "").strip()
        return cur if cur else "内置扬声器（自动）"

    def _refresh_beep_menu(self) -> None:
        """每次点开下拉都重新枚举当前已连接设备；不是缓存列表。"""
        cur = str(sc.load_config().get("alarm_beep_device") or "").strip()
        self.beep_var.set(cur if cur else "内置扬声器（自动）")
        m = self.beep_menu
        m.delete(0, "end")
        m.add_radiobutton(label="内置扬声器（自动）", variable=self.beep_var,
                          value="内置扬声器（自动）",
                          command=lambda: self._on_beep_device(""))
        try:
            devs = beepmod.list_devices()
        except Exception:
            devs = []
        if devs:
            m.add_separator()
        for d in devs:
            m.add_radiobutton(label=d["name"], variable=self.beep_var,
                              value=d["name"],
                              command=lambda n=d["name"]: self._on_beep_device(n))

    def _on_beep_device(self, name: str) -> None:
        res = set_beep_device(name)
        if res.get("ok"):
            label = name or "内置扬声器（自动）"
            self.beep_var.set(label)
            self.beep_hint.config(text="已保存：%s（下次报警生效）" % label)
        else:
            messagebox.showerror("哨兵", str(res.get("error")), parent=self.root)

    def _on_beep_volume(self, volume: int) -> None:
        res = set_beep_volume(volume)
        if res.get("ok"):
            vol = int(res.get("volume") or volume)
            self.vol_var.set("%d%%" % vol)
            self.beep_hint.config(text="已保存：音量 %d%%（下次报警生效）" % vol)
        else:
            messagebox.showerror("哨兵", str(res.get("error")), parent=self.root)

    def on_remote_options(self):
        if sc.load_state().get("armed"):
            self._notice("请先解除保护再修改远程应答。", True)
            return
        cfg = sc.load_config()
        win = tk.Toplevel(self.root)
        win.title("应答与关机设置")
        win.transient(self.root)
        frame = ttk.Frame(win, padding=18)
        frame.pack(fill="both",expand=True)
        options = {}
        for key, name, default in (("remote_confirm","用数字口令回复报警，确认允许本次操作",True),
                                   ("remote_cancel","用数字口令回复关机预警，取消本轮关机",True),
                                   ("shutdown_strict","严格模式 · 断网或邮件故障时仍允许关机",False)):
            options[key] = tk.BooleanVar(win, value=bool(cfg.get(key,default)))
            ttk.Checkbutton(frame,text=name,variable=options[key]).pack(anchor="w",pady=4)
        row = ttk.Frame(frame)
        row.pack(fill="x",pady=10)
        ttk.Label(row,text="关机等待（30–600 秒）").pack(side="left")
        delay = tk.StringVar(win,value=str(cfg.get("shutdown_grace_seconds",90)))
        ttk.Combobox(row, textvariable=delay, width=8,values=(30,60,90,120,180)).pack(side="right")
        alias_row = ttk.Frame(frame)
        alias_row.pack(fill="x",pady=(0,8))
        ttk.Label(alias_row,text="邮件中的设备名（可选）").pack(side="left")
        device = tk.StringVar(win,value=str(cfg.get("mail_device_name") or ""))
        ttk.Entry(alias_row, textvariable=device, width=20).pack(side="right")
        ttk.Label(frame,wraplength=410,justify="left",
                  text="本机解锁会确认有效期内的报警并撤防。回复报警邮件只确认该次操作，不会解锁或撤防。\n\n日常模式下，收信不完整、无法远程取消或预警发出过晚，本轮关机将暂停。推荐等待 90 秒。\n\n口令可能保留在邮箱中，请勿复用其他密码。").pack(anchor="w", pady=6)
        def commit():
            from sentinel_mail_copy import device_name
            label = device_name(device.get())
            if device.get().strip() and not label:
                return messagebox.showerror("设备名","请填写不超过 18 个字的简称，避开邮箱、路径或连续 4 位数字。",parent=win)
            if len(delay.get()) > 3 or not delay.get().isascii() or not delay.get().isdigit() or not 30 <= int(delay.get()) <= 600:
                return messagebox.showerror("关机等待","请输入 30 到 600 之间的整数。", parent=win)
            if sc.load_state().get("armed"):
                return messagebox.showwarning("哨兵","当前正在保护，未保存。",parent=win)
            if options["shutdown_strict"].get() and not cfg.get("shutdown_strict"):
                if not messagebox.askyesno("开启严格模式？","邮件不可用时仍可能强制关机，未保存的工作可能丢失。",parent=win):
                    return
            try:
                raw = sc.checked_document(sc.CONFIG_PATH)
                raw.update({k:v.get() for k,v in options.items()}, shutdown_grace_seconds=int(delay.get()),
                           mail_device_name=label)
                if auth.usable(raw.get("reply_code")) and not raw.get("reply_protected"):
                    auth.store_pin(raw,raw["reply_code"])
                sc.write_json_atomic(sc.CONFIG_PATH,raw)
            except Exception:
                return messagebox.showerror("哨兵","设置未能保存，请检查配置与 Windows 账户。",parent=win)
            win.destroy()
            self._notice("已保存。使用登录前保护时，请重新同步保护策略。")
            self.refresh_now()
        ttk.Button(frame, text="保存",command=commit).pack(side="right",pady=(10,0))
        ttk.Button(frame, text="同步登录前保护…",command=self.on_guard_sync).pack(side="left",pady=(10,0))
        win.grab_set()

    def on_guard_sync(self):
        if not getattr(sys,"frozen",False) or sc.load_state().get("armed") or os.getenv("SENTINEL_DRY_RUN")=="1":
            return self._notice("请在已安装版本撤防后操作。",True)
        if not messagebox.askyesno("同步已保存的设置？","同步本机登录前策略。配置了邮箱和独立口令时，另为系统守护保存加密凭据副本。无需邮箱即可使用本机保护。请用原账户确认管理员授权。",parent=self.root):
            return
        _request_guard_sync(self.root)

    def on_remote_test(self):
        if getattr(self,"_testing_reply",False):
            return
        if sc.load_state().get("armed") or not auth.usable(sc.load_config().get("reply_code")):
            self._notice("请先撤防并在设置中保存独立数字口令。",True)
            return
        if not messagebox.askyesno("测试远程应答","发送一封无附件测试邮件。请在 120 秒内回复固定数字口令。不会锁屏、关机或改变保护状态。",parent=self.root):
            return
        self._testing_reply = True
        results = queue.Queue()
        self.code_state.configure(text="正在检查应答邮箱…",fg="#42596D")
        def work():
            try:
                from sentinel_delivery import test_reply
                result = test_reply(lambda msg: results.put((False,msg)))
            except Exception:
                result = "测试中断，请检查邮箱连接。"
            results.put((True,result))
        def check():
            if self._closed:
                return
            while not results.empty():
                done,msg = results.get()
                self.code_state.configure(text=msg,fg="#176344" if "测试成功" in msg else "#42596D")
                if done:
                    self._testing_reply = False
                    return
            self.root.after(300,check)
        threading.Thread(target=work,daemon=True).start()
        check()


    def on_save_code(self) -> None:
        self._apply_new_code(self.code_var.get())

    def _refresh_devices(self) -> None:
        self._request_refresh(devices=True)

    def _display_devices(self, trusted, recent, connected=None, groups=None, error=None) -> None:
        # HistoryReader returns the cached list by identity until its inputs change.
        if (not self._device_scan_busy and self._device_values.get("mode") == self.device_view.get()
                and recent is self._recent and trusted == self._trusted
                and (groups is None or groups == self._device_groups)
                and (connected is None or connected == self._connected)
                and error == self._device_error):
            return
        if connected is not None or error:
            self._device_error = error
        self._trusted = trusted
        self._recent = recent
        if connected is not None:
            self._connected = connected
        if groups is not None:
            self._device_groups = groups
        self._device_scan_busy = False
        _set_changed(self.scan_button, state="normal")
        self._render_device_list()


    def on_remove_device(self) -> None:
        if self._busy or sc.load_state().get('armed'):
            self._notice("请先解除保护再修改设备豁免。", True)
            return
        selection = self.device_tree.selection()
        row = self._device_rows.get(selection[0]) if selection else None
        if not row or not row['remove_paths']:
            return
        if not messagebox.askyesno("取消设备豁免", "取消后此设备接入时会按保护规则告警。确定继续？", parent=self.root):
            return
        mark_console_action()
        untrust_device_paths(row['remove_paths'])
        self._notice("已取消所选设备豁免。")
        self._scan_devices()


    def _refresh_mail_hint(self, st=None, *, render=True) -> None:
        if st is None:
            self._request_refresh(mail_info=True)
            return
        self._mail_status = dict(st)
        if render and self._last_snapshot:
            self._render_home(self._last_snapshot)
        if (self._last_snapshot or {}).get("local_only") and not st.get("ok"):
            for chip, name in ((self.mail_smtp_chip, "发送"), (self.mail_imap_chip, "接收")):
                _set_changed(chip, text=name + " 未设置", bg="#E7EEF2", fg="#42596D")
            _set_changed(self.mail_hint, text="可添加邮箱接收告警和远程应答。", fg="#42596D")
            return
        smtp_ok = bool(st.get("smtp_ok"))
        imap_ok = bool(st.get("imap_ok"))
        _set_changed(self.mail_smtp_chip, text="发送 %s" % ("已配置" if smtp_ok else "未完成"),
                                   bg="#e8f5e9" if smtp_ok else "#ffebee",
                                   fg="#1b5e20" if smtp_ok else "#b71c1c")
        _set_changed(self.mail_imap_chip, text="接收 %s" % ("已配置" if imap_ok else "未完成"),
                                   bg="#e8f5e9" if imap_ok else "#ffebee",
                                   fg="#1b5e20" if imap_ok else "#b71c1c")
        if st.get('partial'):
            text = "收发均已配置 %d / %d。%s" % (st.get("complete_count", 0),
                    st.get("enabled_count", 0), st.get("detail") or "请检查未完成的邮箱设置。")
            color = '#a85d00'
        elif st.get("ok"):
            text = "告警收件人：%s；应答邮箱：%s" % (
                st.get("recipient") or "（未填收件人）", st.get("account") or "（未填账号）")
            color = "#2e7d32"
        else:
            text = st.get("detail") or "请填写发件邮箱和授权码。"
            color = "#c62828"
        _set_changed(self.mail_hint, text=text, fg=color)

    def on_mail_settings(self) -> None:
        if self._busy or (self._last_snapshot or {}).get("armed"):
            self._notice("请先解除保护，再调整邮箱。")
            return
        mark_console_action()
        dlg = MailSettingsDialog(self.root)
        self.root.wait_window(dlg)
        if getattr(dlg, "changed", False):
            self._mail_revision += 1
            self._mail_test_status = ""
            self.test_hint.config(text="邮箱配置已更改，请重新测试。", fg="#526478")
        self._refresh_mail_hint()

    def on_test_notify(self) -> None:
        if self._busy:
            return
        mark_console_action()
        accounts = mail.enabled_accounts()
        if not accounts:
            self._notice("暂无已启用的邮箱。", True)
            return
        targets = {str(a.get("recipient") or "").strip() for a in accounts} - {""}
        if os.environ.get("SENTINEL_DRY_RUN") == "1":
            tip = "本次为隔离演练，不发送真实邮件。\n继续？"
        else:
            tip = "将通过 %d 个启用账户分别尝试发送测试邮件，涉及 %d 个不同收件地址。\n继续？" % (len(accounts), len(targets))
        if not messagebox.askyesno("链路自检", tip, parent=self.root):
            return
        self.test_hint.config(text="发送中…", fg="#666")
        self._bg(["test-notify"], self._on_test_done)

    def _on_test_done(self, res: dict[str, Any]) -> None:
        result = res.get("mail") or {}
        status = result.get("status")
        self._mail_test_status = ("partial" if result.get("partial") else "sent") if status == "sent" else (
            "dry_run" if status == "dry_run" else "failed")
        if res.get("ok") is False and res.get("error"):
            self._mail_test_status = "failed"
        if self._last_snapshot:
            self._render_home(self._last_snapshot)
        if res.get("ok") is False and res.get("error"):
            self.test_hint.config(text="失败：%s" % str(res.get("error"))[:60], fg="#c62828")
            return
        result = res.get("mail") or {}
        status = result.get("status")
        if status == "sent":
            if result.get('partial'):
                self.test_hint.config(text="部分邮箱发送失败：%s/%s 个发送成功，请检查邮箱设置。" % (result.get('sent_count', 0), result.get('enabled_count', 0)), fg="#a85d00")
            else:
                self.test_hint.config(text="测试邮件已发送，请检查收件箱。", fg="#176344")
        elif status == "dry_run":
            self.test_hint.config(text="演练完成，未发送真实邮件。", fg="#a85d00")
        else:
            self.test_hint.config(text="发送未成功：%s" % (result.get("error") or "未返回发送成功结果"), fg="#b42318")


class MailSettingsDialog(tk.Toplevel):
    """邮箱设置：本地参数 + DPAPI 加密授权码。只在用户会话运行，SYSTEM 不加载本类。

    界面按「发件 / 收件与应答 / 状态与测试」分组：每一页只问一件事，
    授权码永不回显；保存后立刻给出「发送」「接收」两个环节的完成度。
    """

    ENCRYPTIONS = ("SSL/TLS", "STARTTLS")

    def __init__(self, master: tk.Misc) -> None:
        super().__init__(master)
        self.title("邮箱设置")
        self._fit_size = fit_window(self, 820, 740, 640, 480, margin_w=60, margin_h=100)
        self._results = queue.Queue()
        self._operation_busy = False
        self._pages = []
        self.transient(master)
        self.account_id = mail.current_account_id()
        self._account_ids = []
        self._loading = False
        self.vars: dict[str, tk.StringVar] = {}
        for key in ("account", "sender_name", "smtp_host", "smtp_port", "smtp_encryption",
                    "imap_host", "imap_port", "imap_encryption", "recipient", "ack_account"):
            self.vars[key] = tk.StringVar()
        self.auth_var = tk.StringVar()
        self.imap_auth_var = tk.StringVar()
        self.show_secrets = tk.BooleanVar(value=False)
        self.enabled_var = tk.BooleanVar(value=True)
        self.ack_entries: list[str] = []
        self._secret_entries: list[ttk.Entry] = []
        self._mail_status = {}
        self._banner_after = None

        self._build_header()
        self._build_footer()
        self._build_pages()
        self.changed = False
        self._edit_revision = 0
        self._suggested = {}
        self._draft_id = None
        for var in (*self.vars.values(), self.auth_var, self.imap_auth_var, self.enabled_var, self.ack_var):
            var.trace_add("write", self._edited)
        self._load_values()
        self._refresh_account_choices()
        self._poll_after = None
        self.grab_set()
        self._center(master)
        self.protocol("WM_DELETE_WINDOW", self.on_close)
        self.bind("<Escape>", lambda _e: self.on_close())

    # ------------------------------------------------------------- 布局
    def _build_header(self) -> None:
        head = tk.Frame(self, bg="#eceff1")
        head.pack(fill="x")
        tk.Label(head, text="邮箱设置", bg="#eceff1", fg="#263238",
                 font=("Microsoft YaHei UI", 14, "bold")).pack(
            anchor="w", padx=16, pady=(12, 0))
        tk.Label(head, text="设置告警收件人和允许回复的邮箱。",
                 bg="#eceff1", fg="#546e7a",
                 font=("Microsoft YaHei UI", 9)).pack(anchor="w", padx=16, pady=(2, 8))
        accounts = ttk.Frame(head, padding=(16, 6))
        accounts.pack(fill="x")
        ttk.Label(accounts, text="邮箱账户").pack(side="left", padx=(0, 8))
        self.account_choice = ttk.Combobox(accounts, state="readonly", width=26)
        self.account_choice.pack(side="left", fill="x", expand=True)
        self.account_choice.bind("<<ComboboxSelected>>", self._select_account)
        self.new_account_btn = ttk.Button(accounts, text="新建邮箱", command=self.on_new_account)
        self.new_account_btn.pack(side="left", padx=8)
        self.enable_account_btn = ttk.Checkbutton(accounts, text="启用", variable=self.enabled_var, command=self._toggle_account)
        self.enable_account_btn.pack(side="left")
        chips = tk.Frame(head, bg="#eceff1")
        chips.pack(anchor="w", padx=16, pady=(0, 12))
        self.badge_smtp = tk.Label(chips, text="发送 未配置", padx=10, pady=2, bd=0,
                                   font=("Microsoft YaHei UI", 9),
                                   bg="#ffebee", fg="#b71c1c")
        self.badge_smtp.pack(side="left", padx=(0, 6))
        self.badge_imap = tk.Label(chips, text="接收 未配置", padx=10, pady=2, bd=0,
                                   font=("Microsoft YaHei UI", 9),
                                   bg="#ffebee", fg="#b71c1c")
        self.badge_imap.pack(side="left")
        manage = tk.Frame(head, bg="#eceff1")
        manage.pack(fill="x", padx=16, pady=(0, 10))
        tk.Label(manage, text="仅操作当前邮箱",
                 bg="#eceff1", fg="#78909c",
                 font=("Microsoft YaHei UI", 9)).pack(side="left")
        self.clear_account_btn = ttk.Button(manage, text="清除此邮箱数据…", command=self.on_clear_account)
        self.clear_account_btn.pack(side="right")
        self.delete_account_btn = ttk.Button(manage, text="删除此邮箱…", command=self.on_delete_account)
        self.delete_account_btn.pack(side="right", padx=8)
        # Result banner: a save must be visible even when the footer is missed.
        self.save_banner = tk.Label(head, text="", bg="#e8f5e9", fg="#1b5e20",
                                    anchor="w", justify="left", padx=12, pady=7,
                                    font=("Microsoft YaHei UI", 9, "bold"))
        self.save_banner.bind("<Configure>", lambda e: self.save_banner.config(
            wraplength=max(200, e.width - 28)))

    def _flash_banner(self, text: str, level: str = "ok") -> None:
        bg, fg = {"ok": ("#e8f5e9", "#1b5e20"),
                  "warn": ("#fff3e0", "#8d4c00"),
                  "error": ("#ffebee", "#b71c1c")}.get(level, ("#e8f5e9", "#1b5e20"))
        self.save_banner.configure(text=text, bg=bg, fg=fg)
        if not self.save_banner.winfo_manager():
            self.save_banner.pack(fill="x", padx=16, pady=(0, 10))
        if self._banner_after:
            try:
                self.after_cancel(self._banner_after)
            except tk.TclError:
                pass
        self._banner_after = self.after(7000, self._hide_banner)

    def _hide_banner(self) -> None:
        self._banner_after = None
        try:
            self.save_banner.pack_forget()
        except tk.TclError:
            pass

    def _build_pages(self) -> None:
        nb = ttk.Notebook(self)
        nb.pack(fill="both", expand=True, padx=12, pady=12)
        self._build_send_page(nb)
        self._build_receive_page(nb)
        self._build_status_page(nb)
        for page, canvas in self._pages:
            Console._bind_wheel_tree(self, page, canvas)
            stack = list(page.winfo_children())
            while stack:
                w = stack.pop()
                if isinstance(w, tk.Label):
                    w.configure(justify="left", wraplength=420)
                    w.bind("<Configure>", lambda e, label=w: label.configure(wraplength=max(100, e.width - 4)))
                stack.extend(w.winfo_children())

    def _page(self, nb, title):
        page, canvas = Console._scrollable_tab(self, nb, title)
        self._pages.append((page, canvas))
        page.columnconfigure(1, weight=1)
        return page

    def _form_row(self, page: tk.Misc, row: int, label: str, key: str,
                  hint: str = "", width: int = 36) -> None:
        ttk.Label(page, text=label).grid(row=row, column=0, sticky="ne", padx=(10, 10), pady=8)
        box = ttk.Frame(page)
        box.grid(row=row, column=1, sticky="ew", padx=(0, 12), pady=5)
        box.columnconfigure(0, weight=1)
        widget = ttk.Entry(box, textvariable=self.vars[key], width=width)
        widget.grid(row=0, column=0, sticky="ew")
        if not hasattr(self, "form_entries"):
            self.form_entries = {}
        self.form_entries[key] = widget
        if hint:
            tk.Label(box, text=hint, fg="#617589", anchor="w").grid(row=1, column=0, sticky="ew", pady=(3, 0))

    def _entry(self, page: tk.Misc, key: str, width: int = 36) -> ttk.Entry:
        return ttk.Entry(page, textvariable=self.vars[key], width=width)

    def _server_row(self, page: tk.Misc, row: int, label: str, host_key: str,
                    port_key: str, enc_key: str) -> None:
        box = ttk.Frame(page)
        box.grid(row=row, column=1, sticky="ew", padx=(0, 16), pady=8)
        box.columnconfigure(1, weight=1)
        ttk.Label(page, text=label).grid(row=row, column=0, sticky="ne", padx=10, pady=8)
        ttk.Entry(box, textvariable=self.vars[host_key], width=20).grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 8))
        ttk.Label(box, text="端口").grid(row=1, column=0, sticky="w", padx=(0, 12))
        ttk.Entry(box, textvariable=self.vars[port_key], width=8).grid(row=1, column=1, sticky="w", pady=(0, 8))
        ttk.Label(box, text="加密方式").grid(row=2, column=0, sticky="w", padx=(0, 12))
        combo = ttk.Combobox(box, textvariable=self.vars[enc_key], width=18, state="readonly", values=self.ENCRYPTIONS)
        combo.grid(row=2, column=1, sticky="ew", pady=(0, 4))
        if not hasattr(self, "encryption_combos"):
            self.encryption_combos = []
        self.encryption_combos.append(combo)
        text_font = tkfont.nametofont("TkTextFont")
        box.columnconfigure(1, minsize=max(180, max(text_font.measure(v) for v in self.ENCRYPTIONS) + 56))

    def _build_send_page(self, nb: ttk.Notebook) -> None:
        page = self._page(nb, "发件")
        page.columnconfigure(1, weight=1)
        r = 0
        self._form_row(page, r, "邮箱地址", "account",
                       "例如 name@qq.com"); r += 1
        self._form_row(page, r, "发件人名称", "sender_name",
                       "显示在邮件标题里"); r += 1
        pwbox = tk.Frame(page)
        pwbox.grid(row=r, column=1, sticky="ew", padx=(0, 12), pady=5)
        auth_entry = ttk.Entry(pwbox, textvariable=self.auth_var, width=20, show="•")
        auth_entry.pack(side="left", fill="x", expand=True)
        self._secret_entries.append(auth_entry)
        ttk.Checkbutton(pwbox, text="显示", variable=self.show_secrets,
                        command=self._toggle_secrets).pack(side="left", padx=8)
        ttk.Label(page, text="邮箱授权码").grid(row=r, column=0, sticky="e",
                                               padx=(0, 10), pady=5); r += 1
        ttk.Separator(page, orient="horizontal").grid(
            row=r, column=0, columnspan=3, sticky="ew", pady=(12, 6)); r += 1
        tk.Label(page, text="发送服务器（SMTP）", fg="#455a64",
                 font=("Microsoft YaHei UI", 9, "bold")).grid(
            row=r, column=0, columnspan=3, sticky="w", pady=(0, 4)); r += 1
        self._server_row(page, r, "服务器", "smtp_host", "smtp_port", "smtp_encryption"); r += 1
        tk.Label(page, text="QQ / 163 等邮箱需要先在网页端开启 SMTP 服务，再生成「授权码」。\n"
                            "授权码不是登录密码；填写后留空保存表示不修改。",
                 justify="left", fg="#78909c",
                 font=("Microsoft YaHei UI", 9)).grid(
            row=r, column=0, columnspan=3, sticky="w", pady=(14, 0))
        self.vars["account"].trace_add("write", lambda *_a: self._autofill_servers())

    def _build_receive_page(self, nb: ttk.Notebook) -> None:
        page = self._page(nb, "收件与应答")
        page.columnconfigure(1, weight=1)
        r = 0
        self._form_row(page, r, "告警收件人", "recipient",
                       "可与发件邮箱相同"); r += 1

        box = ttk.LabelFrame(page, text="应答邮箱（IMAP）")
        box.grid(row=r, column=0, columnspan=3, sticky="ew", pady=(14, 8))
        box.columnconfigure(1, weight=1)
        rr = 0
        self._server_row(box, rr, "服务器", "imap_host", "imap_port", "imap_encryption"); rr += 1
        self._form_row(box, rr, "IMAP 账号", "ack_account",
                       "留空 = 与发件账号相同", width=24); rr += 1
        pwbox = tk.Frame(box)
        pwbox.grid(row=rr, column=1, sticky="ew", padx=(0, 12), pady=5)
        imap_entry = ttk.Entry(pwbox, textvariable=self.imap_auth_var, width=20, show="•")
        imap_entry.pack(side="left", fill="x", expand=True)
        self._secret_entries.append(imap_entry)
        ttk.Checkbutton(pwbox, text="显示", variable=self.show_secrets,
                        command=self._toggle_secrets).pack(side="left", padx=8)
        ttk.Label(box, text="IMAP 授权码").grid(row=rr, column=0, sticky="e",
                                               padx=(0, 10), pady=5)
        tk.Label(box, text="留空 = 与发件授权码相同", fg="#78909c",
                 font=("Microsoft YaHei UI", 9)).grid(
            row=rr+1, column=1, sticky="ew", padx=(0, 12), pady=5)

        ack = ttk.LabelFrame(page, text="应答白名单")
        ack.grid(row=r + 1, column=0, columnspan=3, sticky="nsew", pady=(4, 0))
        page.rowconfigure(r + 1, weight=1)
        tk.Label(ack, text="只接受以下邮箱的指令。",
                 fg="#78909c", font=("Microsoft YaHei UI", 9)).pack(
            anchor="w", padx=8, pady=(6, 2))
        body = tk.Frame(ack)
        body.pack(fill="both", expand=True, padx=8, pady=(0, 8))
        self.ack_list = tk.Listbox(body, height=4, font=("Consolas", 9))
        self.ack_list.pack(side="left", fill="both", expand=True)
        side = tk.Frame(body)
        side.pack(side="left", fill="y", padx=(8, 0))
        self.ack_var = tk.StringVar()
        ttk.Entry(side, textvariable=self.ack_var, width=20).pack(anchor="w")
        ttk.Button(side, text="添加", command=self._ack_add).pack(anchor="w", pady=(6, 2))
        ttk.Button(side, text="移除所选", command=self._ack_remove).pack(anchor="w")

    def _build_status_page(self, nb: ttk.Notebook) -> None:
        page = self._page(nb, "状态与测试")
        ttk.Label(page, text="连接测试只针对当前选择的邮箱；顶栏可单独启用或停用每个账户。").pack(anchor="w")
        card = ttk.LabelFrame(page, text="当前完成度")
        card.pack(fill="x", pady=(12, 8))
        self.smtp_state = tk.Label(card, text="发送：未完成", anchor="w",
                                   font=("Microsoft YaHei UI", 9))
        self.smtp_state.pack(fill="x", padx=10, pady=(8, 2))
        self.imap_state = tk.Label(card, text="接收：未完成", anchor="w",
                                   font=("Microsoft YaHei UI", 9))
        self.imap_state.pack(fill="x", padx=10, pady=2)
        self.missing_label = tk.Label(card, text="", anchor="w", justify="left",
                                      wraplength=620, fg="#c62828",
                                      font=("Microsoft YaHei UI", 9))
        self.missing_label.pack(fill="x", padx=10, pady=(2, 8))

        test_box = ttk.LabelFrame(page, text="连接测试")
        test_box.pack(fill="x", pady=(8, 8))
        row = tk.Frame(test_box)
        row.pack(fill="x", padx=10, pady=8)
        self.test_btn = self.save_test_btn
        tk.Label(row, text="先保存当前填写内容，再验证账号；不会发送邮件", fg="#78909c",
                 font=("Microsoft YaHei UI", 9)).pack(side="left", padx=8)
        self.smtp_result = tk.Label(test_box, text="", anchor="w",
                                    font=("Microsoft YaHei UI", 9), fg="#607d8b")
        self.smtp_result.pack(fill="x", padx=12)
        self.imap_result = tk.Label(test_box, text="", anchor="w",
                                    font=("Microsoft YaHei UI", 9), fg="#607d8b")
        self.imap_result.pack(fill="x", padx=12, pady=(0, 8))

        tk.Label(page, text="授权码使用 Windows DPAPI 加密保存，不写明文，也不会出现在日志里。",
                 fg="#78909c", font=("Microsoft YaHei UI", 9)).pack(anchor="w", pady=(12, 0))

    def _build_footer(self) -> None:
        bar = tk.Frame(self, bg="#f5f5f5")
        bar.pack(fill="x", side="bottom")
        inner = tk.Frame(bar, bg="#f5f5f5")
        inner.pack(fill="x", padx=12, pady=10)
        tk.Button(inner, text="关闭", width=10, command=self.on_close).pack(side="right")
        self.save_btn = tk.Button(inner, text="保存", width=10, bg="#1565c0", fg="white",
                                  activebackground="#0d47a1", activeforeground="white",
                                  font=("Microsoft YaHei UI", 9, "bold"),
                                  command=self.on_save)
        self.save_btn.pack(side="right", padx=8)
        self.save_test_btn = ttk.Button(inner, text="保存并验证连接", command=self.on_test)
        self.save_test_btn.pack(side="right", padx=(0, 8))
        self.status = tk.Label(inner, text="", anchor="w", bg="#f5f5f5",
                               font=("Microsoft YaHei UI", 9), fg="#607d8b")
        self.status.pack(side="left", fill="x", expand=True)

    # ------------------------------------------------------------- 数据
    def _edited(self, *_):
        if self._loading:
            return
        self._edit_revision += 1
        self.smtp_result.configure(text="")
        self.imap_result.configure(text="")
        if self._operation_busy:
            self.status.configure(text="输入已变化，当前测试结果将作废。", fg="#8B5009")

    def _load_values(self) -> None:
        self._edit_revision += 1
        self._suggested = {}
        self.ack_var.set("")
        self.smtp_result.configure(text="")
        self.imap_result.configure(text="")
        self._loading = True
        cfg = self._mail_call(mail.load_mail_config)
        for key, var in self.vars.items():
            var.set(str(cfg.get(key) or ""))
        self.enabled_var.set(bool(cfg.get("enabled", True)))
        self.ack_entries = [str(a) for a in (cfg.get("ack_allowed_from") or []) if str(a)]
        self._refresh_ack_list()
        self.auth_var.set("")
        self.imap_auth_var.set("")
        self._loading = False
        self.show_secrets.set(False)
        self._toggle_secrets()
        self._refresh_state()
        self._saved_patch = self._patch()

    def _mail_call(self, function, *args, **kwargs):
        with mail.account_scope(self.account_id):
            return function(*args, **kwargs)

    def _refresh_account_choices(self):
        rows = mail.list_accounts()
        self._account_ids = [row['id'] for row in rows]
        self.account_choice.configure(values=["%s · %s" % (row.get('account') or "邮箱 %d（待填写）" % (i + 1), "启用" if row.get('enabled', True) else "停用") for i, row in enumerate(rows)])
        if self.account_id in self._account_ids:
            self.account_choice.current(self._account_ids.index(self.account_id))

    def _resolve_edits(self) -> bool:
        dirty = self._patch() != getattr(self, '_saved_patch', self._patch()) or bool(self.auth_var.get() or self.imap_auth_var.get() or self.ack_var.get().strip())
        if not dirty:
            self._discard_blank_draft()
            return True
        answer = messagebox.askyesnocancel("未保存的邮箱设置", "切换前保存当前邮箱的修改吗？", parent=self)
        if answer is None:
            return False
        if answer:
            return self.on_save()
        self._discard_blank_draft()
        return True

    def _discard_blank_draft(self):
        if self._draft_id is not None:
            mail.discard_unedited_draft(self._draft_id)
            self._draft_id = None

    def _select_account(self, _event=None):
        index = self.account_choice.current()
        ident = self._account_ids[index] if 0 <= index < len(self._account_ids) else self.account_id
        if ident == self.account_id:
            return
        if not self._resolve_edits():
            self._refresh_account_choices()
            return
        self.account_id = ident
        self._load_values()
        self._refresh_account_choices()
        self.smtp_result.configure(text="")
        self.imap_result.configure(text="")
        self.status.configure(text="已切换邮箱")

    def on_new_account(self):
        if self._operation_busy or not self._resolve_edits():
            return
        self._discard_blank_draft()
        self.account_id = mail.create_account()
        self._draft_id = self.account_id
        self._load_values()
        self.enabled_var.set(True)
        self._refresh_account_choices()
        self.status.configure(text="填写新邮箱并保存后启用；其他邮箱保持原设置。")

    def _account_label(self) -> str:
        return self.vars['account'].get().strip() or "这个未填写的邮箱"

    def on_delete_account(self):
        """删除当前邮箱及其授权码；至少保留一个账户，避免进入无邮箱状态。"""
        if self._operation_busy:
            return
        rows = mail.list_accounts()
        if len(rows) <= 1:
            self.status.configure(text="至少保留一个邮箱账户；如要重置，请用「清除此邮箱数据」。", fg="#c62828")
            return
        if not messagebox.askyesno("删除邮箱",
                                   "删除「%s」？\n\n该邮箱保存的授权码和填写内容会一并删除，其他邮箱不受影响。"
                                   % self._account_label(), parent=self):
            return
        removed = self._account_label()
        res = mail.delete_account(self.account_id)
        if not res.get('ok'):
            self.status.configure(text=str(res.get('error')), fg="#c62828")
            self._flash_banner(str(res.get('error')), level="error")
            return
        self.changed = True
        self._draft_id = None
        remaining = mail.list_accounts()
        self.account_id = remaining[0]['id'] if remaining else 'default'
        self._load_values()
        self._refresh_account_choices()
        self.smtp_result.configure(text="")
        self.imap_result.configure(text="")
        self.status.configure(text="邮箱已删除；其授权码与填写内容已清除。", fg="#2e7d32")
        self._flash_banner("✓ 已删除「%s」；其授权码与填写内容已清除。" % removed)

    def on_clear_account(self):
        """清空当前邮箱的填写内容与授权码，账户条目保留但停用。"""
        if self._operation_busy:
            return
        if not messagebox.askyesno("清除邮箱数据",
                                   "清除「%s」的填写内容和授权码？\n\n账户条目会保留为停用状态。"
                                   % self._account_label(), parent=self):
            return
        res = self._mail_call(mail.clear_account_data, self.account_id)
        if not res.get('ok'):
            self.status.configure(text=str(res.get('error')), fg="#c62828")
            self._flash_banner(str(res.get('error')), level="error")
            return
        self.changed = True
        self._draft_id = None
        self._load_values()
        self._refresh_account_choices()
        self.smtp_result.configure(text="")
        self.imap_result.configure(text="")
        self.status.configure(text="已清除该邮箱的填写内容与授权码。", fg="#2e7d32")
        self._flash_banner("✓ 已清除该邮箱的填写内容与授权码；条目保留为停用。")

    def _toggle_account(self):
        want = self.enabled_var.get()
        if want and not self.on_save():
            self.enabled_var.set(False)
            return
        saved = dict(getattr(self, '_saved_patch', self._patch()))
        saved['enabled'] = want
        # Do not discard unrelated pending form edits or require secrets to disable.
        self._mail_call(mail.set_account_enabled, self.account_id, want)
        self.changed = True
        self._saved_patch = saved
        self._refresh_state()
        self._refresh_account_choices()
        self.status.configure(text="此邮箱已启用" if want else "此邮箱已停用，不再通过它发送或读取回复。")

    def _refresh_ack_list(self) -> None:
        self.ack_list.delete(0, "end")
        for item in self.ack_entries:
            self.ack_list.insert("end", item)

    def _patch(self) -> dict[str, Any]:
        return {
            "enabled": bool(self.enabled_var.get()),
            "account": self.vars["account"].get(),
            "sender_name": self.vars["sender_name"].get(),
            "smtp_host": self.vars["smtp_host"].get(),
            "smtp_port": self.vars["smtp_port"].get(),
            "smtp_encryption": self.vars["smtp_encryption"].get(),
            "imap_host": self.vars["imap_host"].get(),
            "imap_port": self.vars["imap_port"].get(),
            "imap_encryption": self.vars["imap_encryption"].get(),
            "recipient": self.vars["recipient"].get(),
            "ack_account": self.vars["ack_account"].get(),
            "ack_allowed_from": list(self.ack_entries),
        }

    def _refresh_state(self) -> None:
        """用 mail.status() 刷新两枚徽标与完成度文案（不读取、不显示凭据）。"""
        try:
            st = self._mail_call(mail.status)
        except Exception as exc:
            st = {"ok": False, "smtp_ok": False, "imap_ok": False,
                  "detail": "%s: %s" % (type(exc).__name__, exc)}
        self._mail_status = dict(st)
        for badge, name, ok in ((self.badge_smtp, "发送", st.get("smtp_ok")),
                                (self.badge_imap, "接收", st.get("imap_ok"))):
            badge.config(text="%s %s" % (name, "已配置" if ok else "未完成"),
                         bg="#e8f5e9" if ok else "#ffebee",
                         fg="#1b5e20" if ok else "#b71c1c")
        self.smtp_state.config(
            text="发送：%s" % ("已配置" if st.get("smtp_ok") else "未完成"),
            fg="#1b5e20" if st.get("smtp_ok") else "#b71c1c")
        self.imap_state.config(
            text="接收：%s" % ("已配置" if st.get("imap_ok") else "未完成"),
            fg="#1b5e20" if st.get("imap_ok") else "#b71c1c")
        detail = st.get("detail") or ""
        if not st.get("enabled", True):
            detail = "邮件通道已停用。"
        self.missing_label.config(text=detail)

    def _toggle_secrets(self) -> None:
        show = "" if self.show_secrets.get() else "•"
        for entry in self._secret_entries:
            entry.config(show=show)

    def _autofill_servers(self) -> None:
        """只改动本次编辑中自动填写、且此后没有被手动改过的值。"""
        if self._loading:
            return
        preset = guess_mail_servers(self.vars["account"].get())
        for proto in ("smtp", "imap"):
            host = proto + "_host"
            if self.vars[host].get().strip() and self.vars[host].get() != self._suggested.get(host):
                continue
            for suffix in ("_host", "_port", "_encryption"):
                key = proto + suffix
                old = self.vars[key].get()
                automatic = self._suggested.get(key, str(mail.DEFAULT_MAIL_CONFIG.get(key, "")))
                if old and old != automatic:
                    continue
                new = str(preset.get(key, mail.DEFAULT_MAIL_CONFIG.get(key, "")))
                self.vars[key].set(new)
                self._suggested[key] = new

    def _ack_add(self) -> None:
        value = self.ack_var.get().strip()
        if not value:
            return
        if not _email_ok(value):
            self.status.config(text="应答白名单必须是邮箱地址", fg="#c62828")
            return
        if value not in self.ack_entries:
            self.ack_entries.append(value)
            self._refresh_ack_list()
        self.ack_var.set("")
        self.status.config(text="已加入白名单（保存后生效）", fg="#2e7d32")

    def _ack_remove(self) -> None:
        sel = self.ack_list.curselection()
        if not sel:
            self.status.config(text="先选中要移除的地址", fg="#c62828")
            return
        del self.ack_entries[sel[0]]
        self._edited()
        self._refresh_ack_list()

    def _center(self, master: tk.Misc) -> None:
        try:
            self.update_idletasks()
            sw, sh = self.winfo_screenwidth(), self.winfo_screenheight()
            mx, my = master.winfo_rootx(), master.winfo_rooty()
            mw, mh = master.winfo_width(), master.winfo_height()
            w, h = getattr(self, "_fit_size", (self.winfo_width(), self.winfo_height()))
            x = min(max(0, mx + (mw - w) // 2), max(0, sw - w))
            y = min(max(0, my + (mh - h) // 2), max(0, sh - h))
            self.geometry("+%d+%d" % (x, y))
        except tk.TclError:
            pass

    # ------------------------------------------------------------- 动作
    def _has_changes(self) -> bool:
        return (self._patch() != getattr(self, '_saved_patch', self._patch())
                or bool(self.auth_var.get().strip())
                or bool(self.imap_auth_var.get().strip()))

    def on_save(self) -> bool:
        if self._operation_busy:
            self._flash_banner("正在验证连接，请稍候再保存。", level="warn")
            return False
        if self.ack_var.get().strip():
            self.status.config(text="应答地址尚未加入列表，请点「添加」后再保存。", fg="#b42318")
            self._flash_banner("应答地址还没加入白名单：请点「添加」后再保存。", level="error")
            return False
        if not self._has_changes():
            self.status.config(text="没有需要保存的修改", fg="#607d8b")
            self._flash_banner("没有需要保存的修改；当前内容与已保存的一致。", level="ok")
            return True
        res = self._mail_call(save_mail_settings, self._patch(), self.auth_var.get(),
                                 self.imap_auth_var.get())
        if not res.get("ok"):
            self.status.config(text="保存失败：%s" % res.get("error"), fg="#c62828")
            self._flash_banner("保存失败：%s" % res.get("error"), level="error")
            return False
        self.changed = True
        self._draft_id = None
        self.status.config(text="已保存", fg="#2e7d32")
        self.auth_var.set("")
        self.imap_auth_var.set("")
        self._refresh_state()
        self._saved_patch = self._patch()
        self._refresh_account_choices()
        st = self._mail_status or {}
        text = "✓ 已保存：发送 %s · 接收 %s" % (
            "已配置" if st.get("smtp_ok") else "未完成",
            "已配置" if st.get("imap_ok") else "未完成")
        if not (st.get("smtp_ok") and st.get("imap_ok")):
            text += "。%s" % (st.get("detail") or "可点「保存并验证连接」检查账号")
        self._flash_banner(text, level="ok" if st.get("smtp_ok") and st.get("imap_ok") else "warn")
        return True

    def on_test(self) -> None:
        if self._operation_busy or not self.on_save():
            return
        self.status.config(text="正在测试连接…", fg="#607d8b")
        self._set_busy(True)
        self.smtp_result.config(text="发送：测试中…", fg="#607d8b")
        self.imap_result.config(text="接收：测试中…", fg="#607d8b")
        token = (self.account_id, self._edit_revision)
        threading.Thread(target=self._test_worker, args=(token,), daemon=True).start()
        self._poll_after = self.after(30, self._poll_results)

    def _test_worker(self, token) -> None:
        try:
            with mail.account_scope(token[0]):
                res = mail.test_connection()
        except Exception as exc:
            res = {"ok": False, "smtp": {"error": type(exc).__name__}, "imap": {"error": type(exc).__name__}}
        self._results.put(("test", (token, res)))

    def on_close(self) -> None:
        dirty = (self._patch() != getattr(self, "_saved_patch", self._patch())
                 or bool(self.auth_var.get()) or bool(self.imap_auth_var.get()) or bool(self.ack_var.get().strip()))
        if dirty:
            choice = messagebox.askyesnocancel("未保存的邮箱设置", "关闭前保存修改吗？", parent=self)
            if choice is None:
                return
            if choice and not self.on_save():
                return
        self._discard_blank_draft()
        self.destroy()

    def destroy(self) -> None:
        handle = getattr(self, "_poll_after", None)
        if handle:
            self.after_cancel(handle)
        banner = getattr(self, "_banner_after", None)
        if banner:
            self.after_cancel(banner)
        super().destroy()

    def _set_busy(self, busy) -> None:
        self._operation_busy = busy
        self.account_choice.configure(state="disabled" if busy else "readonly")
        for widget in (self.save_btn, self.save_test_btn, self.new_account_btn,
                       self.enable_account_btn, self.delete_account_btn,
                       self.clear_account_btn):
            widget.configure(state="disabled" if busy else "normal")

    def _poll_results(self) -> None:
        if not self.winfo_exists():
            return
        try:
            while True:
                kind, result = self._results.get_nowait()
                self._set_busy(False)
                if kind == "test":
                    token, response = result
                    if token != (self.account_id, self._edit_revision):
                        self.status.configure(text="当前内容未验证，请重新测试。", fg="#8B5009")
                        self.smtp_result.configure(text="")
                        self.imap_result.configure(text="")
                    else:
                        self._test_done(response)
        except queue.Empty:
            pass
        self._poll_after = (self.after(100, self._poll_results)
                            if getattr(self, "_operation_busy", False) else None)

    def _test_done(self, res: dict[str, Any]) -> None:
        self.test_btn.config(state="normal")
        smtp = res.get("smtp") or {}
        imap = res.get("imap") or {}
        self.smtp_result.config(
            text="发送：%s" % ("连接成功" if smtp.get("ok")
                              else "失败（%s）" % (smtp.get("error") or "未知原因")),
            fg="#1b5e20" if smtp.get("ok") else "#b71c1c")
        self.imap_result.config(
            text="接收：%s" % ("连接成功" if imap.get("ok")
                              else "失败（%s）" % (imap.get("error") or "未知原因")),
            fg="#1b5e20" if imap.get("ok") else "#b71c1c")
        self.status.config(text="测试完成" if res.get("ok") else "有环节未通过，请按提示检查",
                           fg="#2e7d32" if res.get("ok") else "#c62828")
        self._refresh_state()


def installation_id() -> str:
    identity = sc.read_json(paths.exe_dir() / "install-instance.json", default={}) or {}
    return str(identity.get("installation_id") or "") if isinstance(identity, dict) else ""


def needs_initial_setup() -> bool:
    marker = sc.read_json(sc.SENTINEL_DIR / "setup.json", default=None)
    installed = installation_id()
    if installed:
        return not (isinstance(marker, dict) and marker.get("completed")
                    and marker.get("installation_id") == installed)
    if isinstance(marker, dict):
        return not bool(marker.get("completed"))
    # Existing installations keep their configuration, including a chosen default code.
    if sc.load_state().get("session"):
        return False
    return not bool(mail_summary().get("ok"))


def validate_setup_code(code: str, confirm: str) -> str:
    if not code.isdigit() or not 4 <= len(code) <= 8:
        return "远程口令应为 4–8 位数字。"
    if not auth.usable(code):
        return "请使用 4–8 位半角数字。"
    if code != confirm:
        return "两次填写的远程口令不一致，请重新确认。"
    return ""


class KeyCaptureDialog(tk.Toplevel):
    """捕获一个非修饰键；结果 ``self.result`` 为键名或 None。"""

    def __init__(self, master, title: str, prompt: str):
        super().__init__(master)
        self.title(title)
        self.result: str | None = None
        self.resizable(False, False)
        self.transient(master)
        fit_window(self, 480, 240, 420, 200)
        frame = ttk.Frame(self, padding=18)
        frame.pack(fill="both", expand=True)
        ttk.Label(frame, text=prompt, justify="left", wraplength=420).pack(anchor="w")
        self._hint = ttk.Label(frame, text="等待按键…", foreground="#526478")
        self._hint.pack(anchor="w", pady=(12, 0))
        ttk.Button(frame, text="取消", command=self._cancel).pack(side="right", pady=(16, 0))
        self.bind("<KeyPress>", self._on_key)
        self.bind("<Escape>", lambda _e: self._cancel())
        self.protocol("WM_DELETE_WINDOW", self._cancel)
        self.grab_set()
        self.focus_force()
        self.wait_window()

    def _on_key(self, event) -> str:
        if event.keysym == "Escape":
            self._cancel()
            return "break"
        name = sc.keysym_to_local_key(event.keysym)
        if not name:
            self._hint.configure(text="这个键不支持，请换 Delete、F1–F24、字母/数字或方向键。",
                                 foreground="#b42318")
            return "break"
        self.result = name
        self.grab_release()
        self.destroy()
        return "break"

    def _cancel(self) -> None:
        self.result = None
        self.grab_release()
        self.destroy()


def action_button(parent, label, command, primary=False):
    return tk.Button(parent, text=label, command=command, padx=16, pady=8,
        bg="#11654F" if primary else "#E3EFEC", fg="white" if primary else "#104D41",
        activebackground="#0C4E3D" if primary else "#CBE3DB",
        activeforeground="white" if primary else "#104D41",
        relief="flat", borderwidth=0, takefocus=True, cursor="hand2",
        highlightcolor="#2679C6", highlightthickness=2, highlightbackground=parent.cget("bg"),
        disabledforeground="#7C918A", font=("Microsoft YaHei UI", 10, "bold"))


class ArmConfirmDialog(tk.Toplevel):
    """The chosen action fixes the timing for this session only."""

    def __init__(self, master, text: str, immediate=False):
        super().__init__(master, bg="white")
        self.result = False
        self.title("哨兵控制台")
        self.transient(master)
        scale = max(1.0, self.winfo_fpixels("1i") / 120)
        fit_window(self, int(590*scale), int(416*scale), 410, 300)
        label = "立即警戒" if immediate else "启用保护"
        footer = tk.Frame(self, bg="#F3F6F8", padx=20, pady=14)
        footer.pack(side="bottom", fill="x")
        action_button(footer, label, self._ok, True).pack(side="right")
        cancel = action_button(footer, "取消", self.destroy)
        cancel.pack(side="right", padx=8)
        title, _, details = text.partition("\n")
        heading = tk.Label(self, text=title, bg="white", fg="#183549",
                           font=("Microsoft YaHei UI", 15, "bold"), anchor="w", justify="left")
        heading.pack(fill="x", padx=24, pady=(22, 8))
        heading.bind("<Configure>", lambda e: heading.configure(wraplength=max(200, e.width-4)))
        body = tk.Text(self, wrap="char", height=4, relief="flat", spacing3=8,
                       font=("Microsoft YaHei UI", 10), padx=22, pady=6,
                       background="white", foreground="#344B5D")
        body.insert("1.0", details)
        body.configure(state="disabled", takefocus=True)
        bar = ttk.Scrollbar(self, orient="vertical", command=body.yview)
        def scroll(a, b):
            if float(b) - float(a) < .999:
                if not bar.winfo_manager():
                    bar.pack(side="right", fill="y", before=body)
                bar.set(a, b)
            else:
                bar.pack_forget()
        body.configure(yscrollcommand=scroll)
        body.pack(fill="both", expand=True)
        self.bind("<Escape>", lambda _e: self.destroy())
        self.grab_set()
        cancel.focus_set()
        self.wait_window()

    def _ok(self):
        self.result = True
        self.destroy()


def _request_guard_sync(parent):
    import ctypes
    import sentinel_shutdown as sd
    sid = sd.identity().get("owner_sid")
    if sid:
        launch = ctypes.windll.shell32.ShellExecuteW
        launch.restype = ctypes.c_ssize_t
        rc = launch(None,"runas",str(Path(sys.executable).with_name("Sentinel.exe")),
                    "guard-sync "+sid,None,0)
        if rc > 32:
            return
    messagebox.showwarning("哨兵","未启动同步。可在“应答与关机设置”中重新同步登录前保护。",parent=parent)


def _setup_guard_files():
    if not getattr(sys,"frozen",False) or any(os.getenv(k) for k in
            ("SENTINEL_DRY_RUN","SENTINEL_HOME","SENTINEL_PROGRAMDATA")):
        return None
    try:
        files = [sc.CONFIG_PATH, *sorted(sc.SENTINEL_DIR.glob("sentinel_mail*.json"))]
        return [(p.name,p.stat().st_mtime_ns,p.stat().st_size) for p in files if p.is_file()]
    except OSError:
        return None


class InitialSetupDialog(tk.Toplevel):
    """First use. Optional mail and required credentials, independent of the guide."""

    def __init__(self, master):
        super().__init__(master, bg="white")
        self.completed = False
        self.step = 0
        self.installation_id = installation_id()
        self.progress_path = sc.SENTINEL_DIR / "onboarding.json"
        progress = sc.read_json(self.progress_path, default={}) or {}
        if not isinstance(progress, dict) or progress.get("installation_id") != self.installation_id:
            progress = {}
        saved_code = sc.load_config().get("reply_code")
        self._code_saved = auth.usable(saved_code)
        self._guard_files = _setup_guard_files()

        self._skipped = progress.get("mail_skipped") is True
        self._email_existing = bool(mail_summary().get("ok"))
        self.title("哨兵控制台 · 首次设置")
        scale = max(1.0, self.winfo_fpixels("1i") / 120)
        fit_window(self, int(612*scale), int(594*scale), 450, 390)
        sc.write_json_atomic(sc.SENTINEL_DIR / "setup.json", {"completed": False, "installation_id": self.installation_id})
        self.account, self.auth, self.recipient = (tk.StringVar(self) for _ in range(3))
        self._last_account = ""
        self.code, self.confirm = tk.StringVar(self), tk.StringVar(self)
        self._local_key_name = (
            sc.parse_local_key(sc.load_config().get("local_disarm_key", ""))
            or {"name": "DELETE"})["name"]
        self.account.trace_add("write", self._fill_recipient)
        heading = tk.Frame(self, bg="white", padx=28, pady=12)
        heading.pack(fill="x")
        self.step_label = tk.Label(heading, bg="white", fg="#11654F", font=("Microsoft YaHei UI", 10, "bold"))
        self.step_label.pack(side="right")
        self.heading = tk.Label(heading, bg="white", fg="#182F43", font=("Microsoft YaHei UI", 17, "bold"))
        self.heading.pack(side="left")
        footer = tk.Frame(self, bg="#F3F6F8", padx=24, pady=14)
        footer.pack(fill="x", side="bottom")
        self.next_btn = action_button(footer, "保存并继续", self.on_next, True)
        self.next_btn.pack(side="right")
        self.skip_btn = action_button(footer, "跳过邮箱设置", self.on_skip)
        self.back_btn = action_button(footer, "上一步", self.on_back)
        self.feedback = tk.Label(self, text="", fg="#B42318", bg="white", anchor="w",
                                 justify="left", wraplength=380, font=("Microsoft YaHei UI", 10))
        self.feedback.pack(side="bottom", fill="x", padx=28, pady=2)
        style = ttk.Style(self)
        style.layout("Setup.TNotebook.Tab", [])
        style.layout("Setup.TNotebook", [("Notebook.padding", {"sticky": "nswe"})])
        self.pages = ttk.Notebook(self, style="Setup.TNotebook", takefocus=False)
        self.pages.pack(fill="both", expand=True, padx=4)
        self._page_pairs = [Console._scrollable_tab(self, self.pages, title, "white")
                            for title in ("告警邮箱", "保护口令")]
        email_page, _ = self._page_pairs[0]
        key_page, _ = self._page_pairs[1]
        self.email_hint = self._note(email_page, "")
        self.first_field = self._field(email_page, "发件邮箱", self.account)
        self._field(email_page, "邮箱授权码", self.auth, secret=True)
        self._field(email_page, "告警收件人", self.recipient)
        self._note(email_page, "在邮箱中开启 SMTP 和 IMAP，使用服务商生成的授权码。")
        action_button(email_page, "服务器与账户设置…", self.on_advanced).pack(anchor="w", padx=22, pady=(6, 2))
        key_row = tk.Frame(key_page, bg="white")
        key_row.pack(fill="x", padx=24, pady=(5, 2))
        change = action_button(key_row, "更换按键…", self.on_capture_local_key)
        change.configure(padx=10, pady=3)
        change.pack(side="right")
        tk.Label(key_row, text="本机解除键", bg="white", fg="#19394C",
                 font=("Microsoft YaHei UI", 11, "bold")).pack(side="left")
        self.local_key_hint = self._note(key_page, (
            "默认 Delete。按下即可解除保护，锁屏后请用 Windows 解锁。"
            if self._local_key_name == "DELETE" else "已设置。按下即可解除保护，锁屏后请用 Windows 解锁。"))
        tk.Frame(key_page, height=1, bg="#DEE7E9").pack(fill="x", padx=24, pady=(15, 6))
        self._note(key_page, "远程应答口令（可选）", True)
        self.code_hint = self._note(key_page, "")
        self.code_entry = self._field(key_page, "口令（4–8 位数字）", self.code, True)
        self.confirm_entry = self._field(key_page, "确认口令", self.confirm, True)
        self._note(key_page, "保护需手动启用。邮箱可选。更改设置后会请求管理员授权，同步本机策略和可用的加密应答凭据。")
        for page, canvas in self._page_pairs:
            Console._bind_wheel_tree(self, page, canvas)
        self._reload_email()
        try:
            old = int(progress.get("step", 0))
        except (TypeError, ValueError):
            old = 0
        resume = old >= (1 if progress.get("layout") == 2 else 2)
        self._show_step(int(resume and (self._skipped or self._email_existing)))
        self.protocol("WM_DELETE_WINDOW", self.on_close)
        self.bind("<Escape>", lambda _e: self.on_close())
        self.grab_set()

    def _note(self, parent, text, bold=False):
        label = tk.Label(parent, text=text, bg="white", fg="#19394C" if bold else "#485E70",
                         font=("Microsoft YaHei UI", 11 if bold else 10, "bold" if bold else "normal"),
                         anchor="w", justify="left", wraplength=500)
        label.pack(fill="x", padx=24, pady=(8 if bold else 3, 3))
        label.bind("<Configure>", lambda e: label.configure(wraplength=max(180, e.width - 4)))
        return label

    def _field(self, parent, title, variable, secret=False):
        box = tk.Frame(parent, bg="white")
        box.pack(fill="x", padx=24, pady=5)
        tk.Label(box, text=title, bg="white", fg="#19394C", font=("Microsoft YaHei UI", 10)).pack(anchor="w", pady=(0, 3))
        entry = ttk.Entry(box, textvariable=variable, show="•" if secret else "", font=("Microsoft YaHei UI", 11))
        entry.pack(fill="x", ipady=3)
        entry.bind("<FocusIn>", lambda e: self._reveal(box))
        return entry

    def _reveal(self, box):
        page, canvas = self._page_pairs[self.step]
        y = box.winfo_y()
        offset = canvas.canvasy(0)
        if y < offset or y + box.winfo_height() > offset + canvas.winfo_height():
            canvas.yview_moveto(y / max(1, page.winfo_height()))

    def _fill_recipient(self, *_args):
        if not self.recipient.get().strip() or self.recipient.get().strip() == self._last_account:
            self.recipient.set(self.account.get().strip())
        self._last_account = self.account.get().strip()

    def _reload_email(self):
        cfg = mail.load_mail_config()
        self.account.set(cfg.get("account", ""))
        self.recipient.set(cfg.get("recipient") or cfg.get("account") or "")
        self.auth.set("")

    def on_advanced(self):
        # Transfer typed values to the editor in memory; opening it does not save.
        dialog = MailSettingsDialog(self)
        if self.account.get().strip():
            dialog.vars['account'].set(self.account.get().strip())
        if self.recipient.get().strip():
            dialog.vars['recipient'].set(self.recipient.get().strip())
        dialog.auth_var.set(self.auth.get())
        self.wait_window(dialog)
        if getattr(dialog, "changed", False):
            self._email_existing = bool(mail_summary().get("ok"))
            self._reload_email()
            self._show_step(0)
        self.grab_set()

    def _save_email(self) -> bool:
        account, recipient = self.account.get().strip(), self.recipient.get().strip()
        if not _email_ok(account) or not _email_ok(recipient):
            self.feedback.configure(text="请填写有效的发件邮箱和告警收件人。")
            return False
        cfg = mail.load_mail_config()
        preset = guess_mail_servers(account)
        if cfg.get('account') != account and not preset:
            self.feedback.configure(text="此邮箱需要手动填写服务器，请打开高级邮箱设置。")
            return False
        if preset and (cfg.get('account') != account or not cfg.get('smtp_host') or not cfg.get('imap_host')):
            cfg.update(preset)
        cfg.update(account=account, recipient=recipient, enabled=True)
        cfg['ack_allowed_from'] = list(dict.fromkeys([*cfg.get('ack_allowed_from', []), recipient]))
        if not cfg.get('smtp_host') or not cfg.get('imap_host'):
            self.feedback.configure(text="请打开高级设置，填写发送和接收服务器。")
            return False
        result = save_mail_settings(cfg, self.auth.get())
        if not result.get('ok'):
            self.feedback.configure(text="邮箱尚未保存：%s" % result.get('error'))
            return False
        self.auth.set("")
        return True

    def _can_continue(self):
        self.feedback.configure(text="")
        if sc.load_state().get("armed"):
            self.feedback.configure(text="请先解除保护。")
            return False
        if installation_id() != self.installation_id:
            self.feedback.configure(text="安装已更新，请重新打开控制台。")
            return False
        return True

    def on_skip(self):
        if self.step != 0 or not self._can_continue():
            return
        # Discard only the draft. Existing profiles and secrets stay untouched.
        self._reload_email()
        self._skipped = True
        self._show_step(1)

    def on_next(self):
        if not self._can_continue():
            return
        if self.step == 0:
            existing = mail.load_mail_config()
            unchanged = (self._email_existing and not self.auth.get()
                         and self.account.get().strip() == existing.get("account")
                         and self.recipient.get().strip() == (existing.get("recipient") or existing.get("account")))
            if not unchanged and not self._save_email():
                return
            self._email_existing, self._skipped = True, False
            self._show_step(1)
            return
        if not (self._email_existing or self._skipped):
            self._show_step(0)
            return
        try:
            if self.code.get() or self.confirm.get():
                error = validate_setup_code(self.code.get(), self.confirm.get())
                if error:
                    self.feedback.configure(text=error)
                    return
                result = set_reply_code(self.code.get())
                if not result.get("ok"):
                    self.feedback.configure(text="口令保存失败，%s" % result.get("error"))
                    return
                self._code_saved = True

                self.code.set("")
                self.confirm.set("")
                self._show_step(1)
            result = set_local_key(self._local_key_name, setup=True)
            if not result.get("ok"):
                self.feedback.configure(text="按键保存失败，%s" % result.get("error"))
                return
            if not self._can_continue():
                return
            sc.write_json_atomic(sc.SENTINEL_DIR / "setup.json", {
                "completed": True, "completed_at": sc.iso(), "installation_id": self.installation_id,
                "mail_skipped": self._skipped})
        except OSError:
            self.feedback.configure(text="设置保存失败，请检查数据目录权限。")
            return
        self.completed = True
        self.destroy()

    def _show_step(self, step):
        self.step = step
        self.pages.tab(step, state="normal")
        self.pages.select(step)
        self.pages.tab(1-step, state="disabled")
        self.step_label.configure(text="%d / 2" % (step+1))
        self.heading.configure(text="告警邮箱（可选）" if step == 0 else "确认保护设置")
        self.email_hint.configure(text="跳过将保留已保存的邮箱，忽略本页未保存的修改。"
                                  if self._email_existing else "用于接收告警和远程应答。可跳过，稍后在设置中添加。")
        self.next_btn.configure(text="完成设置" if step else ("继续" if self._email_existing else "保存并继续"))
        (self.skip_btn if step else self.back_btn).pack_forget()
        (self.back_btn if step else self.skip_btn).pack(side="left")
        self.code_hint.configure(text=(
            "已保存。留空沿用当前口令，填两次可更改。"
            if self._code_saved else "留空可稍后设置，当前无法远程应答。"))
        self._page_pairs[step][1].yview_moveto(0)
        (self.code_entry if step else self.first_field).focus_set()
        try:
            sc.write_json_atomic(self.progress_path, {"installation_id": self.installation_id,
                "layout": 2, "step": step, "code_saved": self._code_saved, "mail_skipped": self._skipped})
        except OSError:
            self.feedback.configure(text="无法保存进度，下次需重新设置。")

    def on_capture_local_key(self):
        name = KeyCaptureDialog(self, "本机解除键", "请按一个键，如 F9、字母或方向键。").result
        self.grab_set()
        if name:
            self._local_key_name = name
            self.local_key_hint.configure(text="已录入新按键，完成设置后生效。", fg="#176344")

    def on_back(self):
        self.feedback.configure(text="")
        self._show_step(0)

    def on_close(self):
        if messagebox.askyesno("退出设置", "已保存的设置会保留，未保存的输入将丢失。确定退出？", parent=self):
            self.destroy()


def _enable_dpi_awareness() -> None:
    """系统级 DPI 感知：避免 125%/150% 缩放下 Tk 界面发虚。"""
    try:
        import ctypes
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
        return
    except Exception:
        pass
    try:
        import ctypes
        ctypes.windll.user32.SetProcessDPIAware()
    except Exception:
        pass


def _use_windows_icons(window, handles):
    """Tk can resample the 16px frame at 125% DPI. Use Windows' exact sizes."""
    if sys.platform != "win32":
        return
    import ctypes as ct
    from ctypes import wintypes as wt
    user = ct.WinDLL("user32")
    user.LoadImageW.argtypes = (wt.HINSTANCE, wt.LPCWSTR, wt.UINT, ct.c_int, ct.c_int, wt.UINT)
    user.LoadImageW.restype = wt.HANDLE
    user.SendMessageW.argtypes = (wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM)
    user.SendMessageW.restype = ct.c_ssize_t
    icon = str(paths.app_root() / "icons" / "sentinel.ico")

    def mapped(event=None):
        if event is not None and event.widget is not window:
            return
        hwnd = int(window.wm_frame(), 0)
        for kind, metric in ((0, 49), (1, 11)):  # SM_CXSMICON, SM_CXICON
            size = user.GetSystemMetrics(metric)
            if size > 0 and size not in handles:
                handles[size] = user.LoadImageW(None, icon, 1, size, size, 0x10)
            if handles.get(size):
                user.SendMessageW(hwnd, 0x80, kind, handles[size])  # WM_SETICON

    window.bind("<Map>", mapped, add="+")
    if window.winfo_ismapped():
        mapped()


def main(desktop=None) -> int:
    _enable_dpi_awareness()
    pid_file = sc.SENTINEL_DIR / "console.pid"
    icon_handles = {}
    try:
        root = tk.Tk()
        # Set the Tk default before onboarding so new dialog windows inherit it.
        if sys.platform == "win32":
            try:
                root.iconbitmap(default=str(paths.app_root() / "icons" / "sentinel.ico"))
            except tk.TclError:
                logmod.get_logger("app").warning("无法加载哨兵窗口图标", exc_info=True)
        if desktop is not None:
            root._desktop_events = desktop
            def activate(_event):
                current = root.grab_current()
                window = current.winfo_toplevel() if current is not None else root
                if root.state() == "iconic":
                    root.deiconify()
                window.deiconify()
                window.lift()
                window.focus_force()
            root.bind("<<SentinelActivate>>", activate)
            # Setup may run a nested wait_window before the outer mainloop.
            if hasattr(root.tk, "willdispatch"):
                root.tk.willdispatch()
            desktop.start(root)
        try:
            checked_state, _ = sc.protection_inputs()
        except (OSError, ValueError, RecursionError):
            checked_state = None
        if checked_state is not None and not checked_state.get("armed") and needs_initial_setup():
            root.withdraw()
            wizard = InitialSetupDialog(root)
            _use_windows_icons(wizard, icon_handles)
            root.wait_window(wizard)
            if not wizard.completed:
                root.destroy()
                return 0
            root.deiconify()
            if wizard._guard_files is not None and wizard._guard_files != _setup_guard_files():
                _request_guard_sync(root)
        _use_windows_icons(root, icon_handles)
        Console(root)
        # 自报 PID：核心据此豁免"控制台窗口里的输入"（输密码不该算入侵）。
        try:
            pid_file.write_text(str(os.getpid()), encoding="utf-8")
        except Exception:
            pass
        root.lift()
        root.focus_force()
        root.mainloop()
        return 0
    except Exception:
        # 用 pythonw 启动时没有控制台，异常必须落盘，否则表现为"双击没反应"
        try:
            logmod.get_logger("app").exception("console crashed")
        except Exception:
            pass
        raise
    finally:
        if icon_handles:
            import ctypes
            for handle in icon_handles.values():
                if handle:
                    ctypes.windll.user32.DestroyIcon(ctypes.c_void_p(handle))
        try:
            if pid_file.read_text(encoding="utf-8").strip() == str(os.getpid()):
                pid_file.unlink()
        except Exception:
            pass


if __name__ == "__main__":
    sys.exit(main())
