#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""哨兵兜底层（C4）：自动锁屏（LockWorkStation）+ 前置快照 + 自动化暂停。

明确**不做关机/注销**——锁屏是非破坏性的，解锁即恢复，这也是超时锁屏可以设短的前提。
锁屏前先暂停依赖交互桌面的自动化，避免打断在途 UI 自动化；解除武装时按
记录恢复。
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

import sentinel_common as sc  # noqa: E402
import sentinel_shutdown as sd

PAUSE_STATE_KEY = "paused_tasks"
PAUSE_FILE = "paused_tasks.json"


def _paused_path() -> Path:
    # 刻意不写 state.json：哨兵核心每轮都会回写自己内存里的 state 副本，
    # 看门狗/CLI 在同一时刻写 paused_tasks 会被它覆盖，导致任务永久停用。
    return sc.SENTINEL_DIR / PAUSE_FILE


def _ps(cmd: str, timeout: int = 30) -> tuple[int, str]:
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", cmd],
                           capture_output=True, timeout=timeout, creationflags=0x08000000)
        return r.returncode, (r.stdout + r.stderr).decode("utf-8", "replace").strip()
    except Exception as exc:
        return -1, "%s: %s" % (type(exc).__name__, exc)


def pause_tasks(config: dict[str, Any], session: str) -> list[str]:
    """禁用配置里列出的计划任务；返回实际被暂停的任务名。"""
    paused: list[str] = []
    for name in config.get("pause_tasks_on_lock", []):
        rc, out = _ps("schtasks /change /tn '%s' /disable" % name)
        if rc == 0:
            paused.append(name)
            sc.record_event(session, "auto_paused", task=name)
        else:
            sc.record_event(session, "auto_pause_failed", task=name, out=out[:160])
    return paused


def restore_tasks(names: list[str], session: str) -> list[str]:
    restored: list[str] = []
    for name in names:
        if os.environ.get("SENTINEL_DRY_RUN") == "1":
            restored.append(name)
            sc.record_event(session, "auto_restore_dry_run", task=name)
            continue
        rc, out = _ps("schtasks /change /tn '%s' /enable" % name)
        if rc == 0:
            restored.append(name)
            sc.record_event(session, "auto_restored", task=name)
        else:
            sc.record_event(session, "auto_restore_failed", task=name, out=out[:160])
    return restored


def remember_paused(session: str, names: list[str]) -> None:
    """把"因锁屏暂停的任务"记进独立文件，供解除武装时恢复。"""
    if not names:
        return
    data = sc.read_json(_paused_path(), default={}) or {}
    if not isinstance(data, dict):
        data = {}
    prev = [n for n in (data.get(session) or []) if n]
    data[session] = list(dict.fromkeys(prev + list(names)))
    sc.write_json_atomic(_paused_path(), data)


def take_paused(session: str) -> list[str]:
    """取出并清空本会话的暂停记录（含旧版本写在 state 里的兼容项）。"""
    data = sc.read_json(_paused_path(), default={}) or {}
    if not isinstance(data, dict):
        data = {}
    names = [n for n in (data.pop(session, []) or []) if n]
    if data or names:
        sc.write_json_atomic(_paused_path(), data)

    st = sc.load_state()
    legacy_all = st.get(PAUSE_STATE_KEY)
    if isinstance(legacy_all, dict) and session in legacy_all:
        names.extend(n for n in (legacy_all.pop(session) or []) if n)
        st[PAUSE_STATE_KEY] = legacy_all
        sc.save_state(st)
    return list(dict.fromkeys(names))


def lock_workstation(permitted=None) -> bool | None:
    """Return None on cancellation. Never hold the decision lock while sleeping."""
    for attempt in range(3):
        if attempt:
            time.sleep(0.3)
        with sd.transaction():
            if permitted is not None and not permitted():
                return None
            try:
                if ctypes.windll.user32.LockWorkStation():
                    return True
            except OSError:
                pass
    return False


def shutdown_workstation(session: str, reason: str) -> dict[str, Any]:
    """关机兜底。**不可逆**：调用前必须已经在配置里显式打开 shutdown_enabled。"""
    if os.environ.get("SENTINEL_DRY_RUN") == "1":
        sc.record_event(session, "shutdown_dry_run", reason=reason)
        return {"shutdown": False, "dry_run": True, "reason": reason}
    try:
        # /f 强制结束未响应程序；/t 0 立即执行，避免被本机的人用 shutdown /a 取消
        r = subprocess.run(["shutdown", "/s", "/t", "0", "/f"],
                           capture_output=True, timeout=20, creationflags=0x08000000)
        if r.returncode == 0:
            sc.record_event(session, "shutdown_executed", reason=reason)
        return {"shutdown": r.returncode == 0, "rc": r.returncode,
                "detail": (r.stderr or r.stdout).decode("utf-8", "replace")[:200]}
    except Exception as exc:
        return {"shutdown": False, "error": "%s: %s" % (type(exc).__name__, exc)}


def do_lock(session: str, incident: dict[str, Any] | None, config: dict[str, Any],
            *, permitted=None) -> dict[str, Any]:
    snapshot = {
        "ts": sc.iso(),
        "session": session,
        "incident_id": (incident or {}).get("incident_id"),
        "token": (incident or {}).get("token"),
        "rule_id": (incident or {}).get("rule_id"),
        "severity": (incident or {}).get("severity"),
    }
    if os.environ.get("SENTINEL_DRY_RUN") == "1":
        # 演练模式：绝不真的锁屏、也不动计划任务（用于自检/测试）
        sc.record_event(session, "lock_dry_run", **snapshot)
        return {"locked": False, "dry_run": True, "paused": [], "snapshot": snapshot}
    if config.get("lock_enabled", True) is False:
        # 用户显式关闭锁屏（演练）：开单、告警、应答窗照常工作，只是不真的锁。
        # 放在暂停任务之前：既然不锁屏，也没必要打断自动化。
        sc.record_event(session, "lock_suppressed", **snapshot)
        return {"locked": False, "suppressed": True, "paused": [], "snapshot": snapshot}
    sc.record_event(session, "lock_snapshot", **snapshot)
    paused = pause_tasks(config, session)
    remember_paused(session, paused)
    ok = lock_workstation(permitted)
    if ok is None:
        sc.record_event(session, "lock_cancelled")
        if paused:
            restore_tasks(take_paused(session), session)
        return {"locked": False, "cancelled": True, "paused": [], "snapshot": snapshot}
    sc.record_event(session, "locked", ok=ok, paused=paused,
                    incident_id=(incident or {}).get("incident_id"))
    return {"locked": ok, "paused": paused, "snapshot": snapshot}


def main(argv: list[str] | None = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description="哨兵兜底锁屏")
    sub = ap.add_subparsers(dest="cmd")
    p = sub.add_parser("lock")
    p.add_argument("--session", default="manual")
    sub.add_parser("unlock-tasks")
    args = ap.parse_args(argv)
    cfg = sc.load_config()
    if args.cmd == "lock":
        out = do_lock(args.session, None, cfg)
    elif args.cmd == "unlock-tasks":
        out = {"restored": restore_tasks(take_paused(args.session or "manual"), "manual")}
    else:
        out = {"hint": "usage: lock --session X | unlock-tasks"}
    sys.stdout.write(json.dumps(out, ensure_ascii=False, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
