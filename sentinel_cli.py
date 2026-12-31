#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""哨兵统一入口（CLI）：probe / arm / disarm / status / test-notify / whitelist / set-code。

武装 = 写状态 + 探测通道健康 + 拉起哨兵核心；解除 = 写状态，核心会在 2s 内察觉退出。
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
import zipfile
from datetime import timedelta
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import sentinel_shutdown as sd
import sentinel_authorization as auth
import sentinel_common as sc  # noqa: E402
import sentinel_deps as deps  # noqa: E402
import sentinel_launch as launch  # noqa: E402
import sentinel_lock as lockmod  # noqa: E402
import sentinel_logging as logmod  # noqa: E402
import sentinel_mail as mail  # noqa: E402
import sentinel_notify as notify  # noqa: E402
import sentinel_paths as paths  # noqa: E402

CREATE_NO_WINDOW = 0x08000000
TASK_SCRIPT = "register-sentinel-task.ps1"


def _out(payload: Any, code: int = 0) -> int:
    sys.stdout.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
    return code


def do_probe(argv: list[str]) -> int:
    import sentinel_probe
    return sentinel_probe.main(argv)


def do_arm(argv: list[str]) -> int:
    try:
        st, cfg = sc.protection_inputs()
    except (OSError, ValueError, RecursionError):
        return _out({"ok": False, "error": "state_or_config_unreadable"}, 1)
    if st.get("armed"):
        return _out({"ok": False, "error": "already_armed", "session": st.get("session")}, 1)

    session = sc.new_session_id()
    # Start local protection first. The mail worker reports its own baseline.
    mw = {"ok": False, "error":"后台初始化中"}
    channel_health = {"mail":{"ok":False,"initializing":True,"detail":"后台初始化中"}}
    st.pop("shutdown_commit",None)
    st.update(shutdown_ticket={}, shutdown_pending_at=0, shutdown_reason="", last_exempt_at=0,
              failed_logon_ts=[], failed_logon_rids=[], remote_health={})
    for field in ("windows_session","owner_sid","owner_domain","shutdown_outcome","last_exempt_at"):
        st.pop(field,None)
    st.update(sd.identity())
    try:
        max_arm = int(cfg.get("max_arm_seconds", 14400))
    except (TypeError, ValueError):
        max_arm = 14400
    expire_at = (sc.iso(sc.now() + timedelta(seconds=max_arm))
                 if max_arm > 0 else "")
    boot_doc = sc.read_json(sc.PROGRAMDATA_DIR / "boot.json", default={}) or {}
    st.update({
        "armed": True, "session": session, "armed_at": sc.iso(),
        # --immediate：跳过离开倒计时，核心立刻就按警备规则判定输入。
        "immediate_arm": "--immediate" in argv,
        "expire_at": expire_at,
        # SYSTEM 守护在登录界面用它做账户过滤；不写这个字段就只能靠路径推断。
        "owner_user": os.environ.get("USERNAME", ""),
        # 本次武装所属的开机标识：重启后核心发现不一致 = 已重启并登录 → 自然解除。
        "armed_boot": float(boot_doc.get("marker") or 0.0),
        "config_hash": sc.config_hash(), "locked": False, "unsettled": 0,
        # 水位基线：None = 尚未建立 → 首次读取只建基线、不匹配，
        # 避免一条**历史**的裸 A/L 被当成本次"允许"（误放行）。
        "mail_since_uid": (mw.get("max_uid") if mw.get("ok") else None),
        "mail_uidvalidity": mw.get("uidvalidity", ""),
        "last_alert": {}, "paused_tasks": {},
        "channel_health": channel_health, "core_pid": None,
    })
    sc.save_state(st)
    sc.session_dir(session)
    try:
        sc.HEARTBEAT_PATH.unlink()
    except FileNotFoundError:
        pass
    sc.record_event(session, "armed", channels=channel_health)
    try:
        p = subprocess.Popen(launch.command("core", "run"),
                             creationflags=CREATE_NO_WINDOW, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL)
        st["core_pid"] = p.pid
        sc.save_state(st)
        sc.record_event(session, "core_spawned", pid=p.pid)
        # Popen 成功 ≠ 真的在保护：模块缺失/语法错误会让它立刻退出。
        # 稍等复查一次，避免界面显示"已启用"而实际无进程。
        time.sleep(1.2)
        rc = p.poll()
        if rc is not None:
            st["armed"] = False
            st["disarm_reason"] = "core_exited_on_start"
            sc.save_state(st)
            sc.record_event(session, "core_exited_on_start", rc=rc)
            return _out({"ok": False, "error": "core_exited_on_start",
                         "detail": "哨兵核心启动后立即退出（rc=%s）；请用 python sentinel_core.py run 查看报错"
                                   % rc}, 1)
    except Exception as exc:
        # 拉起失败必须回滚 armed：否则磁盘上留着"已武装"而没有核心进程，
        # 看门狗（若已注册）会在几分钟后把用户锁在外面——典型的自伤路径。
        st["armed"] = False
        st["locked"] = False
        st["disarm_reason"] = "core_spawn_failed"
        sc.save_state(st)
        sc.record_event(session, "core_spawn_failed", error="%s: %s" % (type(exc).__name__, exc))
        return _out({"ok": False, "error": "core_spawn_failed", "detail": str(exc)}, 1)

    degraded = [k for k, v in channel_health.items() if not v.get("ok") and not v.get("initializing")]
    return _out({"ok": True, "session": session, "expire_at": st["expire_at"],
                 "channels": channel_health, "degraded": degraded})


def do_disarm(argv: list[str]) -> int:
    st = sc.load_state()
    if not st.get("armed"):
        return _out({"ok": True, "note": "not_armed"})
    session = st.get("session", "")
    st["armed"] = False
    st["shutdown_pending_at"] = 0
    st["shutdown_reason"] = ""
    st["shutdown_ticket"] = {}
    st["locked"] = False
    st["immediate_arm"] = False
    st["disarmed_at"] = sc.iso()
    st["disarm_reason"] = "cli"
    sc.save_state(st)
    sc.record_event(session, "disarmed", by="cli")
    # 看门狗兜底锁屏会暂停自动化任务。核心若已死，
    # 没有进程会替我们恢复——这里必须自己恢复，否则"解除哨兵"后任务永远停用。
    # 恢复失败不能回滚"已解除"：解除本身必须成功，否则用户会被卡在武装态。
    try:
        names = lockmod.take_paused(session)
        restored = lockmod.restore_tasks(names, session) if names else []
    except Exception as exc:
        restored = []
        sc.record_event(session, "auto_restore_error",
                        error="%s: %s" % (type(exc).__name__, exc))
    return _out({"ok": True, "session": session, "restored_tasks": restored})


def _status_payload() -> dict[str, Any]:
    st = sc.load_state()
    hb = sc.read_json(sc.HEARTBEAT_PATH, default={}) or {}
    incidents = []
    if st.get("session"):
        data = sc.read_json(sc.incidents_path(st["session"]), default={}) or {}
        for inc in (data.get("incidents") or {}).values():
            incidents.append({"token": inc.get("token"), "rule": inc.get("rule_id"),
                              "severity": inc.get("severity"), "state": inc.get("state"),
                              "decision": inc.get("decision")})
    armed_at = sc.parse_iso(st.get("armed_at", ""))
    hb_at = sc.parse_iso(hb.get("ts", ""))
    hb_age = int((sc.now() - hb_at).total_seconds()) if hb_at else None
    wd = sc.read_json(sc.SENTINEL_DIR / "watchdog.json", default={}) or {}
    ver = sc.app_version()
    return {
        "version": ver["version"], "schema_version": ver["schema_version"],
        "armed": bool(st.get("armed")), "session": st.get("session"),
        "state": "ARMED" if st.get("armed") else "DISARMED",
        "armed_at": st.get("armed_at"),
        "armed_minutes": int((sc.now() - armed_at).total_seconds() // 60) if armed_at else None,
        "expire_at": st.get("expire_at"), "locked": st.get("locked"),
        "unsettled": st.get("unsettled"),
        "heartbeat": {"age_seconds": hb_age,
                      "alive": bool(st.get("armed") and hb_age is not None and hb_age <= 180)},
        "watchdog": {"last_check": wd.get("last_check"),
                     "consecutive_failures": wd.get("misses", 0),
                     "action": wd.get("action")},
        "channels": st.get("channel_health"),
        "incidents": incidents,
        "data_root": str(sc.SENTINEL_DIR),
    }


def do_status(argv: list[str]) -> int:
    return _out(_status_payload())


def _doctor_payload() -> dict[str, Any]:
    checks: list[dict[str, Any]] = []

    def add(name: str, ok: bool, detail: str = "", required: bool = True) -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": str(detail),
                       "required": bool(required)})

    ver = sc.app_version()
    add("data_root", sc.SENTINEL_DIR.is_dir(), str(sc.SENTINEL_DIR))
    try:
        probe = sc.SENTINEL_DIR / ".doctor-probe"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
        add("data_root_writable", True, str(sc.SENTINEL_DIR))
    except Exception as exc:
        add("data_root_writable", False, "%s: %s" % (type(exc).__name__, exc))
    add("config", sc.CONFIG_PATH.is_file(),
        str(sc.CONFIG_PATH) if sc.CONFIG_PATH.is_file()
        else "%s（未写入，使用内置默认值）" % sc.CONFIG_PATH, required=False)
    add("programdata", sc.PROGRAMDATA_DIR.is_dir(), str(sc.PROGRAMDATA_DIR), required=False)
    pending = sc.SENTINEL_DIR / "migration.pending"
    add("migration_pending", not pending.exists(), str(pending), required=False)

    cfg = sc.load_config()
    py = deps.python_runtime(cfg)
    add("external_python", Path(py).is_file(), str(py), required=False)

    mail_st = mail.status()
    # 首次安装时邮箱还没配置是正常状态：通道降级，不应让 doctor 失败挡住安装。
    add("mail_config", mail_st.get("ok"), mail_st.get("detail") or
        ("%s -> %s" % (mail_st.get("account"), mail_st.get("recipient"))),
        required=False)
    add("responder", (HERE / "sentinel_responder.py").exists() or paths.is_frozen(),
        "LogonUserW 凭据校验模块")
    try:
        import sentinel_camsetup as cam
        cam_st = cam.status()
        add("camera_package", cam_st.get("ok"), cam_st.get("detail", ""), required=False)
    except Exception as exc:
        add("camera_package", False, "%s: %s" % (type(exc).__name__, exc),
            required=False)
    required_ok = all(c["ok"] for c in checks if c["required"])
    return {"ok": required_ok, "version": ver["version"],
            "schema_version": ver["schema_version"],
            "frozen": paths.is_frozen(), "data_root": str(sc.SENTINEL_DIR),
            "checks": checks}


def do_doctor(argv: list[str]) -> int:
    payload = _doctor_payload()
    return _out(payload, 0 if payload["ok"] else 1)


def do_self_test(argv: list[str]) -> int:
    """打包后冒烟：引擎模块可导入 + 关键通道配置就绪（不发送、不联网）。"""
    checks: list[dict[str, Any]] = []

    def add(name: str, ok: bool, detail: str = "", required: bool = True) -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": str(detail),
                       "required": bool(required)})

    for mod in ("sentinel_core", "sentinel_ack", "sentinel_capture",
                "sentinel_beep", "sentinel_responder", "sentinel_console", "sentinel_feed", "sentinel_history"):
        try:
            __import__(mod)
            add("import:%s" % mod, True)
        except Exception as exc:
            add("import:%s" % mod, False, "%s: %s" % (type(exc).__name__, exc))
    st = _status_payload()
    add("status_schema", all(k in st for k in
                             ("version", "armed", "heartbeat", "channels", "incidents")))
    mail_st = mail.status()
    add("mail_config", mail_st.get("ok"), mail_st.get("detail", ""), required=False)
    try:
        message = mail._build_message(
            {"account": "sentinel@example.com", "recipient": "owner@example.com", "sender_name": "哨兵"},
            "[哨兵] S2 武装期出现非豁免的人机输入（mouse，前台 pythonw.exe） @ 2026-12-01 18:18:29",
            "离线邮件构建自检", None, None)
        message.as_bytes()
        add("mail_long_subject", True)
    except Exception as exc:
        add("mail_long_subject", False, type(exc).__name__)
    try:
        import sentinel_mail_copy as copytext
        from email import policy
        from email.parser import BytesParser
        import time
        sample = dict(rule_id="R1", created_at=sc.iso(), state="LOCKED", lock_reason="lock_on_alarm",
                      mail_confirmed=sc.iso(), ticket={"ref":"A00000000", "deadline":time.time()+600})
        subject, body = copytext.alert(sample, {"reply_code":"00938261"})
        msg = mail._build_message({"account":"app@example.invalid","recipient":"test@example.invalid"},
                                  subject, body, None, {"X-Sentinel-Kind":"alert"})
        read = BytesParser(policy=policy.default).parsebytes(msg.as_bytes(policy=policy.SMTP))
        add("mail_action", "已锁屏" in subject and "尽快确认" in body and "本机解锁" in body and "按异常" not in body and "00938261" not in body
            and all("只填数字口令" in read.get_body((kind,)).get_content() for kind in ("plain","html")))
    except Exception as exc:
        add("mail_action",False,type(exc).__name__)
    required_ok = all(c["ok"] for c in checks if c["required"])
    return _out({"ok": required_ok, "version": st.get("version"), "checks": checks},
                0 if required_ok else 1)


def do_diag(argv: list[str]) -> int:
    """生成脱敏诊断包：status/doctor/日志/计划任务；不含授权码与口令。"""
    import argparse
    ap = argparse.ArgumentParser(prog="sentinel diag")
    ap.add_argument("--out", default="")
    args = ap.parse_args(argv)
    stamp = sc.now().strftime("%Y%m%d-%H%M%S")
    out = Path(args.out) if args.out else (sc.SENTINEL_DIR / ("sentinel-diag-%s.zip" % stamp))
    try:
        out.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        return _out({"ok": False, "error": "out_not_writable", "detail": str(exc)}, 1)

    def _dump(obj: Any) -> str:
        return logmod.redact(json.dumps(obj, ensure_ascii=False, indent=2))

    files: list[str] = []
    try:
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("status.json", _dump(_status_payload()))
            files.append("status.json")
            zf.writestr("doctor.json", _dump(_doctor_payload()))
            files.append("doctor.json")
            for name in ("app.log", "core.log", "watchdog.log"):
                p = sc.LOGS_DIR / name
                if p.is_file():
                    zf.writestr(name, logmod.redact(p.read_text(encoding="utf-8", errors="replace")))
                    files.append(name)
                    for i in range(1, 6):
                        q = p.with_name("%s.%d" % (name, i))
                        if not q.is_file():
                            continue
                        zf.writestr(q.name, logmod.redact(
                            q.read_text(encoding="utf-8", errors="replace")))
                        files.append(q.name)
            tasks = []
            for tname in ("SentinelCoreRunner", "SentinelWatchdog",
                          "SentinelSecurityCollector", "SentinelSystemGuard"):
                r = subprocess.run(["schtasks", "/query", "/tn", tname, "/fo", "LIST"],
                                   capture_output=True, timeout=20,
                                   creationflags=CREATE_NO_WINDOW)
                tasks.append({"name": tname, "rc": r.returncode,
                              "output": logmod.redact(
                                  r.stdout.decode("gbk", "replace").strip())})
            zf.writestr("tasks.json", _dump(tasks))
            files.append("tasks.json")
    except Exception as exc:
        return _out({"ok": False, "error": "diag_failed",
                     "detail": "%s: %s" % (type(exc).__name__, exc)}, 1)
    return _out({"ok": True, "out": str(out), "files": files})


def do_migrate(argv: list[str]) -> int:
    """把脚本态数据迁移到当前数据根（安装后 %LOCALAPPDATA%\\Sentinel）。

    规则（顺序不能反）：
      1. 任一端 armed → 拒绝（配置哈希变化会触发 R6 自锁）。
      2. 配置 / 白名单 / 邮箱配置 **字节级复制**，保持配置哈希不变。
      3. 不复制心跳、看门狗、console-action 等临时态；state.json 清 PID。
      4. 先写 migration.pending，完成后改名 migration.json；重复执行幂等。
    """
    import argparse
    ap = argparse.ArgumentParser(prog="sentinel migrate")
    ap.add_argument("--from", dest="src", required=True)
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args(argv)

    src = Path(args.src).expanduser().resolve()
    dst = Path(sc.SENTINEL_DIR).resolve()
    if src == dst:
        return _out({"ok": False, "error": "same_root", "data_root": str(dst)}, 1)
    if not (src / "state.json").is_file() and not (src / "sentinel_config.json").is_file():
        return _out({"ok": False, "error": "source_not_sentinel", "source": str(src)}, 1)
    if (sc.read_json(src / "state.json", default={}) or {}).get("armed"):
        return _out({"ok": False, "error": "source_armed",
                     "hint": "请先在旧环境解除哨兵，再迁移"}, 1)
    if sc.load_state().get("armed"):
        return _out({"ok": False, "error": "target_armed",
                     "hint": "请先解除哨兵，再迁移"}, 1)

    pending = dst / "migration.pending"
    plan = {
        "source": str(src), "data_root": str(dst),
        "copy_files": ["sentinel_config.json", "whitelist.json",
                       "sentinel_mail.json", "sentinel_mail.secret.json", "state.json"],
        "copy_tree": "evidence", "skip": ["core-heartbeat.json", "watchdog.json",
                                          "console-action.json", "logs", "answers"],
    }
    if args.dry_run:
        return _out({"ok": True, "dry_run": True, "plan": plan})

    copied: list[str] = []
    skipped: list[str] = []
    errors: list[str] = []
    sha_sample: dict[str, str] = {}
    try:
        dst.mkdir(parents=True, exist_ok=True)
        sc.write_json_atomic(pending, {"source": str(src), "started_at": sc.iso(),
                                       "version": sc.app_version()["version"]})
        for name in plan["copy_files"]:
            s = src / name
            if not s.is_file():
                continue
            d = dst / name
            if d.exists():
                skipped.append(name)
                continue
            if name == "state.json":
                doc = sc.read_json(s, default={}) or {}
                if isinstance(doc, dict):
                    for key in ("core_pid", "armed_boot", "shutdown_pending_at",
                                "shutdown_session"):
                        doc.pop(key, None)
                sc.write_json_atomic(d, doc)
            else:
                # 字节级复制：配置哈希必须保持不变
                shutil.copyfile(s, d)
            copied.append(name)
            if name == "sentinel_config.json":
                sha_sample[name] = hashlib.sha256(d.read_bytes()).hexdigest()

        src_ev = src / "evidence"
        dst_ev = dst / "evidence"
        files = 0
        if src_ev.is_dir():
            for f in src_ev.rglob("*"):
                if not f.is_file():
                    continue
                rel = f.relative_to(src_ev)
                target = dst_ev / rel
                if target.exists():
                    skipped.append("evidence/%s" % rel.as_posix())
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(f, target)
                files += 1

        migration = {
            "source": str(src), "migrated_at": sc.iso(),
            "version": sc.app_version()["version"],
            "files": files, "copied": copied, "skipped": skipped,
            "sha256_sample": sha_sample,
        }
        sc.write_json_atomic(dst / "migration.json", migration)
        try:
            pending.unlink()
        except OSError:
            pass
    except Exception as exc:
        errors.append("%s: %s" % (type(exc).__name__, exc))
        return _out({"ok": False, "error": "migration_failed", "detail": errors[-1],
                     "pending": str(pending),
                     "hint": "修复后重试 migrate（幂等）；不要在有 pending 时 arm"}, 1)
    return _out({"ok": True, **migration})


def do_install_tasks(argv: list[str]) -> int:
    """调用随包 PowerShell 注册/注销计划任务（安装器与升级共用）。"""
    import argparse
    ap = argparse.ArgumentParser(prog="sentinel install-tasks")
    ap.add_argument("--unregister", action="store_true")
    ap.add_argument("--system", action="store_true",
                    help="同时注册 SYSTEM 采集器与登录界面守卫（需管理员）")
    ap.add_argument("--elevated", action="store_true", help="兼容安装器调用；仅作标记")
    args = ap.parse_args(argv)
    script = paths.shipped_script(TASK_SCRIPT)
    if not Path(script).is_file():
        return _out({"ok": False, "error": "task_script_missing", "path": str(script)}, 1)
    cmd = ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
           "-File", str(script)]
    if args.unregister:
        cmd.append("-Unregister")
    elif args.system:
        cmd.append("-CollectorSystem")
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=180,
                           creationflags=CREATE_NO_WINDOW)
    except Exception as exc:
        return _out({"ok": False, "error": "task_script_failed",
                     "detail": "%s: %s" % (type(exc).__name__, exc)}, 1)
    out = (r.stdout + r.stderr)
    try:
        decoded = out.decode("utf-8")
    except UnicodeDecodeError:
        # Windows PowerShell 5.1 redirected output is OEM/GBK; pwsh 7 is UTF-8.
        decoded = out.decode("gbk", "replace")
    return _out({"ok": r.returncode == 0, "rc": r.returncode,
                 "elevated": bool(args.elevated),
                 "output": logmod.redact(decoded.strip()[-2000:])},
                0 if r.returncode == 0 else 1)


def do_install_camera(argv: list[str]) -> int:
    """按需注册 MSIX 相机组件，不修改 Windows 隐私设置（安装器在 ssPostInstall 调用）。"""
    import argparse
    ap = argparse.ArgumentParser(prog="sentinel install-camera")
    ap.add_argument("--force", action="store_true", help="已同版本也强制重装")
    args = ap.parse_args(argv)
    import sentinel_camsetup as cam
    res = cam.install(force=args.force)
    return _out(res, 0 if res.get("ok") else 1)


def do_uninstall_camera(argv: list[str]) -> int:
    """卸载相机包、受信任证书（卸载器调用）。"""
    import sentinel_camsetup as cam
    res = cam.uninstall()
    return _out(res, 0 if res.get("ok") else 1)


def do_test_beep(argv: list[str]) -> int:
    import threading
    import sentinel_beep as beep
    if argv:
        return _out({"ok": False, "error": "unexpected_arguments"}, 2)
    try:
        state = sc.checked_document(sc.STATE_PATH, state=True)
        cfg = sc.checked_document(sc.CONFIG_PATH)
    except (OSError, ValueError, RecursionError):
        return _out({"ok": False, "error": "invalid_config"}, 1)
    if state.get("armed"):
        return _out({"ok": False, "error": "armed"}, 1)
    done = threading.Event()
    result = {}
    def report(kind, data):
        if kind != "beep_start":
            result.update(data)
            done.set()
        logmod.get_logger("app").info("test-beep %s %s", kind, json.dumps(data, ensure_ascii=False))
    status = beep.alarm(cfg, report=report)
    if status != "started":
        return _out({"ok": False, "error": status}, 1)
    if not done.wait(80):
        return _out({"ok": False, "error": "timeout"}, 1)
    return _out(result, 0 if result.get("ok") else 1)


def do_test_notify(argv: list[str]) -> int:
    import argparse
    ap = argparse.ArgumentParser(prog="sentinel test-notify")
    ap.add_argument("--text", default="哨兵链路自检")
    args = ap.parse_args(argv)
    cfg = sc.load_config()
    return _out(notify.notify_custom("[哨兵] 链路自检", args.text, cfg))


def do_whitelist(argv: list[str]) -> int:
    import argparse
    ap = argparse.ArgumentParser(prog="sentinel whitelist")
    ap.add_argument("action", choices=["show", "add-device", "remove-device"])
    ap.add_argument("value", nargs="?", default="")
    args = ap.parse_args(argv)
    wl = sc.read_json(sc.WHITELIST_PATH, default={}) or {}
    devices = list(wl.get("devices", []))
    if args.action == "add-device" and args.value:
        if args.value not in devices:
            devices.append(args.value)
        wl["devices"] = devices
        sc.write_json_atomic(sc.WHITELIST_PATH, wl)
    elif args.action == "remove-device" and args.value:
        devices = [d for d in devices if d != args.value]
        wl["devices"] = devices
        sc.write_json_atomic(sc.WHITELIST_PATH, wl)
    return _out({"ok": True, "devices": devices})


def do_set_code(argv: list[str]) -> int:
    """设置远程应答数字口令（只写配置；绝不回显口令本身）。"""
    import argparse
    ap = argparse.ArgumentParser(prog="sentinel set-code")
    ap.add_argument("code", help="4-8 位独立数字")
    args = ap.parse_args(argv)
    code = (args.code or "").strip()
    if not code.isdigit() or not (4 <= len(code) <= 8):
        return _out({"ok": False, "error": "口令必须是 4-8 位数字"}, 2)
    raw = sc.read_json(sc.CONFIG_PATH, {}) or {}
    if not isinstance(raw, dict):
        raw = {}
    if sc.load_state().get("armed"):
        return _out({"ok": False, "error": "armed_config_change_would_trigger_R6",
                     "hint": "请先解除哨兵，再改口令"}, 1)
    if not auth.usable(code):
        return _out({"ok":False, "error":"请使用独立数字口令"}, 2)
    auth.store_pin(raw,code)
    sc.write_json_atomic(sc.CONFIG_PATH, raw)
    return _out({"ok": True, "reply_code_set": True, "config": str(sc.CONFIG_PATH)})


def do_retry_mail(argv: list[str]) -> int:
    import argparse
    ap = argparse.ArgumentParser(prog="sentinel retry-mail")
    ap.add_argument("--session", default=None)
    ap.add_argument("--limit", type=int, default=5)
    args = ap.parse_args(argv)
    if args.session and (Path(args.session).name != args.session or args.session in (".", "..")):
        return _out({"ok": False, "error": "invalid_session"}, 2)
    results = notify.retry_undelivered(sc.load_config(), session=args.session,
                                        limit=max(1, min(20, args.limit)))
    ok = all(row.get("status") == "sent" for row in results)
    return _out({"ok": ok, "results": results}, 0 if ok else 1)


def do_devices(argv: list[str]) -> int:
    """Read-only installed-runtime device diagnostics; no exemption changes."""
    import sentinel_device_inventory as inventory
    from sentinel_presentation import DeviceNames
    rows = inventory.connected_devices()
    saved = sc.read_json(sc.WHITELIST_PATH, default={}) or {}
    names = DeviceNames(saved.get('device_groups') or {}, rows)
    return _out({'ok': True, 'version': sc.app_version()['version'], 'devices': [
        {'system_name': row.get('system_name') or row['name'], 'display_name': names.describe(row['id']),
         'type': row['kind'], 'functions': row.get('detected_functions', []),
         'basis': row.get('classification_basis', ''), 'interfaces': len(row['interfaces'])}
        for row in rows]})


def do_setup_options(argv):
    """Seed only a fresh profile. Upgrades keep the user's choices."""
    if set(argv) - {"--screen", "--shutdown"}:
        return _out({"ok": False, "error": "invalid_option"}, 2)
    with sd.transaction():
        if sc.CONFIG_PATH.exists() or sc.checked_document(sc.STATE_PATH, state=True).get("armed"):
            return _out({"ok": False, "error": "existing_or_active_profile"}, 1)
        template = sc.checked_document(paths.exe_dir() / "sentinel_config.json")
        template.update(capture_on_alarm="--screen" in argv, capture_webcam=False,
                        shutdown_enabled="--shutdown" in argv, shutdown_strict=False, reply_code="")
        sc.write_json_atomic(sc.CONFIG_PATH, template)
    return _out({"ok": True})


def do_photo_option(argv):
    from sentinel_privacy import set_option
    if len(argv) != 2 or argv[1] not in ("on", "off"):
        return _out({"ok": False, "error": "参数错误"}, 2)
    result = set_option(argv[0], argv[1] == "on")
    return _out(result, 0 if result.get("ok") else 1)


COMMANDS = {
    "photo-option": do_photo_option, "setup-options": do_setup_options,
    "probe": do_probe, "arm": do_arm, "disarm": do_disarm, "status": do_status,
    "test-beep": do_test_beep, "test-notify": do_test_notify, "whitelist": do_whitelist, "set-code": do_set_code,
    "doctor": do_doctor, "self-test": do_self_test, "diag": do_diag,
    "install-tasks": do_install_tasks, "migrate": do_migrate,
    "install-camera": do_install_camera, "uninstall-camera": do_uninstall_camera,
    "retry-mail": do_retry_mail,
    "devices": do_devices,
}


def main(argv: list[str] | None = None) -> int:
    # 默认 UTF-8：控制台 UI、诊断工具都按 UTF-8 读 JSON 输出
    # 安装器把业务输出重定向进 install.log 时按 936(GBK) 统一归档，
    # 用环境变量显式指定，避免 chcp 改变 cmd 解析批处理文件本身（路径可能含中文）。
    stream_encoding = os.environ.get("SENTINEL_STDOUT_ENCODING") or "utf-8"
    for stream in (sys.stdout, sys.stderr):
        try:
            if stream is not None:
                stream.reconfigure(encoding=stream_encoding, errors="replace")
        except Exception:
            pass
    argv = list(argv if argv is not None else sys.argv[1:])
    if not argv or argv[0] in ("-h", "--help", "help"):
        sys.stdout.write(
            "用法：sentinel <probe|arm|disarm|status|doctor|self-test|diag|"
            "migrate|install-tasks|install-camera|uninstall-camera|test-notify|test-beep|"
            "whitelist|set-code|retry-mail|devices> [args]\n")
        return 0
    cmd, rest = argv[0], argv[1:]
    if cmd == "guard-install":
        from sentinel_guard_policy import install_command
        return install_command()
    if cmd == "guard-sync":
        from sentinel_guard_policy import sync_command
        return sync_command(rest)
    fn = COMMANDS.get(cmd)
    if not fn:
        return _out({"ok": False, "error": "unknown_command", "cmd": cmd}, 2)
    if cmd in ("disarm","arm"):
        with sd.transaction():
            return fn(rest)
    return fn(rest)


if __name__ == "__main__":
    sys.exit(main())
