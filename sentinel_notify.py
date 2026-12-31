#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""哨兵通知层：直连邮件（C1）。

硬约束：
  * 邮件走哨兵自己的 `sentinel_mail`（本地配置 + DPAPI 授权码），
    **不再依赖 mcsmanager 的邮箱 owner**；
  * **不写邮箱 owner 的任务表 / outbox / 发送记录**（有意隔离，结果只进哨兵证据）；
  * 授权码只在内存使用，**绝不落日志 / 告警 / 证据 / stdout**。
"""
from __future__ import annotations

import json
import os
import sys
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import sentinel_common as sc
import re
import sentinel_authorization as auth
import sentinel_delivery as delivery  # noqa: E402
import sentinel_mail as mail  # noqa: E402
import sentinel_mail_copy as copytext  # noqa: E402


def _resolve_recipient(config: dict[str, Any]) -> str:
    """收件地址：优先哨兵独立邮箱配置，其次旧配置里的地址（只做兼容回退）。"""
    addr = (mail.load_mail_config().get("recipient") or "").strip()
    if "@" in addr:
        return addr
    legacy = (config.get("notify_recipient_identity") or "").strip()
    return legacy if "@" in legacy else ""


# ------------------------------------------------------------------ 正文模板
def alert_subject(incident: dict[str, Any]) -> str:
    return copytext.alert(incident, {})[0]


def alert_body(incident: dict[str, Any], config: dict[str, Any]) -> str:
    return copytext.alert(incident, config, incident.get("captures"))[1]


def _history_copy(rec, p, config, paths):
    # Old queues may contain reply instructions that are unsafe to repeat.
    data = sc.read_json(p.parent.parent / "incidents.json", default={}) or {}
    items = data.get("incidents", {}) if isinstance(data, dict) else {}
    inc = items.get(rec.get("token", "")) if isinstance(items, dict) else None
    if not isinstance(inc, dict) or inc.get("incident_id") != p.stem:
        inc = rec.get("mail_snapshot") or {"created_at": rec.get("ts")}
    return copytext.alert({**inc, **rec.get("mail_recovery", {})}, config, paths, history=True)


# ------------------------------------------------------------------ 邮件（C1）
def send_plain_mail(subject: str, body: str, config: dict[str, Any],
                    extra_headers: dict[str, str] | None = None,
                    attachments: list[Path] | None = None,
                    account_ids: list[str] | None = None) -> dict[str, Any]:
    """底层直连发信（补发/自检用）；不写任何 owner 状态。dry-run 下不发。"""
    return mail.send_mail(subject, body, attachments=attachments,
                          extra_headers=extra_headers or {}, account_ids=account_ids)


def queue_mail_alert(incident, config, attachments=None, defer_seconds=0):
    """Persist intent before any camera/SMTP work can be lost on process exit."""
    p = sc.undelivered_dir(incident.get("session", "")) / (incident["incident_id"] + ".json")
    with _delivery_guard(p) as acquired:
        if not acquired:
            return p
        return _queue_mail_alert_unlocked(incident, config, attachments, defer_seconds)


def _queue_mail_alert_unlocked(incident, config, attachments=None, defer_seconds=0):
    p = sc.undelivered_dir(incident.get("session", "")) / (incident["incident_id"] + ".json")
    if (p.parent / "held" / p.name).is_file() or (p.parent / "sent" / p.name).is_file():
        return p
    existing = sc.read_json(p, default={}) or {}
    if existing.get("delivery_status") == "held" or existing.get("attempts"):
        # A second worker must never overwrite queued attachments, receipts or backoff.
        return p
    subject, body = copytext.alert(incident, config, attachments)
    snapshot = {k: v for k, v in incident.items() if k.startswith("mail_") or k in
                ("created_at", "state", "lock_reason", "rule_id", "summary")}
    sc.write_json_atomic(p, {
        **existing, "ts": existing.get("ts") or sc.iso(), "channel": "email",
        "subject": subject, "body": body, "mail_snapshot": snapshot,
        "incident_id": incident["incident_id"], "token": incident.get("token", ""),
        "severity": incident.get("severity", ""), "session": incident.get("session", ""),
        "attachments": [str(x) for x in (attachments or [])],
        "webcam_ctx": incident.get("webcam_ctx") or {},
        "webcam_done": incident.get("webcam_done", False),
        "reason": "queued", "pending_account_ids": existing.get("pending_account_ids"),
        "ticket": incident.get("ticket") or {}, "targets": existing.get("targets", (incident.get("ticket") or {}).get("routes", auth.targets())),
        "next_attempt_at": time.time() + defer_seconds,
    })
    return p


@contextmanager
def _delivery_guard(p):
    """OS-released per-incident lock shared by core and scheduled watchdog."""
    import msvcrt
    lock = p.with_suffix(".lock")
    with lock.open("a+b") as stream:
        # Reading a byte already locked by another handle raises PermissionError
        # on Windows. Inspect the size without reading the protected range.
        if lock.stat().st_size == 0:
            stream.write(b"0")
            stream.flush()
        stream.seek(0)
        try:
            msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError:
            yield False
            return
        try:
            yield True
        finally:
            stream.seek(0)
            msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)


def _permanent_failure(result):
    reason = str(result.get("error") or "")
    return bool(result.get("permanent") or reason.startswith((
        "mail_not_configured(", "ValueError: unsupported_mail_encryption",
        "ValueError: Header values may not contain", "unsupported_mail_encryption"
    )) or reason in ("mail_disabled", "capture_attachment_missing"))


def _current_incident(rec, p):
    """Return the same live incident only. A retry may not invent a fresh window."""
    ticket = rec.get("ticket") or {}
    if not auth._valid(ticket) or not ticket["ref"].startswith("A") or time.time() >= ticket.get("deadline", 0):
        return None
    state = sc.load_state()
    if not state.get("armed") or state.get("session") != rec.get("session") or ticket.get("session") != state.get("session"):
        return None
    doc = sc.read_json(p.parent.parent / "incidents.json", default={}) or {}
    inc = (doc.get("incidents") or {}).get(rec.get("token"))
    if not inc or inc.get("incident_id") != p.stem or inc.get("token") != ticket.get("token"):
        return None
    active = inc.get("ticket") or {}
    if (active.get("nonce") != ticket["nonce"] or active.get("used") or
            active.get("ref") != ticket["ref"] or active.get("deadline") != ticket.get("deadline")
            or active.get("routes") != ticket.get("routes")):
        return None
    return inc if not copytext.closed(inc) else None


def _reconcile_delivery(rec, p):
    """Recover acceptance recorded before a process exit or by the original in INBOX."""
    ticket = rec.get("ticket") or {}
    if not rec.get("attempts") or not auth._valid(ticket) or ticket.get("token") != rec.get("token"):
        return
    expected = rec.get("targets") or {}
    if not expected or ticket.get("routes") != expected or ticket.get("session") != rec.get("session"):
        return
    outstanding = list(rec.get("pending_account_ids") or expected)
    remaining = []
    for account in outstanding:
        row = auth.available(ticket, account)
        ids = row.get("ids", [])
        if not ids:
            remaining.append(account)
            continue
        rec["message_id"] = ids[0]
        if not any(x.get("account_id")==account for x in rec.get("receipts",[])):
            rec.setdefault("receipts", []).append(dict(account_id=account, status="sent", message_id=ids[0]))
    if len(remaining) == len(outstanding):
        return
    rec["pending_account_ids"] = remaining
    if not remaining:
        status = "held" if rec.get("held_account_ids") else "sent"
        rec.update(delivery_status=status, sent_at=sc.iso(), reason="receipt_recovered")
        sc.write_json_atomic(p,rec)
        dst = p.parent / status
        dst.mkdir(exist_ok=True)
        if not (dst/p.name).exists():
            p.replace(dst/p.name)
        sc.record_event(rec["session"],"mail_receipt_recovered",incident_id=p.stem)
        return {"status":status, "already_sent":True, "message_id":rec["message_id"]}


def _deliver_queued(p, config, *, resend=False, sender=None):
    rec = sc.read_json(p, default={}) or {}
    if not rec:
        return {"status": "skipped"}
    session = rec.get("session") or p.parent.parent.name
    incident_id = rec.get("incident_id") or p.stem
    if (p.parent / "sent" / p.name).is_file():
        return {"status":"sent", "already_sent":True}
    if p.stem.endswith("-evidence") or (rec.get("mail_snapshot") or {}).get("mail_supplement"):
        # Quarantine 1.1.1 follow-up jobs. The photo is still accessible in local evidence.
        dst = p.parent / "held"
        dst.mkdir(exist_ok=True)
        rec.update(delivery_status="held",reason="legacy_photo",next_attempt_at=None)
        sc.write_json_atomic(p,rec)
        if not (dst / p.name).exists():
            p.replace(dst / p.name)
        return {"status":"held"}
    if rec.get("delivery_status") == "held":
        return {"status": "held"}
    if rec.get("delivery_status") == "sent":
        dst = p.parent / "sent"
        dst.mkdir(exist_ok=True)
        p.replace(dst / p.name)
        return {"status": "sent", "message_id": rec.get("message_id", "")}
    recovered = _reconcile_delivery(rec, p)
    if recovered:
        return recovered
    paths = [Path(x) for x in rec.get("attachments", [])]
    # Recover a camera request interrupted by process exit before collection.
    if rec.get("webcam_ctx") and not rec.get("webcam_done"):
        import sentinel_capture as capture
        cam = capture.collect_webcam(session, rec["webcam_ctx"],
                                     max_width=int(config.get("capture_max_width", 1600)),
                                     quality=int(config.get("capture_jpeg_quality", 75)))
        if cam.get("ok"):
            paths.append(Path(cam["path"]))
        else:
            rec["mail_recovery"] = {"mail_webcam": copytext.picture_error(cam.get("reason"))}
            sc.record_event(session, "webcam_capture_failed", reason=cam.get("reason"))
        rec.update(webcam_done=True, webcam_ctx={}, attachments=[str(x) for x in paths])
    missing = [x for x in paths if not x.is_file()]
    if missing:
        paths = [x for x in paths if x.is_file()]
        rec["attachments"] = [str(x) for x in paths]
        rec["missing_evidence"] = True
    ticket = None
    live = _current_incident(rec, p)
    if live:
        view = {**(rec.get("mail_snapshot") or {}), **live, **(rec.get("mail_recovery") or {})}
        # The worker may have a newer WTS confirmation than the last disk snapshot.
        if not resend and not rec.get("attempts"):
            # Only merge newer facts. An empty snapshot must not erase a later WTS result.
            for key,value in rec.get("mail_snapshot",{}).items():
                if key.startswith("mail_") and (key not in live or key in ("mail_screen","mail_webcam")):
                    view[key] = value
        pending = sc.load_state().get("shutdown_pending_at")
        view["mail_pending"] = copytext.deadline_text(pending) if pending else ""
        rec["subject"],rec["body"] = copytext.alert(view,config,paths)
        if copytext.answerable(view,config):
            ticket = view["ticket"]
    elif resend or rec.get("attempts") or ((rec.get("ticket") or {}).get("ref") and
            not copytext.closed(rec.get("mail_snapshot") or {})):
        rec["subject"], rec["body"] = _history_copy(rec, p, config, paths)
    if rec.get("missing_evidence"):
        rec["body"] += "\n部分现场附件不可用。\n"
    rec["attempts"] = int(rec.get("attempts", 0)) + 1
    rec["last_attempt_at"] = sc.iso()
    # This is also a lease if the process dies during SMTP.
    rec["next_attempt_at"] = time.time() + 60
    sc.write_json_atomic(p, rec)
    options = {}
    if rec.get("pending_account_ids") is not None:
        options["account_ids"] = rec["pending_account_ids"]
    headers = {"X-Priority": "1", "Importance": "High",
               "X-Sentinel-Token": rec.get("token", ""),
               "X-Sentinel-Incident": incident_id}
    headers.update(delivery.headers(ticket,kind="alert"))
    if resend:
        headers["X-Sentinel-Resend"] = "1"
    subject = rec.get("subject", "[哨兵] 告警")
    try:
        current = auth.targets()
        expected = rec.get("targets")
        if expected:
            options["account_ids"] = [k for k in (options.get("account_ids") or expected)
                                      if k in expected and expected[k] == current.get(k)]
        if (sender is None or sender is send_plain_mail) and ((expected is not None and (not expected or not options.get("account_ids")) and (expected or current)) or
                               (expected is None and paths and current)):
            res = {"status":"failed","permanent":True, "error":"recipient_changed"}
        elif sender is None:
            res = mail.send_mail(subject, rec.get("body", ""), attachments=paths or None,
                                 extra_headers=headers, **options)
        else:
            res = sender(subject, rec.get("body", ""), config, attachments=paths or None,
                         extra_headers=headers, **options)
    except Exception as exc:
        # The transport normally redacts errors; never serialize arbitrary exceptions.
        res = {"status": "failed", "error": type(exc).__name__}
    if ticket and ticket.get("ref"):
        auth.posted(ticket, res)
    rows = res.get("accounts") or []
    succeeded = {r["account_id"] for r in rows if r.get("status") == "sent"}
    failed = [r for r in rows if r.get("status") != "sent"]
    permanent = {r["account_id"] for r in failed if _permanent_failure(r)}
    pending = rec.get("pending_account_ids")
    if pending and rows:
        # Never redirect an old alert to a newly added or unrelated account.
        permanent.update(set(pending) - {r["account_id"] for r in rows})
    retry = [r["account_id"] for r in failed if r["account_id"] not in permanent]
    if rows:
        rec["pending_account_ids"] = retry
    if succeeded:
        rec.setdefault("receipts", []).extend(r for r in rows if r.get("status") == "sent")
    if permanent:
        rec["held_errors"] = {**rec.get("held_errors", {}), **{
            r["account_id"]: str(r.get("error", "send_failed"))[:300]
            for r in failed if r["account_id"] in permanent}}
        rec["held_account_ids"] = sorted(set(rec.get("held_account_ids", [])) | permanent)
    sent = res.get("status") == "sent"
    if sent:
        rec["message_id"] = res.get("message_id", "")
    else:
        rec["last_error"] = res.get("error", "send_failed")
    held = bool(rec.get("held_account_ids"))
    final = (not rows and not sent and _permanent_failure(res)) or (not retry and held and bool(rows or sent))
    if final:
        # Mark before moving, so a failed rename never reactivates delivery.
        rec.update(delivery_status="held", reason="manual_review", next_attempt_at=None)
        sc.write_json_atomic(p, rec)
        if not rec.get("held_notice"):
            sc.record_event(session, "mail_held", incident_id=incident_id,
                            detail=("部分邮箱发送成功。" if rec.get("receipts") else "") +
                                   "请检查发件设置、授权状态、收件地址及附件。此告警不会自动重发。",
                            error=rec.get("last_error", "mail_disabled"))
        dst = p.parent / "held"
        dst.mkdir(exist_ok=True)
        if not (dst / p.name).exists():
            p.replace(dst / p.name)
        res["held"] = True
        if sent:
            res["partial"] = True
        return res
    if not sent or retry or res.get("partial"):
        rec["reason"] = "smtp_partial" if sent else "smtp_failed"
        rec["next_attempt_at"] = time.time() + min(900, 60 * 2**min(4, rec["attempts"]-1))
        first_hold = bool(permanent and not rec.get("held_notice"))
        if first_hold:
            rec["held_notice"] = True
        sc.write_json_atomic(p, rec)
        if first_hold:
            sc.record_event(session, "mail_held", incident_id=incident_id,
                            detail="部分邮箱配置异常，仅重试其余暂时不可用的邮箱。")
        if sent:
            sc.record_event(session, "mail_partial", incident_id=incident_id, pending_account_ids=retry)
        else:
            sc.record_event(session, "mail_failed", incident_id=incident_id,
                            error=rec["last_error"], attempt=rec["attempts"])
    else:
        rec.update(delivery_status="sent", sent_at=sc.iso())
        sc.write_json_atomic(p, rec)
        dst = p.parent / "sent"
        dst.mkdir(exist_ok=True)
        p.replace(dst / p.name)
        sc.record_event(session, "mail_resent" if resend else "mail_sent",
                        incident_id=incident_id, message_id=res.get("message_id", ""),
                        attachments=[str(x) for x in paths])
    return res


def send_mail_alert(incident: dict[str, Any], config: dict[str, Any],
                    attachments: list[Path] | None = None) -> dict[str, Any]:
    incident = {"incident_id": "unknown", **incident}
    if os.environ.get("SENTINEL_DRY_RUN") == "1":
        sc.record_event(incident.get("session", ""), "mail_dry_run", incident_id=incident.get("incident_id"))
        return {"status": "dry_run", "message_id": ""}
    p = sc.undelivered_dir(incident.get("session", "")) / (incident["incident_id"] + ".json")
    with _delivery_guard(p) as acquired:
        if not acquired:
            return {"status": "queued", "message_id": ""}
        sent_path = p.parent / "sent" / p.name
        if sent_path.is_file():
            saved = sc.read_json(sent_path, {}) or {}
            return {"status":"sent", "already_sent":True, "message_id":saved.get("message_id","")}
        if (p.parent / "held" / p.name).is_file():
            return {"status": "held"}
        _queue_mail_alert_unlocked(incident, config, attachments)
        rec = sc.read_json(p, default={}) or {}
        if rec.get("attempts") and float(rec.get("next_attempt_at") or 0) > time.time():
            return {"status": "queued"}
        return _deliver_queued(p, config)


def retry_undelivered(config, *, limit=5, session=None, sender=None):
    """Bounded cross-session retry, also callable by the existing watchdog."""
    if os.environ.get("SENTINEL_DRY_RUN") == "1" and sender is None:
        return []
    delivery.retry()
    queues = (sc.EVIDENCE_DIR / session).glob("undelivered/*.json") if session else sc.EVIDENCE_DIR.glob("*/undelivered/*.json")
    results = []
    due = []
    now = time.time()
    for path in queues:
        item = sc.read_json(path, default={})
        if not isinstance(item, dict) or not item or item.get("delivery_status") == "held":
            continue
        try:
            when = float(item.get("next_attempt_at", 0))
        except (TypeError, ValueError):
            continue
        if when <= now:
            due.append((when, path))
    for _, p in sorted(due):
        if len(results) >= limit:
            break
        with _delivery_guard(p) as acquired:
            if not acquired or not p.exists():
                continue
            rec = sc.read_json(p, default={}) or {}
            if rec.get("delivery_status") == "held" or float(rec.get("next_attempt_at", 0)) > time.time():
                continue
            try:
                res = _deliver_queued(p, config, resend=True, sender=sender)
            except Exception as exc:
                sc.record_event(p.parent.parent.name, "resend_error", error=type(exc).__name__)
                res = {"status": "failed", "error": type(exc).__name__}
            results.append({"incident_id": p.stem, **res})
    return results


# ------------------------------------------------------------------ 聚合
def notify_incident(incident: dict[str, Any], config: dict[str, Any],
                    attachments: list[Path] | None = None) -> dict[str, Any]:
    """一次告警：邮件。attachments 只作用于邮件。"""
    mail_res = send_mail_alert(incident, config, attachments=attachments)
    return {"mail": mail_res}


def notify_custom(subject: str, body: str, config: dict[str, Any],
                  session: str = "manual") -> dict[str, Any]:
    """测试/自检用：发一封任意正文的邮件。"""
    if os.environ.get("SENTINEL_DRY_RUN") == "1":
        return {"mail": {"status": "dry_run"}}
    mail_res = mail.send_mail(subject, body, extra_headers={
        "X-Priority": "1", "Auto-Submitted":"auto-generated", "X-Sentinel-Receipt":"1"})
    return {"mail": dict(mail_res)}


# ------------------------------------------------------------------ CLI
def main(argv: list[str] | None = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description="哨兵通知层（直连邮件）")
    sub = ap.add_subparsers(dest="cmd")
    p_test = sub.add_parser("test", help="发一封测试告警")
    p_test.add_argument("--text", default="哨兵通知层自检")
    args = ap.parse_args(argv)

    cfg = sc.load_config()
    if args.cmd == "test":
        out = notify_custom("[哨兵] 通知层自检", args.text, cfg)
    else:
        out = {"hint": "usage: test"}
    sys.stdout.write(json.dumps(out, ensure_ascii=False, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
