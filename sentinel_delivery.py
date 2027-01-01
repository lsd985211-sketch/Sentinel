"""Small persistent outbox for time-critical alerts and receipts."""
from pathlib import Path
import os
import secrets
import threading
import time
import sentinel_common as sc
import sentinel_authorization as auth
import sentinel_mail as mail


def headers(t, *, kind=None, parent=None):
    kind = kind or ("request" if t else "notice")
    h = {"Auto-Submitted":"auto-replied" if parent else "auto-generated",
         "X-Sentinel-Kind":kind}
    if kind in ("request","alert") and not (t and t.get("ref","").startswith("T")):
        h.update({"X-Priority":"1","Importance":"High"})
    if t:
        h.update({"X-Sentinel-Incident":t["ref"], "X-Sentinel-Request":t["nonce"]})
    elif kind != "alert":
        h["X-Sentinel-Receipt"]="1"
    if parent and auth.message_id(parent):
        h.update({"In-Reply-To":parent,"References":parent})
    return h


def send(subject, text, ticket=None, routes=None, *, parent=None):
    t = ticket or {}
    assigned = routes if routes is not None else t.get("routes")
    current = auth.targets()
    ids = [k for k,v in (assigned if assigned is not None else current).items() if current.get(k)==v]
    if not ids:
        return {"status":"failed", "error":"recipient_changed"}
    res = mail.send_mail(subject, text, extra_headers=headers(t,parent=parent), account_ids=ids)
    if t and t.get("ref"):
        auth.posted(t, res)
    return res


def enqueue(session, subject, text, ticket=None, routes=None, *, parent=None, valid_until=None, request=None):
    if os.getenv("SENTINEL_DRY_RUN") == "1":
        return
    path = sc.SENTINEL_DIR / "priority" / (secrets.token_hex(16)+".json")
    t = ticket or {}
    targets = (t.get("routes") if t else auth.targets()) if routes is None else routes
    item = dict(session=session, subject=subject, text=text, ticket=t,
                targets=targets, retry=0, created=time.time(), due=0,
                parent=parent if auth.message_id(parent) else None, valid_until=valid_until,
                request={k:request.get(k) for k in ("ref","nonce","token")} if request else None)
    sc.write_json_atomic(path, item)
    worker = threading.Thread(target=deliver, args=(path,), daemon=True)
    worker.start()
    return worker


def _still_waiting(rec,state):
    req=rec.get("request")
    if not req:
        return True
    if not state.get("armed") or state.get("session")!=rec["session"]:
        return False
    if req["ref"].startswith("B"):
        ticket=state.get("shutdown_ticket") or {}
        if not state.get("shutdown_pending_at") or state.get("shutdown_commit"):
            return False
    else:
        from sentinel_mail_copy import closed
        data=sc.read_json(sc.incidents_path(rec["session"]),{}) or {}
        inc=(data.get("incidents") or {}).get(req["token"])
        if not inc or closed(inc):
            return False
        ticket=inc.get("ticket") or {}
    return ticket.get("nonce")==req["nonce"] and not ticket.get("used") and ticket.get("errors",0)<5


def deliver(path):
    from sentinel_notify import _delivery_guard
    if os.getenv("SENTINEL_DRY_RUN") == "1":
        return
    with _delivery_guard(path) as acquired:
        if not acquired:
            return
        rec = sc.read_json(path, {})
        if not rec or rec["due"] > time.time():
            return
        t = rec["ticket"]
        state = sc.load_state()
        if (rec.get("valid_until") and time.time()>=rec["valid_until"]) or not _still_waiting(rec,state):
            path.unlink(missing_ok=True)
            return
        if (t and (time.time() >= t["deadline"] or not state.get("armed")
                   or state.get("session") != rec["session"] or state.get("shutdown_commit")
                   or (state.get("shutdown_ticket") or {}).get("nonce") != t["nonce"]
                   or not state.get("shutdown_pending_at"))) or time.time()-rec["created"] > 3600:
            path.unlink(missing_ok=True)
            return
        dest = rec["targets"]
        if t:
            for account in list(dest):
                if auth.available(t, account):
                    dest.pop(account)
            if not dest:
                path.unlink(missing_ok=True)
                return
        rec["due"] = time.time()+90
        sc.write_json_atomic(path, rec)
        try:
            result = send(rec["subject"], rec["text"], t, dest, parent=rec.get("parent"))
        except Exception:
            result = {"status":"failed"}
        for row in result.get("accounts") or [result]:
            if row.get("status") == "sent":
                dest.pop(row.get("account_id","default"),None)
        rec["retry"] += 1
        if dest and rec["retry"] < 6:
            rec["due"] = time.time()+min(60,2**rec["retry"])
            sc.write_json_atomic(path, rec)
            if t and rec["due"] < t["deadline"]:
                timer = threading.Timer(max(0.1,rec["due"]-time.time()),deliver,args=(path,))
                timer.daemon = True
                timer.start()
        else:
            path.unlink(missing_ok=True)
        sc.record_event(rec["session"], "priority_delivery", status=result.get("status"),
                        pending=len(dest), attempt=rec["retry"], ref=t.get("ref",""))


def retry():
    if os.getenv("SENTINEL_DRY_RUN") == "1":
        return
    for path in (sc.SENTINEL_DIR/"priority").glob("*.json"):
        deliver(path)


def test_reply(report):
    """A separate cursor and a test-only ticket. No import of a protection executor."""
    import sentinel_ack as ack
    if sc.load_state().get("armed") or os.getenv("SENTINEL_DRY_RUN") == "1":
        return "请在撤防状态进行测试。"
    cfg = sc.load_config()
    if not auth.usable(cfg.get("reply_code")):
        return "请先设置独立数字口令。"
    start = time.monotonic()
    mark = ack.inbox_watermark(cfg)
    if not mark.get("ok") or mark.get("partial"):
        return "应答邮箱未全部就绪，未发送测试。"
    uid, valid = mark["max_uid"], mark["uidvalidity"]
    ticket = auth.ticket("T","test",time.time()+120)
    ticket["direct_only"]=True
    subject = "【哨兵】远程应答测试"
    res = send(subject, "本次测试不改变保护状态。\n"+auth.instructions(ticket,True)+"\n以上均为北京时间。",ticket)
    if res.get("status") != "sent":
        return "测试邮件发送失败。"
    sent = time.monotonic()
    report("服务器已接受测试邮件，请在两分钟内直接回复固定口令。")
    errors = {}
    while time.time() < ticket["deadline"]:
        if sc.load_state().get("armed") or sc.load_config()["reply_code"] != cfg["reply_code"]:
            return "保护状态或口令发生变化，测试已停止。"
        answers,uid,valid,note = ack.scan_mail(cfg,[ticket],uid,valid)
        for a in answers.get(ticket["token"],[]):
            verdict = auth.accept(ticket,a,errors)
            if verdict == "allow":
                inbound = time.monotonic()
                res = send("【哨兵】远程应答测试成功", "已验证你的回复，保护状态未改变。",routes=auth.response_route(ticket,a),parent=a.get("parent"))
                if res.get("status") != "sent":
                    return "已验证回复，测试回执投递失败。"
                return "测试成功。发信 %.1f 秒，等候回复 %.1f 秒，回执 %.1f 秒。" % (sent-start,inbound-sent,time.monotonic()-inbound)
            if verdict in ("invalid","frozen"):
                return "测试口令验证失败。"
        time.sleep(3)
    return "未及时收到可关联的回复。请检查应答邮箱，并使用原邮件的回复功能。"
