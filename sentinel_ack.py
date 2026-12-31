#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""哨兵应答层（C3）：双应答面读取 + 精确口令裁决 + 结算。

两面：
  C3a 邮件   —— **只读 IMAP** 自解析头部/正文（哨兵独立邮箱；owner 的 inbound 不保留
                In-Reply-To，且 inbox-poll --apply 会写 owner 状态，故哨兵不使用它）；
  C3c 本机   —— 本机应答器经回环写下的裁决文件（凭据校验在应答器侧完成）。

本模块只**采集与裁决**，不决定是否锁屏——OR 结算由 agent 执行（先到先结算、幂等）。

关键设计（避免两类真实缺陷）：
  1. **水位基线**：武装瞬间记录 INBOX 的 UID 水位；只认"水位之后"的新消息。
     否则一条**历史**口令会被当成本次"允许"（误放行）。
     水位重建时仅回查最近 50 封，且必须能绑定当前请求。本轮不能作为关机检查已完成的依据。
  2. **轻量增量**：邮件先拉**头部**（BODY.PEEK[HEADER]），只有白名单发件人才回取正文。
"""
from __future__ import annotations

import json
import hashlib
import imaplib
import re
import time
from concurrent.futures import ThreadPoolExecutor
import sys
from email.utils import parseaddr
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import sentinel_authorization as auth
import sentinel_common as sc  # noqa: E402
import sentinel_mail as mail  # noqa: E402

ALLOW = "allow"
DENY = "deny"

# 单次 IMAP 会话的硬上限。**稳定性关键**：应答面跑在哨兵核心的"大脑"线程里，而 imaplib 默认
# 不设超时——服务器一旦只接受 TCP 却不回话（半开连接 / 网络黑洞 / 邮箱侧限流挂起），
# 整个大脑线程会**永久阻塞**：T1/T2 超时、锁屏兜底、连续性判定全都停摆，而进程看起来还活着。
# 用 socket 级超时把它变成一次可上报的失败（scan_mail 已有 try/except 降级）。
IMAP_TIMEOUT_SECONDS = 20.0


def resolve_allowed_from(config: dict[str, Any]) -> list[str]:
    """应答白名单：哨兵独立邮箱配置优先，其次旧配置；都空则用告警收件人（发给自己）。"""
    vals = [str(a).strip() for a in (mail.load_mail_config().get("ack_allowed_from") or [])
            if str(a).strip()]
    if not vals:
        vals = [str(a).strip() for a in (config.get("ack_allowed_from") or [])
                if str(a).strip()]
    if not vals:
        rcpt = (mail.load_mail_config().get("recipient") or "").strip()
        if "@" in rcpt:
            vals = [rcpt]
    return vals


# ------------------------------------------------------------------ C3a 邮件
def _imap_login(config: dict[str, Any]):
    """登录 INBOX（只读）。返回 (client, uidvalidity)。失败抛异常（不含授权码）。"""
    try:
        timeout = float(config.get("imap_timeout_seconds") or IMAP_TIMEOUT_SECONDS)
    except (TypeError, ValueError):
        timeout = IMAP_TIMEOUT_SECONDS
    return mail.imap_login(config, timeout=timeout)


def parse_header(raw: bytes, uid: int) -> dict[str, Any]:
    from email import policy
    from email.parser import BytesParser
    m = BytesParser(policy=policy.default).parsebytes(raw)
    return {
        "uid": int(uid),
        "routing": str(m.get("X-Sentinel-Request") or "").strip(),
        "internal": any(m.get(k) is not None for k in ("X-Sentinel-Incident","X-Sentinel-Request","X-Sentinel-Test","X-Sentinel-Receipt","X-Sentinel-Kind","List-Id","Resent-From")),
        "ambiguous": (len(m.get_all("From", [])) != 1 or len(getattr(m.get("From"), "addresses", [])) != 1
                      or any(len(m.get_all(k, []))>1 for k in ("In-Reply-To","References","Message-ID","Subject",
                              "Auto-Submitted","X-Sentinel-Incident","X-Sentinel-Request"))),
        "message_id": str(m.get("Message-ID") or "").strip(),
        "subject": str(m.get("Subject") or ""),
        "from": str(m.get("From") or ""),
        "date": str(m.get("Date") or ""),
        "in_reply_to": str(m.get("In-Reply-To") or "").strip(),
        "references": str(m.get("References") or "").strip(),
        "auto_submitted": str(m.get("Auto-Submitted") or "").strip(),
        "x_autoreply": str(m.get("X-Autoreply") or m.get("X-Auto-Reply") or m.get("X-Autorespond") or "").strip(),
        # QQ 会把投递后的 Message-ID 重写成 <tencent_...>，原值对不上；
        # 自定义头会保留，用它在服务端识别"这是哨兵自己发的告警邮件"。
        "x_sentinel_incident": str(m.get("X-Sentinel-Incident") or "").strip(),
    }


def _inbox_watermark_one(config: dict[str, Any]) -> dict[str, Any]:
    """只做 SEARCH，取 INBOX 当前最大 UID 与 UIDVALIDITY（武装基线用）。"""
    try:
        client, uidvalidity = _imap_login(config)
        try:
            typ, data = client.uid("search", None, "ALL")
            if typ != "OK" or not uidvalidity or not data or data[0] is None:
                raise ValueError("incomplete baseline")
            uids = data[0].split()
            max_uid = max((int(u) for u in uids), default=0)
        finally:
            try:
                client.logout()
            except Exception:
                pass
        return {"ok": True, "max_uid": max_uid, "uidvalidity": uidvalidity}
    except Exception as exc:
        return {"ok": False, "max_uid": 0, "uidvalidity": "",
                "error": "%s: %s" % (type(exc).__name__, exc)}


def _is_auto_reply(h: dict[str, Any]) -> bool:
    a = (h.get("auto_submitted") or "").lower()
    if a and a != "no":
        return True
    return bool(h.get("x_autoreply") or re.match(r"^\s*(?:自动回复|自动答复|automatic reply|auto[- ]?reply)\s*[:：]",
                                                h.get("subject",""),re.I))


def _message_text(m):
    return auth.body(m)


def _verdict_from_text(text, reply_code):
    text = auth.clean(text)
    if text == "锁屏":
        return DENY, "锁屏口令"
    if reply_code and auth.CODE.fullmatch(text) and text == reply_code:
        return ALLOW, "数字口令"


def _email_addr(value: str) -> str:
    """从 `Name <a@b>` 里取出纯地址；解析失败返回空串（随后按不匹配处理）。"""
    return (parseaddr(value or "")[1] or "").strip().lower()


def mail_trigger_status(h: dict[str, Any], incident: dict[str, Any],
                        allowed_from: list[str] | None = None) -> str:
    """Pre-filter only. The message still needs a unique request binding."""
    if h.get("ambiguous") or h.get("internal"):
        return "ignored"
    if _is_auto_reply(h):
        return "none"
    mid = (incident.get("message_id") or "").strip()
    if mid and (h.get("message_id") or "").strip() == mid:
        return "ignored"
    # 服务端会重写 Message-ID；用保留的自定义头识别自己发出的告警邮件。
    iid = (incident.get("incident_id") or "").strip()
    if iid and (h.get("x_sentinel_incident") or "").strip() == iid:
        return "ignored"
    # 必须**精确等于**白名单地址。旧写法用子串匹配，
    # `reader@example.invalid.evil.com` 会被当成你本人（真实的伪造放行路径）。
    # 白名单为空/缺失时**一律不认**（fail-closed）：配置被清掉不该变成"谁都能放行"。
    allowed = {_email_addr(a) for a in (allowed_from or []) if _email_addr(a)}
    if not allowed or _email_addr(h.get("from") or "") not in allowed:
        return "ignored"
    return "match"


def mail_header_trigger(h: dict[str, Any], incident: dict[str, Any],
                        allowed_from: list[str] | None = None) -> bool:
    return mail_trigger_status(h, incident, allowed_from) == "match"


def match_mail_answer(msg: dict[str, Any], incident: dict[str, Any],
                      reply_code: str = "", allowed_from: list[str] | None = None
                      ) -> tuple[str, str] | None:
    """判断某封（已含正文）邮件是否是对本工单的应答；是则给 (verdict, why)。"""
    if not mail_header_trigger(msg, incident, allowed_from):
        return None
    if not incident.get("message_id") or msg.get("in_reply_to") != incident["message_id"]:
        return None
    return _verdict_from_text(msg.get("body") or "", reply_code)


def _waiting_replies(account,valid,tickets):
    """Replay only UIDs still bound to the original account, UID generation and request set."""
    keys = {t["nonce"] for t in tickets if auth._valid(t) and not t.get("used")
            and time.time() <= auth.cutoff(t)}
    identity = json.dumps([account, valid, "test" if tickets and all(
        t.get("ref","").startswith("T") for t in tickets) else "live"], ensure_ascii=True)
    base = hashlib.sha256(identity.encode()).hexdigest()[:32]
    path = sc.SENTINEL_DIR / "mail-routes" / ("wait-"+base+".json")
    saved = (sc.read_json(path,{}) or {}) if path.exists() else {}
    pending = {}
    for uid,req in saved.items():
        if uid.isdigit() and isinstance(req,list) and keys.intersection(req):
            pending[int(uid)]=sorted(keys.intersection(req))
    return path,pending


def _scan_mail_one(config: dict[str, Any], incidents: list[dict[str, Any]],
              since_uid: int | None, uidvalidity: str = ""
              ) -> tuple[dict[str, list[dict[str, Any]]], int | None, str, str]:
    """一次 IMAP 会话内的增量扫描。返回 (按令牌分组的应答, 新水位, 新UIDVALIDITY, 备注)。

    首次扫描或 UID 代际改变时只回查最近 50 封中可绑定到现有请求的回复，并标记重建基线。
    """
    out: dict[str, list[dict[str, Any]]] = {}
    try:
        client, valid = _imap_login(config)
    except Exception as exc:
        return out, since_uid, uidvalidity, "%s: %s" % (type(exc).__name__, exc)

    try:
        if not valid:
            return out, since_uid, uidvalidity, "uidvalidity_unavailable"
        reset = since_uid is None or not uidvalidity or valid != uidvalidity
        # UID values are meaningful only within one UIDVALIDITY generation.
        low = 0 if reset else int(since_uid)

        def _search(cli) -> list[int]:
            typ, data = cli.uid("search", None, "UID", "%d:*" % (low + 1))
            if typ != "OK" or not data or data[0] is None:
                raise ValueError("incomplete IMAP SEARCH")
            raw = data[0].split()
            return sorted({int(u.decode("ascii", "ignore")) for u in raw})

        try:
            uids = _search(client)
        except imaplib.IMAP4.abort:
            # QQ/163 偶发 "unexpected tagged response"：换一条新连接重试一次，
            # 不让一次服务端噪声把本轮应答整体丢掉。
            try:
                client.logout()
            except Exception:
                pass
            client, valid = _imap_login(config)
            if not valid or valid != uidvalidity:
                return out, None, "", "uidvalidity_changed"
            uids = _search(client)
        uids = [u for u in uids if u > low]          # 过滤 `N:*` 在 N>max 时回吐的旧消息
        new_since = max(uids) if uids else low
        if reset:
            if not any(t.get("nonce") and t.get("routes") for t in incidents):
                return out, new_since, valid, "baseline_established"
            # Recheck recent mail. Reset alone cannot authorize shutdown.
            uids = uids[-50:]
        # Process bounded batches from the oldest UID so the watermark never skips unread mail.
        backlog = len(uids) > 50
        uids = uids[:50]
        new_since = max(uids) if uids else low
        account = mail.current_account_id()
        allowed_from = resolve_allowed_from(config)
        profile = mail.load_mail_config()
        destination = auth.targets().get(account)
        tickets = [t for t in incidents if destination and t.get("routes", {}).get(account) == destination]
        wait_path,pending = _waiting_replies(account,valid,tickets)
        uids = sorted(set(uids).union(pending))
        if not uids:
            if wait_path.exists():
                wait_path.unlink(missing_ok=True)
            return out, new_since, valid, "baseline_established" if reset else ""

        # 第一趟：只取头部（轻量）
        headers: list[dict[str, Any]] = []
        failed_uid = 0            # 任一封读取失败 → 水位不越过它，下一轮重试（不丢应答）
        for u in uids:
            typ, fd = client.uid("fetch", str(u), "(BODY.PEEK[HEADER])")
            raw = b""
            for it in fd or []:
                if isinstance(it, tuple) and isinstance(it[1], (bytes, bytearray)):
                    raw = bytes(it[1]); break
            if typ == "OK" and raw:
                headers.append(parse_header(raw, u))
            elif not failed_uid:
                failed_uid = u

        # Map a rewritten Message-ID only from a self-delivered alert with both original markers.
        for h in headers:
            if not h.get("routing") or h.get("ambiguous"):
                continue
            if (not auth.message_id(h["message_id"]) or _email_addr(h["from"]) != _email_addr(profile.get("account",""))
                    or _is_auto_reply(h) and h["auto_submitted"].lower() not in ("auto-generated","")):
                continue
            for t in tickets:
                if h["routing"] == t.get("nonce") and h["x_sentinel_incident"] == t.get("ref"):
                    auth.remember(t, account, h["message_id"], delivered=True)
        ignored = []
        for h in headers:
            if mail_trigger_status(h, {}, allowed_from) != "match":
                ignored.append(h)
                pending.pop(h["uid"],None)
                continue
            if not tickets:
                continue
            candidates = [t for t in tickets if h["uid"] not in pending or t.get("nonce") in pending[h["uid"]]]
            if (not candidates or (all(t.get("direct_only") for t in candidates) and not auth.parent_id(h))
                    or re.match(r"^(?:fw[d]?|转发)\s*[:：]",h.get("subject",""),re.I)):
                pending.pop(h["uid"],None)
                continue
            body = ""
            try:
                typ, fd = client.uid("fetch", str(h["uid"]), "(BODY.PEEK[]<0.262145>)")
                if typ != "OK":
                    raise RuntimeError("message body fetch failed")
                raw = b""
                for it in fd or []:
                    if isinstance(it, tuple) and isinstance(it[1], (bytes, bytearray)):
                        raw = bytes(it[1]); break
                if not raw:
                    raise RuntimeError("message body fetch returned no content")
                if len(raw)>262144:
                    pending.pop(h["uid"],None)
                    continue  # never interpret a truncated multipart or fetch large attachments
                from email import policy
                from email.parser import BytesParser
                body = _message_text(BytesParser(policy=policy.default).parsebytes(raw))
            except Exception:
                body = ""
                if not failed_uid or h["uid"] < failed_uid:
                    failed_uid = h["uid"]      # 正文没取到 → 下轮重试，别把这条应答永久跳过
                continue
            result = auth.decide(h, body, candidates, account, config.get("reply_code",""))
            parent=auth.parent_id(h)
            if not result and parent and auth.CODE.fullmatch(body) and not any(
                    parent in auth.available(t,account).get("ids",[]) for t in candidates):
                # A reply can precede the SMTP receipt or the rewritten original in another scan.
                # Persist only mailbox UIDs + nonces; do not store the body, PIN, or sender.
                eligible=[t["nonce"] for t in candidates if auth._valid(t) and time.time() <= auth.cutoff(t)]
                if eligible:
                    if len(pending)<12 or h["uid"] in pending:
                        pending[h["uid"]] = eligible
                    elif not failed_uid or h["uid"]<failed_uid:
                        failed_uid=h["uid"]
                    continue
            pending.pop(h["uid"],None)
            if result:
                token, answer = result
                answer["source"] = f"{account}/{valid}/{h['uid']}"
                out.setdefault(token, []).append(answer)
        note = "baseline_established" if reset else ("backlog" if backlog else "")
        if ignored and not note:
            note = f"ignored={len(ignored)}"
        if failed_uid:
            new_since = max(low, min(new_since, failed_uid - 1))  # pending entries replay separately, never rewind committed UIDs
            note = (note + "; " if note else "") + "retry_from_uid=%d" % failed_uid
        if pending:
            sc.write_json_atomic(wait_path,{str(u):ns for u,ns in pending.items()})
            note=(note+"; " if note else "")+"awaiting_parent"
        elif wait_path.exists():
            wait_path.unlink(missing_ok=True)
        return out, new_since, valid, note
    except Exception as exc:
        return out, since_uid, uidvalidity, "%s: %s" % (type(exc).__name__, exc)
    finally:
        try:
            client.logout()
        except Exception:
            pass



def _mail_fingerprint(row):
    value = [row.get(k) for k in ('account', 'ack_account', 'imap_host', 'imap_port', 'imap_encryption', '_receive_epoch')]
    return hashlib.sha256(json.dumps(value).encode('utf-8')).hexdigest()


def _account_run(ident, function, *args):
    with mail.account_scope(ident):
        return function(*args)


def _encode_mail_marks(marks):
    return 'accounts:' + json.dumps(marks, separators=(',', ':'))


def inbox_watermark(config: dict[str, Any]) -> dict[str, Any]:
    if mail.scoped_account() is not None or not mail.has_accounts():
        return _inbox_watermark_one(config)
    rows = mail.enabled_accounts()
    marks = {}
    results = []
    with ThreadPoolExecutor(max_workers=min(4, max(1, len(rows)))) as pool:
        futures = [pool.submit(_account_run, row['id'], _inbox_watermark_one, config) for row in rows]
        for row, future in zip(rows, futures):
            try:
                result = future.result()
            except Exception as exc:
                result = {'ok': False, 'error': type(exc).__name__}
            results.append(result)
            marks[row['id']] = {'uid': result['max_uid'] if result.get('ok') else None,
                                'valid': result.get('uidvalidity', ''), 'fingerprint': _mail_fingerprint(row)}
    return {'ok': any(r.get('ok') for r in results), 'partial': not all(r.get('ok') for r in results),
            'max_uid': 0, 'uidvalidity': _encode_mail_marks(marks),
            'error': '; '.join(r.get('error', '') for r in results if not r.get('ok'))}


def scan_mail(config: dict[str, Any], incidents: list[dict[str, Any]], since_uid: int | None,
              uidvalidity: str = ''):
    if mail.scoped_account() is not None or not mail.has_accounts():
        return _scan_mail_one(config, incidents, since_uid, uidvalidity)
    marks = {}
    try:
        if uidvalidity.startswith('accounts:'):
            marks = json.loads(uidvalidity[len('accounts:'):])
            if not isinstance(marks, dict):
                marks = {}
    except (ValueError, TypeError):
        pass
    rows = mail.enabled_accounts()
    merged, updated, notes = {}, {}, []
    with ThreadPoolExecutor(max_workers=min(4, max(1, len(rows)))) as pool:
        futures = []
        for row in rows:
            mark = marks.get(row['id'], {})
            if not isinstance(mark, dict):
                mark = {}
            if mark.get('fingerprint') != _mail_fingerprint(row):
                mark = {}
            futures.append(pool.submit(_account_run, row['id'], _scan_mail_one, config, incidents,
                                       mark.get('uid'), mark.get('valid', '')))
        for row, future in zip(rows, futures):
            try:
                answers, uid, valid, note = future.result()
            except Exception as exc:
                previous = marks.get(row['id'], {})
                if not isinstance(previous, dict) or previous.get('fingerprint') != _mail_fingerprint(row):
                    previous = {}
                answers, uid, valid, note = {}, previous.get('uid'), previous.get('valid', ''), type(exc).__name__
            updated[row['id']] = {'uid': uid, 'valid': valid, 'fingerprint': _mail_fingerprint(row)}
            for token, values in answers.items():
                merged.setdefault(token, []).extend(dict(v, account_id=row['id']) for v in values)
            if note:
                notes.append('%s: %s' % (row['id'], note))
    return merged, 0, _encode_mail_marks(updated), "; ".join(notes) if rows else "mail_disabled"

# --------- CLI/健康检查用的简易取件（保留旧名，正文一并取，供 --channels 自检） ---------
def fetch_inbox_heads(config: dict[str, Any], limit: int = 15) -> dict[str, Any]:
    try:
        client, valid = _imap_login(config)
        try:
            typ, data = client.uid("search", None, "ALL")
            uids = data[0].split()[-max(1, limit):] if (typ == "OK" and data and data[0]) else []
            msgs = []
            for u in uids:
                typ, fd = client.uid("fetch", u.decode("ascii", "ignore"), "(BODY.PEEK[])")
                raw = b""
                for it in fd or []:
                    if isinstance(it, tuple) and isinstance(it[1], (bytes, bytearray)):
                        raw = bytes(it[1]); break
                if not raw:
                    continue
                from email import policy
                from email.parser import BytesParser
                m = BytesParser(policy=policy.default).parsebytes(raw)
                body = ""
                try:
                    if m.is_multipart():
                        for part in m.walk():
                            if part.get_content_type() == "text/plain":
                                body += str(part.get_content() or "")
                    else:
                        body = str(m.get_content() or "")
                except Exception:
                    body = ""
                msgs.append({"message_id": str(m.get("Message-ID") or "").strip(),
                             "subject": str(m.get("Subject") or ""), "from": str(m.get("From") or ""),
                             "date": str(m.get("Date") or ""),
                             "in_reply_to": str(m.get("In-Reply-To") or "").strip(),
                             "references": str(m.get("References") or "").strip(),
                             "auto_submitted": str(m.get("Auto-Submitted") or "").strip(),
                             "x_autoreply": str(m.get("X-Autoreply") or "").strip(),
                             "body": body[:4000]})
            return {"ok": True, "messages": msgs}
        finally:
            try:
                client.logout()
            except Exception:
                pass
    except Exception as exc:
        return {"ok": False, "error": "%s: %s" % (type(exc).__name__, exc), "messages": []}


def collect_mail_answers(incident: dict[str, Any], config: dict[str, Any],
                         since_uid: int | None = None) -> list[dict[str, Any]]:
    """单工单便利包装（供 CLI/测试）。"""
    res, _, _, _ = scan_mail(config, [incident], since_uid)
    return res.get(incident["token"], [])


# ------------------------------------------------------------------ C3c 本机
def collect_local_answers(incident: dict[str, Any], session: str) -> list[dict[str, Any]]:
    """读取本机应答器经回环写下的裁决文件（凭据校验已在应答器侧完成）。"""
    out: list[dict[str, Any]] = []
    d = sc.answers_dir(session)
    for p in sorted(d.glob("local-*.json")):
        try:
            rec = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            continue
        if rec.get("token") != incident.get("token"):
            continue
        verdict = rec.get("verdict") or ALLOW
        # 只有"允许"需要凭据闸（防止同机他人点按钮放行）；
        # "判为异常"是 fail-safe 方向，不需要也不能要求凭据——否则拒绝会被静默丢弃、永远锁不上。
        if verdict == ALLOW and not rec.get("credential_ok"):
            continue
        if verdict not in (ALLOW, DENY):
            continue
        out.append({"face": "local", "verdict": verdict,
                    "why": "本机凭据通过" if verdict == ALLOW else "本机人工判为异常",
                    "at": rec.get("at"), "path": str(p)})
    return out


def consume_local_answer(answer: dict[str, Any]) -> None:
    """把已结算的本机裁决文件移入 answers/processed/，避免每轮重复读到、evidence 膨胀。"""
    p = answer.get("path")
    if not p:
        return
    src = Path(p)
    try:
        if not src.exists():
            return
        dst_dir = src.parent / "processed"
        dst_dir.mkdir(parents=True, exist_ok=True)
        src.replace(dst_dir / src.name)
    except Exception:
        pass


def collect_answers(incident: dict[str, Any], config: dict[str, Any], session: str,
                    *, since_uid: int | None = None):
    """单工单双面聚合（便利包装）。返回 (answers, 新 mail 水位, 备注)。"""
    mres, new_uid, _valid, mnote = scan_mail(config, [incident], since_uid)
    answers = list(mres.get(incident["token"], []))
    answers += collect_local_answers(incident, session)
    return answers, new_uid, mnote


# ------------------------------------------------------------------ CLI
def main(argv: list[str] | None = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description="哨兵应答层：双面采集")
    sub = ap.add_subparsers(dest="cmd")
    sub.add_parser("mail", help="只读拉取 INBOX 最近头部/正文")
    sub.add_parser("mail-watermark", help="取 INBOX UID 水位")
    args = ap.parse_args(argv)
    cfg = sc.load_config()
    if args.cmd == "mail":
        res = fetch_inbox_heads(cfg)
        res.pop("messages", None)
        out = res
    elif args.cmd == "mail-watermark":
        out = inbox_watermark(cfg)
    else:
        out = {"hint": "usage: mail | mail-watermark"}
    sys.stdout.write(json.dumps(out, ensure_ascii=False, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
