"""One notification, one action. No mailbox text is written to the audit trail."""
import base64
import hashlib
import hmac
from html.parser import HTMLParser
import json
import re
import secrets
import time
import threading

import sentinel_common as sc
import sentinel_mail as mail

_LOCK = threading.RLock()
CODE = re.compile(r"[0-9]{4,8}")
REFERENCE = re.compile(r"[ABT][0-9A-F]{8}")
KINDS = {"A": "确认", "B": "取消关机", "T": "测试"}


def usable(pin):
    return bool(isinstance(pin,str) and CODE.fullmatch(pin))


def store_pin(raw, pin):
    if not usable(pin):
        raise ValueError("请使用 4–8 位数字。")
    data = mail._dpapi(pin.encode('ascii'), encrypt=True, machine=False)
    raw.pop("reply_code", None)
    raw["reply_protected"] = base64.b64encode(data).decode("ascii")


def decode(raw):
    if raw.get("reply_protected"):
        try:
            raw["reply_code"] = mail._dpapi(base64.b64decode(raw["reply_protected"]),
                                             encrypt=False, machine=False).decode("ascii")
        except Exception:
            raw["reply_code"] = ""
    if not usable(raw.get("reply_code")):
        raw["reply_code"] = ""
    return raw


def targets():
    result = {}
    for row in mail.enabled_accounts() if mail.has_accounts() else [dict(id="default")]:
        with mail.account_scope(row["id"]):
            cfg = mail.load_mail_config()
            if not cfg.get("enabled") or not cfg.get("recipient"):
                continue
            values = [cfg.get(k) for k in ("account", "recipient", "ack_account", "imap_host",
                      "smtp_host", "ack_allowed_from", "_receive_epoch")]
            result[row["id"]] = hashlib.sha256(json.dumps(values, sort_keys=True).encode()).hexdigest()
    return result


def ticket(kind, session, deadline, token=None):
    ref = kind + secrets.token_hex(4).upper()
    nonce = secrets.token_hex(16)
    return dict(ref=ref, session=session, deadline=deadline, nonce=nonce,
                token=token or nonce, routes=targets(), message_id="")


def instructions(t, enabled, *, until=None):
    ref = t.get("ref", "")
    if not ref or not enabled:
        return "远程应答不可用，请在本机处理。"
    if until is None:
        from datetime import datetime
        until = datetime.fromtimestamp(t["deadline"], sc.BEIJING).strftime("%H:%M:%S")
    if ref.startswith("A"):
        return f"如果这是你允许的操作，请尽快确认。\n请在 {until} 前直接回复本邮件，只填数字口令。"
    purpose = {"B":"如需取消本轮关机", "T":"如需完成测试"}[ref[0]]
    return f"{purpose}，请在 {until} 前直接回复本邮件，只填数字口令。"


def _path(t):
    return sc.SENTINEL_DIR / "mail-routes" / (t["nonce"] + ".json")


def _valid(t):
    return bool(REFERENCE.fullmatch(t.get("ref","")) and
                re.fullmatch("[a-f0-9]{32}", t.get("nonce", "")))


def remember(t, account, mid, *, delivered=False, accepted_at=None):
    if not _valid(t) or not mid or account not in t.get("routes", {}):
        return
    with _LOCK:
        path = _path(t)
        data = sc.read_json(path, {}) or {}
        row = data.setdefault(account, {})
        ids = row.setdefault("ids", [])
        if mid not in ids and len(ids) < 32:
            ids.append(mid)
        if delivered:
            row["sent"] = True
            stamp = time.time() if accepted_at is None else accepted_at
            row["accepted_at"] = min(row.get("accepted_at",stamp),stamp)
        sc.write_json_atomic(path, data)


def posted(t, res):
    for row in res.get("accounts") or [res]:
        if row.get("status") == "sent":
            remember(t, row.get("account_id","default"), row.get("message_id"), delivered=True,
                     accepted_at=row.get("accepted_at"))


def available(t, account):
    if not _valid(t):
        return {}
    row = (sc.read_json(_path(t), {}) or {}).get(account, {})
    return row if row.get("sent") else {}


class Body(HTMLParser):
    def __init__(self):
        super().__init__()
        self.text = []
        self.stop = False
        self.hidden = 0

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "blockquote" or re.search(r"quote|signature|replyforward|mailoriginal|divrplyfwdmsg",
                (attrs.get("class") or "") + (attrs.get("id") or ""), re.I):
            self.stop = True
        if tag in ("style", "head", "script", "title", "template"):
            self.hidden += 1
        if "hidden" in attrs or re.search(r"display\s*:\s*none|visibility\s*:\s*hidden", attrs.get("style") or "", re.I):
            self.stop = True
        if tag in ("p", "div", "br", "tr", "li", "hr"):
            self.handle_data("\n")

    def handle_endtag(self, tag):
        if tag in ("style", "head", "script", "title", "template"):
            self.hidden = max(0, self.hidden - 1)
        if tag in ("div", "p", "tr", "li"):
            self.handle_data("\n")

    def handle_data(self, data):
        if not self.stop and not self.hidden:
            self.text.append(data)


def clean(text):
    lines = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if re.match(r"^(?:>|＞|--$|[-_]{3,}|在.+写道[：:]|On .+wrote:|发件人[：:]|From:|发送自|发自我的|Sent from |来自我的|使用.*邮箱发送)", line, re.I):
            break
        lines.append(line)
    return "\n".join(lines)


def body(message):
    if message.get_content_disposition() == 'attachment' or message.get_filename():
        return ""
    if message.get_content_maintype() == 'message':
        return ""
    if message.is_multipart():
        parts = list(message.iter_parts())
        if message.get_content_subtype() == 'alternative':
            candidates = {body(p) for p in parts if p.get_content_type() in ('text/plain','text/html','multipart/related')}
            return candidates.pop() if len(candidates) == 1 else ""
        if message.get_content_subtype() not in ('mixed', 'related'):
            return ""
        return body(parts[0]) if parts else ""
    if message.get_content_type() == "text/plain":
        return clean(message.get_content())
    if message.get_content_type() == "text/html":
        parser = Body()
        parser.feed(message.get_content())
        parser.close()
        return clean("".join(parser.text))
    return ""


def cutoff(t):
    # A final in-flight scan may still veto shutdown until the commit.
    return t["deadline"] + (5 if t["ref"].startswith("B") else 0)


def message_id(value):
    """One unfolded msg-id only. Never re-emit arbitrary inbound header text."""
    value = str(value or "")
    return value.isascii() and bool(re.fullmatch(
        r"<[^<>\s@\x00-\x1f\x7f]{1,240}@[^<>\s@\x00-\x1f\x7f]{1,240}>", value))


def parent_id(h):
    parent=(h.get("in_reply_to") or "").strip()
    refs=(h.get("references") or "").split()
    if h.get("ambiguous") or any(not message_id(r) for r in refs):
        return ""
    if parent:
        if not message_id(parent) or (refs and refs[-1]!=parent):
            return ""
        return parent
    # Missing In-Reply-To may be repaired only by a single exact, known parent, never a subject.
    if len(refs)==1 and re.match(r"^\s*(?:re|回复|答复)\s*[:：]", h.get("subject",""), re.I):
        return refs[0]
    return ""


def response_route(t,a):
    account=a.get("account_id","default")
    route=t.get("routes",{}).get(account)
    return {account:route} if route else {}


def decide(h, text, tickets, account, pin, now=None):
    """Require exact parent or explicit action and unique active reference."""
    now = time.time() if now is None else now
    text = clean(text)
    if not usable(pin) or not text or re.match(r"^(?:fw[d]?|转发)\s*[:：]", h.get('subject',''), re.I):
        return
    explicit = re.fullmatch(r"(确认|取消关机|测试)\s+([ABT][0-9A-F]{8})\s+([0-9]{4,8})", text)
    parent = parent_id(h)
    if (h.get("in_reply_to") or h.get("references")) and not parent:
        return
    if not explicit and not parent:
        return
    choices = []
    references=(h.get("references") or "").split()
    if len(references)>1:
        # Do not infer an action from a thread which also contains another request.
        for t in tickets:
            known = set(available(t, account).get("ids",[]))
            if known.intersection(references[:-1]) and parent not in known:
                return
    for t in tickets:
        if not _valid(t) or not available(t, account):
            continue
        ref = t["ref"]
        if explicit and (t.get("direct_only") or explicit[2] != ref or KINDS[ref[0]] != explicit[1]):
            continue
        if parent and parent not in available(t, account)["ids"]:
            continue
        if not parent and h.get("references"):
            continue
        choices.append(t)
    if len(choices) != 1:
        return
    t = choices[0]
    supplied = explicit[3] if explicit else text
    if supplied == "锁屏" and t["ref"][0] == "A" and not t.get("direct_only"):
        verdict = "deny"
    elif CODE.fullmatch(supplied):
        verdict = "allow" if hmac.compare_digest(supplied, pin) else "invalid"
    else:
        return
    if now > cutoff(t):
        verdict = "expired"
    return t["token"], dict(face="mail", verdict=verdict, ref=t["ref"], received=now,
                            why="本事件锁屏请求" if verdict == "deny" else "固定数字口令",
                            uid=h["uid"], account_id=account, parent=parent)


def frozen(t, account, attempts, now=None):
    when = time.time() if now is None else now
    recent = [x for x in (attempts or {}).get(account, []) if 0 <= when-x < 600]
    return t.get("errors", 0)>=5 or len(recent)>=10


def accept(t, a, attempts):
    """Called by the single state writer. Persist attempts together with scan position."""
    if a.get("ref") != t.get("ref") or not _valid(t):
        return "unbound"
    if a.get("received", float("inf")) > cutoff(t):
        return "expired"
    account = a.get("account_id", "default")
    if t.get("routes", {}).get(account) != targets().get(account) or account not in t.get("routes", {}):
        return "changed"
    if t.get("used"):
        return "duplicate"
    when = time.time()
    hits = [x for x in attempts.get(account, []) if 0 <= when-x < 600]
    if t.get("errors", 0) >= 5 or len(hits) >= 10:
        return "frozen"
    if a.get("verdict") == "invalid":
        attempts[account] = hits + [when]
        t["errors"] = t.get("errors", 0) + 1
        return "frozen" if t["errors"] >= 5 or len(hits) >= 9 else "invalid"
    if a.get("verdict") == "allow" or (a.get("verdict") == "deny" and t["ref"].startswith("A")):
        t["used"] = True
        return a["verdict"]
    return "ignored"
