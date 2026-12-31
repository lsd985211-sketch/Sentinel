"""Shared final gates for the Windows session and pre-login guard."""
import ctypes as c
import os
import time
from ctypes import wintypes as w
from contextlib import contextmanager
import msvcrt
import threading

_local = threading.local()
import sentinel_common as sc
import sentinel_authorization as auth


def identity():
    session = w.DWORD()
    user = w.HANDLE()
    k, a = c.windll.kernel32, c.windll.advapi32
    if not k.ProcessIdToSessionId(os.getpid(), c.byref(session)):
        return {}
    if not a.OpenProcessToken(w.HANDLE(-1), 8, c.byref(user)):
        return {}
    try:
        buf = c.create_string_buffer(2048)
        n = w.DWORD()
        if not a.GetTokenInformation(user, 1, buf, len(buf), c.byref(n)):
            return {}
        sid = w.LPWSTR()
        if not a.ConvertSidToStringSidW(c.c_void_p.from_buffer(buf), c.byref(sid)):
            return {}
        try:
            return dict(owner_sid=sid.value, windows_session=session.value,
                        owner_domain=os.getenv("USERDOMAIN",""), owner_user=os.getenv("USERNAME",""))
        finally:
            k.LocalFree(sid)
    finally:
        k.CloseHandle(user)


class Session(c.Structure):
    _fields_ = [("id", w.DWORD), ("name", w.LPWSTR), ("state", c.c_int)]


def session_status(expected, exclusive=False):
    """Query live WTS status, including the session ID. An unknown result never grants shutdown."""
    if expected is None:
        return "unknown"
    api = c.windll.wtsapi32
    rows = c.POINTER(Session)()
    count = w.DWORD()
    if not api.WTSEnumerateSessionsW(None, 0, 1, c.byref(rows), c.byref(count)):
        return "unknown"
    try:
        status = "unknown"
        for i in range(count.value):
            row = rows[i]
            if not row.id:
                continue
            if row.id != expected and not exclusive:
                continue
            ptr, size = c.c_void_p(), w.DWORD()
            if not api.WTSQuerySessionInformationW(None, row.id, 25 if row.id==expected else 5,
                                                   c.byref(ptr), c.byref(size)):
                return "unknown"
            try:
                if row.id != expected:
                    if ptr.value and c.wstring_at(ptr.value).strip():
                        return "multiple"
                elif size.value >= 20 and ptr.value:
                    # WTSINFOEXW: DWORD level followed by the 8-byte aligned Level1 union.
                    words = c.cast(ptr, c.POINTER(w.DWORD))
                    if words[0] == 1 and words[2] == expected:
                        status = {0:"locked",1:"unlocked"}.get(words[4],"unknown")
            finally:
                api.WTSFreeMemory(ptr)
        return status
    finally:
        api.WTSFreeMemory(rows)


def belongs(state, rec):
    eid = str(rec.get("id") or rec.get("eid"))
    sid = rec.get("sid") or ""
    owner = state.get("owner_sid")
    if not owner:
        return False
    if eid in ("4800","4801"):
        return bool(sid == owner and str(rec.get("session_id","")) == str(state.get("windows_session")))
    if eid == "4624":
        # A new logon, even with the same SID, is not proof this desktop unlocked.
        return False
    if eid != "4625":
        return False
    if sid and sid != "S-1-0-0":
        return sid == owner
    name = str(rec.get("user") or "").casefold()
    domain = str(rec.get("domain") or "").casefold()
    return bool(name and name == state.get("owner_user","").casefold() and
                domain in ("", ".", state.get("owner_domain","").casefold()))


def complete(note):
    return all(not part.strip() or part.split(": ",1)[-1].startswith("ignored=")
               for part in (note or "").split("; "))


def mail_ready(t, cfg, checked, failures=None):
    if cfg.get("shutdown_strict") is True:
        return True
    if t.get("ref","").startswith("B") and time.time() > auth.cutoff(t):
        return False  # a late final scan can no longer reliably act on a reply
    routes = t.get("routes", {})
    if not (checked and cfg.get("remote_cancel", True) and auth.usable(cfg.get("reply_code"))
            and routes and routes == auth.targets() and not t.get("used")):
        return False
    for account in routes:
        sent = auth.available(t, account)
        if not sent or auth.frozen(t,account,failures):
            return False
        # Do not rely on a warning accepted at the last moment or on an unknown acceptance time.
        margin = float(t.get("min_reply_window", 0))
        if margin and (not sent.get("accepted_at") or t["deadline"] - sent["accepted_at"] < margin):
            return False
    return True


def expired(state, cfg=None, now=None):
    """Respect the original arm deadline, including across process restarts."""
    now = time.time() if now is None else now
    end = state.get("expire_at")
    if end:
        when = sc.parse_iso(end)
        if not when or now >= when.timestamp():
            return True
    try:
        limit = int((cfg or {}).get("max_arm_seconds", 0))
    except (ValueError, TypeError, OverflowError):
        return True
    start = sc.parse_iso(state.get("armed_at"))
    return bool(limit > 0 and (not start or now >= start.timestamp() + limit))


def current(state, session, cfg):
    return bool(session and state.get("armed") is True and state.get("session") == session
                and not expired(state, cfg))


def active(state, t):
    return bool(t and state.get("armed") is True and not expired(state) and not t.get("used")
                and t.get("session") == state.get("session")
                and (state.get("shutdown_ticket") or {}).get("nonce") == t.get("nonce")
                and state.get("shutdown_pending_at") == t.get("deadline")
                and not state.get("shutdown_commit"))


@contextmanager
def transaction():
    if getattr(_local, "in_transaction", False):
        yield
        return
    path = sc.SENTINEL_DIR / "decision.lock"
    path.parent.mkdir(exist_ok=True, parents=True)
    with path.open("a+b") as f:
        f.seek(0)
        msvcrt.locking(f.fileno(), msvcrt.LK_LOCK, 1)
        try:
            _local.in_transaction = True
            yield
        finally:
            _local.in_transaction = False
            f.seek(0)
            msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)
