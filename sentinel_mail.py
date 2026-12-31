#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""哨兵独立邮箱：本地配置 + DPAPI 加密授权码 + 统一 SMTP / IMAP。

边界（与旧实现的关键差异）：
  * **不再依赖 mcsmanager 的 `身份总表.txt`**。邮箱参数存 `sentinel_mail.json`，
    授权码只用 Windows DPAPI 加密后存 `sentinel_mail.secret.json`，绝不落明文。
  * **双作用域**：`user`（当前用户 DPAPI）+ `machine`（本机 DPAPI）。
    普通进程优先读 user；SYSTEM 守护（登录界面关机/豁免）读不了 user，
    自动回落到 machine，因此两个运行上下文都能工作。
  * **有界失败**：SMTP/IMAP 都带硬超时；错误只返回分类结果，不把授权码
    带进日志、异常文本或 UI。
  * SYSTEM 任务不弹窗、不加载 Tk；本模块只有标准库 + ctypes。
"""
from __future__ import annotations

import base64
import ctypes
import imaplib
import json
import threading
import time
import uuid
from contextlib import contextmanager
from concurrent.futures import ThreadPoolExecutor
import mimetypes
import os
import smtplib
import re
import socket
import ssl
import sys
from ctypes import wintypes
from email.headerregistry import Address
from email.message import EmailMessage
from email.utils import format_datetime, make_msgid
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import sentinel_common as sc  # noqa: E402

CONFIG_NAME = "sentinel_mail.json"
SECRET_NAME = "sentinel_mail.secret.json"

DEFAULT_MAIL_CONFIG: dict[str, Any] = {
    "enabled": True,
    "sender_name": "哨兵",
    "account": "",
    "smtp_host": "",
    "smtp_port": 465,
    "smtp_encryption": "SSL/TLS",
    "imap_host": "",
    "imap_port": 993,
    "imap_encryption": "SSL/TLS",
    "recipient": "",
    "ack_allowed_from": [],
    "ack_account": "",
    "smtp_timeout_seconds": 45,
    "imap_timeout_seconds": 20,
}

CRYPTPROTECT_UI_FORBIDDEN = 0x1
CRYPTPROTECT_LOCAL_MACHINE = 0x4


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD),
                ("pbData", ctypes.POINTER(ctypes.c_char))]


# ----------------------------------------------------------------- 路径
def config_path() -> Path:
    """每次现取，测试可重定向 `sc.SENTINEL_DIR`。"""
    return Path(sc.SENTINEL_DIR) / CONFIG_NAME


_account_context = threading.local()


def _raw_accounts() -> dict:
    raw = sc.read_json(config_path(), default={}) or {}
    return raw if isinstance(raw, dict) else {}


def has_accounts() -> bool:
    return isinstance(_raw_accounts().get('accounts'), list)


def scoped_account() -> str | None:
    return getattr(_account_context, 'account_id', None)


def current_account_id() -> str:
    selected = scoped_account()
    if selected is not None:
        return selected
    accounts = _raw_accounts().get('accounts') or []
    if accounts:
        return str(next((a['id'] for a in accounts if a.get('enabled', True)), accounts[0]['id']))
    return 'default'


@contextmanager
def account_scope(account_id: str):
    previous = scoped_account()
    _account_context.account_id = account_id
    try:
        yield
    finally:
        _account_context.account_id = previous


def _read_profile() -> dict:
    raw = _raw_accounts()
    if isinstance(raw.get('accounts'), list):
        selected = current_account_id()
        return dict(next((a for a in raw['accounts'] if a.get('id') == selected), {'id': selected, 'enabled': False}))
    return dict(raw)


def _write_profile(profile: dict) -> None:
    raw = _raw_accounts()
    if isinstance(raw.get('accounts'), list):
        selected = current_account_id()
        if not any(a.get('id') == selected for a in raw['accounts']):
            raise ValueError('邮箱账户不存在，请重新选择')
        raw['accounts'] = [dict(profile, id=selected) if a.get('id') == selected else a for a in raw['accounts']]
    else:
        raw = profile
    sc.write_json_atomic(config_path(), raw)


def profile_snapshot():
    """Capture the non-secret settings document. Never substitute defaults on read errors."""
    try:
        raw = json.loads(config_path().read_text(encoding="utf-8-sig"))
    except FileNotFoundError:
        return None
    if not isinstance(raw, dict):
        raise ValueError("邮箱配置格式异常")
    return raw


def restore_profile_if_current(before, expected):
    if profile_snapshot() != expected:
        return False
    if before is None:
        # Restore the application's empty, disabled state without deleting files.
        sc.write_json_atomic(config_path(), {"enabled": False})
    else:
        sc.write_json_atomic(config_path(), before)
    return True


def discard_unedited_draft(ident):
    raw = profile_snapshot() or {}
    rows = raw.get("accounts")
    if not isinstance(rows, list) or len(rows) <= 1:
        return False
    original = dict(DEFAULT_MAIL_CONFIG, id=ident, enabled=False)
    if sum(row == original for row in rows) != 1:
        return False
    raw["accounts"] = [row for row in rows if row != original]
    sc.write_json_atomic(config_path(), raw)
    return True


def list_accounts() -> list[dict]:
    raw = _raw_accounts()
    rows = raw.get('accounts')
    if not isinstance(rows, list):
        rows = [dict(raw, id='default')]
    result = []
    for row in rows:
        with account_scope(row['id']):
            result.append(dict(load_mail_config(), id=row['id']))
    return result


def enabled_accounts() -> list[dict]:
    return [row for row in list_accounts() if row.get('enabled', True)]


def create_account() -> str:
    raw = _raw_accounts()
    rows = raw.get('accounts')
    if not isinstance(rows, list):
        rows = [dict(raw, id='default')]
        raw = {'schema_version': 2, 'accounts': rows}
    ident = uuid.uuid4().hex
    rows.append(dict(DEFAULT_MAIL_CONFIG, id=ident, enabled=False))
    sc.write_json_atomic(config_path(), raw)
    return ident


def set_account_enabled(account_id: str, enabled: bool) -> None:
    with account_scope(account_id):
        save_mail_config({'enabled': enabled})


def delete_account(account_id: str) -> dict[str, Any]:
    """删除单个邮箱账户及其本地授权码；至少保留一个条目。

    返回 {ok, remaining} 或 {ok: False, error}，错误文案可直接展示。
    """
    raw = _raw_accounts()
    rows = raw.get('accounts')
    if not isinstance(rows, list):
        return {'ok': False, 'error': '当前是单邮箱配置；请先新建其他邮箱，再删除这个账户'}
    if not any(row.get('id') == account_id for row in rows):
        return {'ok': False, 'error': '邮箱账户不存在，请刷新后重试'}
    if len(rows) <= 1:
        return {'ok': False, 'error': '至少保留一个邮箱账户；如要重置，请用「清除此邮箱数据」'}
    raw['accounts'] = [row for row in rows if row.get('id') != account_id]
    sc.write_json_atomic(config_path(), raw)
    _unlink_secret(account_id)
    return {'ok': True, 'remaining': len(raw['accounts'])}


def clear_account_data(account_id: str) -> dict[str, Any]:
    """清空一个邮箱的填写内容与授权码，保留账户条目但设为停用。"""
    with account_scope(account_id):
        existing = _raw_accounts().get('accounts')
        if isinstance(existing, list) and not any(row.get('id') == account_id for row in existing):
            return {'ok': False, 'error': '邮箱账户不存在，请刷新后重试'}
        _write_profile(dict(DEFAULT_MAIL_CONFIG, enabled=False))
        clear_secret()
    return {'ok': True}


def _secret_path_for(account_id: str) -> Path:
    if account_id == 'default':
        return Path(sc.SENTINEL_DIR) / SECRET_NAME
    if not account_id.isalnum():
        raise ValueError('Invalid mailbox account identifier')
    return Path(sc.SENTINEL_DIR) / ('sentinel_mail.secret.%s.json' % account_id)


def _unlink_secret(account_id: str) -> None:
    try:
        _secret_path_for(account_id).unlink()
    except FileNotFoundError:
        pass
    except (OSError, ValueError):
        pass


def secret_path() -> Path:
    return _secret_path_for(current_account_id())


# ----------------------------------------------------------------- 配置
def _norm_port(value: Any, default: int) -> int:
    try:
        port = int(str(value).strip())
    except (TypeError, ValueError):
        return default
    return port if 1 <= port <= 65535 else default


def load_mail_config() -> dict[str, Any]:
    cfg = dict(DEFAULT_MAIL_CONFIG)
    raw = _read_profile()
    if isinstance(raw, dict):
        cfg.update(raw)
    cfg["smtp_port"] = _norm_port(cfg.get("smtp_port"), 465)
    cfg["imap_port"] = _norm_port(cfg.get("imap_port"), 993)
    cfg["ack_allowed_from"] = [
        str(a).strip() for a in (cfg.get("ack_allowed_from") or []) if str(a).strip()
    ]
    for key in ("account", "smtp_host", "imap_host", "recipient", "ack_account",
                "sender_name", "smtp_encryption", "imap_encryption"):
        cfg[key] = str(cfg.get(key) or "").strip()
    for key in ("smtp_encryption", "imap_encryption"):
        try:
            cfg[key] = normalize_encryption(cfg[key])
        except ValueError:
            # Keep an invalid setting visible so that the owner can repair it.
            pass
    cfg["enabled"] = bool(cfg.get("enabled", True))
    return cfg


def save_mail_config(patch: dict[str, Any]) -> dict[str, Any]:
    """只覆盖传入的键，保留未知字段；返回合并后的配置。"""
    raw = _read_profile()
    if not isinstance(raw, dict):
        raw = {}
    patch = dict(patch)
    for key in ("smtp_encryption", "imap_encryption"):
        if key in patch:
            patch[key] = normalize_encryption(patch[key])
        elif key in raw:
            try:
                raw[key] = normalize_encryption(raw[key])
            except ValueError:
                pass
    if any(key in patch and patch[key] != raw.get(key) for key in
           ('enabled', 'account', 'ack_account', 'imap_host', 'imap_port', 'imap_encryption')):
        raw['_receive_epoch'] = uuid.uuid4().hex
    for key in ("account", "smtp_host", "imap_host", "recipient", "ack_account",
                "sender_name", "smtp_encryption", "imap_encryption"):
        if key in patch:
            raw[key] = str(patch.get(key) or "").strip()
    if "smtp_port" in patch:
        raw["smtp_port"] = _norm_port(patch.get("smtp_port"), 465)
    if "imap_port" in patch:
        raw["imap_port"] = _norm_port(patch.get("imap_port"), 993)
    if "ack_allowed_from" in patch:
        raw["ack_allowed_from"] = [
            str(a).strip() for a in (patch.get("ack_allowed_from") or []) if str(a).strip()
        ]
    if "enabled" in patch:
        raw["enabled"] = bool(patch.get("enabled"))
    _write_profile(raw)
    return load_mail_config()


# ----------------------------------------------------------------- DPAPI
def _dpapi(data: bytes, *, encrypt: bool, machine: bool) -> bytes:
    """CryptProtectData / CryptUnprotectData。仅 Windows；失败抛 OSError。"""
    if os.name != "nt":
        raise OSError("DPAPI 仅在 Windows 可用")
    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    in_buf = ctypes.create_string_buffer(data, max(1, len(data)))
    in_blob = _DATA_BLOB(len(data), ctypes.cast(in_buf, ctypes.POINTER(ctypes.c_char)))
    out_blob = _DATA_BLOB()
    flags = CRYPTPROTECT_UI_FORBIDDEN | (CRYPTPROTECT_LOCAL_MACHINE if machine else 0)

    fn = crypt32.CryptProtectData if encrypt else crypt32.CryptUnprotectData
    fn.restype = wintypes.BOOL
    fn.argtypes = [ctypes.POINTER(_DATA_BLOB), wintypes.LPCWSTR,
                   ctypes.POINTER(_DATA_BLOB), ctypes.c_void_p, ctypes.c_void_p,
                   wintypes.DWORD, ctypes.POINTER(_DATA_BLOB)]
    if not fn(ctypes.byref(in_blob), None, None, None, None,
              flags, ctypes.byref(out_blob)):
        raise OSError("DPAPI failed: %d" % ctypes.get_last_error())
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree.restype = ctypes.c_void_p
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.LocalFree(ctypes.cast(out_blob.pbData, ctypes.c_void_p))


def set_secret(auth_code: str, imap_auth_code: str = "") -> dict[str, Any]:
    """加密保存授权码（user + machine 双份）；任何情况下都不写明文。"""
    auth_code = (auth_code or "").strip()
    if not auth_code:
        return {"ok": False, "error": "授权码不能为空"}
    payload = json.dumps({
        "auth_code": auth_code,
        "imap_auth_code": (imap_auth_code or "").strip(),
    }, ensure_ascii=False).encode("utf-8")
    data: dict[str, Any] = {"version": 1, "updated_at": sc.iso()}
    try:
        data["user"] = base64.b64encode(_dpapi(payload, encrypt=True, machine=False)).decode("ascii")
    except Exception:
        pass
    try:
        data["machine"] = base64.b64encode(_dpapi(payload, encrypt=True, machine=True)).decode("ascii")
    except Exception:
        pass
    if not data.get("user") and not data.get("machine"):
        return {"ok": False, "error": "DPAPI 加密失败，授权码未保存"}
    sc.write_json_atomic(secret_path(), data)
    return {"ok": True, "scopes": [k for k in ("user", "machine") if data.get(k)]}


def load_secret() -> dict[str, str]:
    """先 user 后 machine；全部失败返回空字典（不抛异常）。"""
    data = sc.read_json(secret_path(), default={}) or {}
    if not isinstance(data, dict):
        return {}
    for key, machine in (("user", False), ("machine", True)):
        blob = data.get(key)
        if not blob:
            continue
        try:
            raw = _dpapi(base64.b64decode(blob), encrypt=False, machine=machine)
            parsed = json.loads(raw.decode("utf-8"))
            if isinstance(parsed, dict):
                out = {k: str(v) for k, v in parsed.items() if v}
                if out.get("auth_code"):
                    return out
        except Exception:
            continue
    return {}


def has_secret() -> bool:
    return bool(load_secret().get("auth_code"))


def clear_secret() -> None:
    _unlink_secret(current_account_id())


# ----------------------------------------------------------------- 状态
def _missing_fields(cfg: dict[str, Any], secret: dict[str, str]) -> dict[str, list[str]]:
    smtp: list[str] = []
    imap: list[str] = []
    if not cfg.get("account"):
        smtp.append("发件账号")
        imap.append("发件账号")
    if not cfg.get("smtp_host"):
        smtp.append("SMTP 主机")
    if not cfg.get("recipient"):
        smtp.append("告警收件人")
    if not secret.get("auth_code"):
        smtp.append("授权码")
    if not cfg.get("imap_host"):
        imap.append("IMAP 主机")
    if not (secret.get("imap_auth_code") or secret.get("auth_code")):
        imap.append("授权码")
    for key, missing in (("smtp", smtp), ("imap", imap)):
        try:
            normalize_encryption(cfg.get(key + "_encryption", "SSL/TLS"))
        except ValueError:
            missing.append(key.upper() + " 加密方式无效")
    return {"smtp": smtp, "imap": imap}


def _status_one() -> dict[str, Any]:
    """只回答"能不能用"，不返回任何凭据。"""
    cfg = load_mail_config()
    secret = load_secret()
    miss = _missing_fields(cfg, secret)
    enabled = bool(cfg.get("enabled", True))
    smtp_ok = enabled and not miss["smtp"]
    imap_ok = enabled and not miss["imap"]
    detail = ""
    if not enabled:
        detail = "邮箱通道已停用"
    elif not smtp_ok or not imap_ok:
        parts = []
        if miss["smtp"]:
            parts.append("发送设置：" + "、".join(miss["smtp"]))
        if miss["imap"]:
            parts.append("接收设置：" + "、".join(miss["imap"]))
        detail = "；".join(parts)
    return {
        "ok": bool(smtp_ok and imap_ok),
        "configuration_error": "、".join(x for values in miss.values() for x in values if "加密方式" in x),
        "enabled": enabled,
        "smtp_ok": bool(smtp_ok),
        "imap_ok": bool(imap_ok),
        "account": cfg.get("account", ""),
        "recipient": cfg.get("recipient", ""),
        "smtp_host": cfg.get("smtp_host", ""),
        "imap_host": cfg.get("imap_host", ""),
        "detail": detail,
    }


# ----------------------------------------------------------------- 发送
def _redact(text: str, *secrets: str) -> str:
    out = str(text or "")
    for s in secrets:
        if s:
            out = out.replace(s, "***")
    return out


def _classify(exc: BaseException) -> str:
    if isinstance(exc, smtplib.SMTPAuthenticationError):
        return "smtp_auth_failed"
    if isinstance(exc, smtplib.SMTPRecipientsRefused):
        return "smtp_recipient_refused"
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return "timeout"
    if isinstance(exc, smtplib.SMTPServerDisconnected):
        return "smtp_disconnected"
    if isinstance(exc, smtplib.SMTPConnectError):
        return "smtp_connect_failed"
    if isinstance(exc, OSError):
        return "network_error"
    return type(exc).__name__


def _build_message(cfg: dict[str, Any], subject: str, body: str,
                   attachments: list[Path] | None,
                   extra_headers: dict[str, str] | None) -> EmailMessage:
    account = cfg["account"]
    name = cfg.get("sender_name") or "哨兵"
    msg = EmailMessage()
    # EmailMessage owns RFC 2047 encoding and folding. Header.encode() can
    # introduce LF before assignment, which modern policies correctly reject.
    name = str(name).replace("\r", " ").replace("\n", " ")
    msg["From"] = Address(display_name=name, addr_spec=account)
    msg["To"] = cfg["recipient"]
    if cfg.get("ack_account") and cfg["ack_account"] != account:
        msg["Reply-To"] = Address(addr_spec=cfg["ack_account"])
    msg["Subject"] = str(subject).replace("\r", " ").replace("\n", " ")
    msg["Date"] = format_datetime(sc.now())
    msg["Message-ID"] = make_msgid(domain=account.split("@")[-1] if "@" in account else None)
    for key, value in (extra_headers or {}).items():
        clean_key = "".join(ch for ch in str(key) if ch.isalnum() or ch == "-")
        clean_value = str(value or "").replace("\r", " ").replace("\n", " ").strip()
        if clean_key and clean_value:
            msg[clean_key] = clean_value[:1000]
    msg.set_content(body)
    styled = msg.get("X-Sentinel-Kind") is not None
    if styled:
        from sentinel_mail_copy import html_body
        urgent = "关机" in subject or "锁屏失败" in subject or "口令有误" in subject
        msg.add_alternative(html_body(body,urgent=urgent),subtype="html")
    for path in attachments or []:
        p = Path(path)
        if not p.exists() or not p.is_file():
            continue
        mime, _ = mimetypes.guess_type(p.name)
        maintype, subtype = ("application", "octet-stream")
        if mime and "/" in mime:
            maintype, subtype = mime.split("/", 1)
        filename=p.name
        if styled:
            if filename.lower().endswith("-screen.jpg"):
                filename="屏幕截图.jpg"
            elif filename.lower().endswith("-webcam.jpg"):
                filename="现场照片.jpg"
        msg.add_attachment(p.read_bytes(), maintype=maintype, subtype=subtype,
                           filename=filename)
    return msg


def normalize_encryption(value: Any) -> str:
    """Read the previous UI label, while refusing unknown or unencrypted modes."""
    raw = str(value if value is not None else "").strip().upper()
    match = re.fullmatch(
        r"(?:加密方式[ \t]*[:：][ \t]*)?(SSL/TLS|STARTTLS)"
        r"(?:[ \t]*(?:\([^()\r\n]*\)|（[^（）\r\n]*）))?", raw)
    if not match:
        raise ValueError("unsupported_mail_encryption")
    return match.group(1)


def _tls_mode(value: Any) -> str:
    return normalize_encryption("SSL/TLS" if value is None else value)


def _smtp_session(cfg: dict[str, Any], code: str):
    timeout = float(cfg.get("smtp_timeout_seconds") or 45)
    enc = _tls_mode(cfg.get("smtp_encryption"))
    host, port = cfg["smtp_host"], int(cfg["smtp_port"])
    context = ssl.create_default_context()
    if "SSL" in enc:
        return smtplib.SMTP_SSL(host, port, timeout=timeout, context=context)
    client = smtplib.SMTP(host, port, timeout=timeout)
    try:
        client.starttls(context=context)
        return client
    except Exception:
        try:
            client.close()
        except Exception:
            pass
        raise


def _send_one(subject: str, body: str, *,
              attachments: list[Path] | None = None,
              extra_headers: dict[str, str] | None = None) -> dict[str, Any]:
    """发送一封邮件。绝不抛异常；返回 {status, message_id?/error}。"""
    if os.environ.get("SENTINEL_DRY_RUN") == "1":
        return {"status": "dry_run", "message_id": ""}
    cfg = load_mail_config()
    if not cfg.get("enabled", True):
        return {"status": "failed", "error": "mail_disabled"}
    secret = load_secret()
    miss = _missing_fields(cfg, secret)
    if miss["smtp"]:
        return {"status": "failed",
                "error": "mail_not_configured(%s)" % "、".join(miss["smtp"])}
    code = secret.get("auth_code", "")
    accepted = None
    try:
        msg = _build_message(cfg, subject, body, attachments, extra_headers)
        with _smtp_session(cfg, code) as smtp:
            smtp.login(cfg["account"], code)
            smtp.send_message(msg)
            # DATA is acknowledged. QUIT/close failures cannot undo acceptance.
            accepted = {"status": "sent", "message_id": str(msg["Message-ID"] or ""),
                        "to": cfg["recipient"], "subject": subject, "accepted_at": time.time()}
        return accepted
    except Exception as exc:
        if accepted is not None:
            return accepted
        failed = {"status": "failed", "error": "%s: %s" % (
            _classify(exc), _redact(str(exc), code)[:300])}
        # Only definitive refusals are final. Preserve retries for 4xx and transport errors.
        if isinstance(exc, smtplib.SMTPResponseException) and 500 <= exc.smtp_code < 600:
            failed['permanent'] = True
        elif isinstance(exc, smtplib.SMTPRecipientsRefused) and exc.recipients:
            failed['permanent'] = all(500 <= code < 600 for code, _ in exc.recipients.values())
        return failed


# ----------------------------------------------------------------- 接收
def imap_login(config: dict[str, Any] | None = None,
               timeout: float | None = None):
    """登录 INBOX（只读）。返回 (client, uidvalidity)；失败抛异常（不含授权码）。"""
    cfg = load_mail_config()
    if not cfg.get("enabled", True):
        raise RuntimeError("mail_disabled")
    secret = load_secret()
    miss = _missing_fields(cfg, secret)
    if miss["imap"]:
        raise RuntimeError("mail_not_configured(%s)" % "、".join(miss["imap"]))
    try:
        if timeout is None:
            timeout = float(cfg.get("imap_timeout_seconds") or 20)
        else:
            timeout = float(timeout)
    except (TypeError, ValueError):
        timeout = 20.0
    code = secret.get("imap_auth_code") or secret.get("auth_code")
    enc = _tls_mode(cfg.get("imap_encryption"))
    host, port = cfg["imap_host"], int(cfg["imap_port"])
    client = None
    try:
        context = ssl.create_default_context()
        if "SSL" in enc:
            client = imaplib.IMAP4_SSL(host, port, timeout=timeout, ssl_context=context)
        else:
            client = imaplib.IMAP4(host, port, timeout=timeout)
            client.starttls(ssl_context=context)
        try:
            client.sock.settimeout(timeout)
        except Exception:
            pass
        client.login(cfg.get("ack_account") or cfg["account"], code)
        typ, _ = client.select("INBOX", readonly=True)
        if typ != "OK":
            raise RuntimeError("INBOX select failed: %s" % typ)
        resp = client.response("UIDVALIDITY")[1]
        uidvalidity = resp[0].decode("ascii", "ignore") if resp and resp[0] else ""
        return client, uidvalidity
    except Exception:
        if client is not None:
            try:
                client.logout()
            except Exception:
                pass
        raise


def _test_one() -> dict[str, Any]:
    """只验证登录，不发信、不取件；返回分类结果（不含凭据）。"""
    cfg = load_mail_config()
    secret = load_secret()
    out: dict[str, Any] = {"ok": False, "smtp": {"ok": False}, "imap": {"ok": False}}
    miss = _missing_fields(cfg, secret)
    if not cfg.get("enabled", True):
        out["error"] = "mail_disabled"
        return out
    if miss["smtp"]:
        out["smtp"]["error"] = "缺：" + "、".join(miss["smtp"])
    else:
        code = secret.get("auth_code", "")
        try:
            with _smtp_session(cfg, code) as smtp:
                smtp.login(cfg["account"], code)
                smtp.noop()
            out["smtp"] = {"ok": True, "host": cfg["smtp_host"], "port": cfg["smtp_port"]}
        except Exception as exc:
            out["smtp"] = {"ok": False, "error": "%s: %s" % (
                _classify(exc), _redact(str(exc), code)[:200])}
    if miss["imap"]:
        out["imap"]["error"] = "缺：" + "、".join(miss["imap"])
    else:
        try:
            client, uidvalidity = imap_login(cfg)
            try:
                client.logout()
            except Exception:
                pass
            out["imap"] = {"ok": True, "host": cfg["imap_host"],
                           "port": cfg["imap_port"], "uidvalidity": uidvalidity}
        except Exception as exc:
            out["imap"] = {"ok": False, "error": "%s: %s" % (
                _classify(exc), _redact(str(exc))[:200])}
    out["ok"] = bool(out["smtp"].get("ok") and out["imap"].get("ok"))
    return out



def _account_call(account_id, function, *args, **kwargs):
    with account_scope(account_id):
        try:
            return function(*args, **kwargs)
        except Exception as exc:
            # Isolate a failed profile without exposing raw exception credentials.
            return {'status': 'failed', 'ok': False, 'error': _classify(exc),
                    'smtp': {'ok': False}, 'imap': {'ok': False}}


def status() -> dict[str, Any]:
    if scoped_account() is not None or not has_accounts():
        return _status_one()
    rows = enabled_accounts()
    checks = [(row, _account_call(row['id'], _status_one)) for row in rows]
    smtp = any(check.get('smtp_ok') for _, check in checks)
    imap = any(check.get('imap_ok') for _, check in checks)
    complete = sum(bool(check.get("ok")) for _, check in checks)
    return {'ok': complete > 0, 'enabled': bool(rows), 'smtp_ok': smtp, 'imap_ok': imap,
            'complete_count': complete,
            'configuration_error': '、'.join(dict.fromkeys(c['configuration_error'] for _,c in checks if c.get('configuration_error'))),
            'send_count': sum(bool(c.get("smtp_ok")) for _, c in checks),
            'receive_count': sum(bool(c.get("imap_ok")) for _, c in checks),
            'account': '、'.join(row.get('account') or '未填写' for row in rows),
            'recipient': '、'.join(dict.fromkeys(row.get('recipient') or '未填写' for row in rows)),
            'enabled_count': len(rows), 'total_count': len(list_accounts()),
            'partial': any(not check.get('ok') for _, check in checks),
            'detail': '；'.join('%s：%s' % (row.get('account') or '未填写邮箱', check.get('detail')) for row, check in checks if not check.get('ok')) or ('所有邮箱均已停用' if not rows else '')}


def send_mail(subject: str, body: str, *, attachments=None, extra_headers=None, account_ids=None) -> dict[str, Any]:
    if scoped_account() is not None or not has_accounts():
        if account_ids is not None and current_account_id() not in account_ids:
            return {"status":"failed","error":"recipient_changed"}
        return _send_one(subject, body, attachments=attachments, extra_headers=extra_headers)
    rows = enabled_accounts()
    if account_ids is not None:
        rows = [row for row in rows if row['id'] in account_ids]
    if not rows:
        return {'status': 'failed', 'error': 'mail_disabled'}
    with ThreadPoolExecutor(max_workers=min(4, len(rows))) as pool:
        futures = [pool.submit(_account_call, row['id'], _send_one, subject, body,
                               attachments=attachments, extra_headers=extra_headers) for row in rows]
        results = [dict(f.result(), account_id=row['id'], account=row.get('account', '')) for row, f in zip(rows, futures)]
    sent = [r for r in results if r['status'] in ('sent', 'dry_run')]
    if sent:
        return dict(sent[0], accounts=results, partial=len(sent) != len(rows), sent_count=len(sent), enabled_count=len(rows))
    return {'status': 'failed', 'error': '；'.join(r.get('error', 'send_failed') for r in results), 'accounts': results}


def test_connection() -> dict[str, Any]:
    if scoped_account() is not None or not has_accounts():
        return _test_one()
    rows = enabled_accounts()
    if not rows:
        return {'ok': False, 'error': 'mail_disabled', 'smtp': {'ok': False}, 'imap': {'ok': False}}
    with ThreadPoolExecutor(max_workers=min(4, len(rows))) as pool:
        futures = [pool.submit(_account_call, row['id'], _test_one) for row in rows]
        results = [dict(f.result(), account_id=row['id'], account=row.get('account', '')) for row, f in zip(rows, futures)]
    return {'ok': all(r['ok'] for r in results), 'accounts': results,
            'smtp': {'ok': all(r['smtp'].get('ok') for r in results)},
            'imap': {'ok': all(r['imap'].get('ok') for r in results)}}

# ----------------------------------------------------------------- CLI
def main(argv: list[str] | None = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description="哨兵独立邮箱（配置 / 自检）")
    sub = ap.add_subparsers(dest="cmd")
    sub.add_parser("status", help="输出配置完成度（不含凭据）")
    sub.add_parser("test-connection", help="验证 SMTP/IMAP 登录（不发信）")
    args = ap.parse_args(argv)

    if args.cmd == "test-connection":
        out: Any = test_connection()
    else:
        out = status()
    sys.stdout.write(json.dumps(out, ensure_ascii=False, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
