#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""哨兵公用底座：路径 / 配置 / 时间 / 证据 / 工单令牌。

刻意只放跨模块共用的最小事实，不含任何策略判定——否则各模块会各写一份
时间格式、路径拼接与 JSONL 追加逻辑，随后彼此漂移。
"""
from __future__ import annotations

import json
import hashlib
import os
import random
import secrets
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

try:
    from zoneinfo import ZoneInfo

    BEIJING: Any = ZoneInfo("Asia/Shanghai")
except Exception:  # pragma: no cover - 仅在 tzdata 缺失时退到固定偏移
    BEIJING = timezone(timedelta(hours=8))

import sentinel_paths as paths

SENTINEL_DIR = paths.data_root()
EVIDENCE_DIR = SENTINEL_DIR / "evidence"
CONFIG_PATH = SENTINEL_DIR / "sentinel_config.json"
STATE_PATH = SENTINEL_DIR / "state.json"
WHITELIST_PATH = SENTINEL_DIR / "whitelist.json"
HEARTBEAT_PATH = SENTINEL_DIR / "core-heartbeat.json"
# SYSTEM 采集器 / 守卫写、用户核心只读的特权数据根
PROGRAMDATA_DIR = paths.programdata_root()
LOGS_DIR = SENTINEL_DIR / "logs"

try:
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
except OSError:
    pass
try:
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
except OSError:
    pass

# 默认参数（全部可经 sentinel_config.json 覆盖）
FACTORY_REPLY_CODE = ""

DEFAULT_CONFIG: dict[str, Any] = {
    # 外部依赖显式路径；空 = 自动发现（见 sentinel_deps），失败只降级不崩溃
    "python_runtime": "",
    "T1_seconds": 180,          # INCIDENT_OPEN 未结算 → 升级
    "T2_seconds": 600,          # 升级后仍无"允许" → 锁屏
    "unsettled_limit": 3,       # 同一武装周期内连续未结算次数上限 → 锁屏
    "heartbeat_seconds": 60,    # 哨兵核心心跳间隔
    # 独立看门狗（计划任务每分钟一次）：心跳超过 stale 视为停摆；
    # 首次只观察，连续 max_misses 次仍停摆则兜底锁屏。
    "watchdog_stale_seconds": 180,
    "watchdog_brain_stale_seconds": 300,  # 大脑线程多久没跑完整轮算卡死（进程活着也没用）
    "watchdog_max_misses": 3,
    "watchdog_start_grace_seconds": 120,  # 刚武装的启动宽限期，避免误杀正在启动的核心
    "probe_ttl_seconds": 5,     # 通道探测缓存 TTL
    "grace_seconds": 30,        # 武装宽限期 G：期内输入视为"还在收拾"
    "blackout_on_arm": False,   # 宽限期后黑屏伪装；不替代锁屏和身份验证
    "max_arm_seconds": 14400,   # 最大武装时长 4h，到点自动解除（防自锁）
    "throttle_seconds": 300,    # 同规则告警节流窗
    "imap_timeout_seconds": 10,
    "mail_poll_seconds": 10,    # 邮件应答面轮询间隔（IMAP 连接不宜过密，避免被限流）
    "mail_idle_poll_seconds": 30,  # 无工单的空闲期轮询间隔（降低无意义的 TLS 登录）
    "resend_seconds": 60,       # 离线告警补发检查间隔
    "alert_repeat_seconds": 0,  # 只为兼容旧配置保留，报警不再定时重复
    "mail_photo_wait_seconds": 4,  # 附件等待上限，不延迟请求锁屏
    "mail_device_name": "",
    "alarm_beep_enabled": False,   # S2/S3 工单触发时蜂鸣
    "alarm_beep_seconds": 5,      # 蜂鸣持续秒数
    "alarm_beep_volume": 30,      # 蜂鸣音量百分比（5-100；播放时临时接管端点音量，播完恢复）
    "alarm_beep_device": "",      # 输出设备名；空 = 内置扬声器（优先 Realtek）
    "block_hotkeys_during_incident": True,  # 报警期间吞掉 Win/Alt+Tab/Ctrl+Esc/Alt+F4
    "security_log_poll_seconds": 2,   # 安全事件（登录/解锁）轮询间隔（真人场景：更及时）
    "security_log_enabled": True,     # 读 Security 日志需提权；非提权会自动降级
    "monitor_level": "L1",      # L0 / L1 / L2，默认 L1（不问按键内容）
    "record_window_title": False,  # D6：默认只记进程名，不记窗口标题
    "notify_primary_identity": "主发送者",
    # Personal notification addresses must come from the user's saved settings.
    "notify_recipient_identity": "",
    "ack_allowed_from": [],
    "auto_lock_on_unsettled": True,
    # 演练开关：false = 只开单/告警/弹应答窗，**绝不真正锁屏**。
    # 用于"想试哨兵但担心被锁在门外"的场景；默认 true。
    "lock_enabled": True,
    # 报警即锁屏：不再等 T1/T2，S2/S3 工单创建后立刻调用 LockWorkStation。
    "lock_on_alarm": False,
    # 关机保护只由符合条件的登录失败触发。邮件不能发起关机。
    "shutdown_enabled": False,
    "shutdown_after_failed_logons": 4,
    "shutdown_warn_logons": 4,
    "shutdown_grace_seconds": 90,
    "shutdown_strict": False,
    "shutdown_delay_seconds": 10,
    "shutdown_failed_window_seconds": 600,
    # 现场取证：屏幕截图（锁屏前同步，~30-100ms）+ 摄像头抓拍（告警线程内，超时短）
    # 都只存本地并随告警邮件附给白名单收件人；失败静默，绝不阻塞判定/锁屏。
    "capture_on_alarm": False,
    "capture_webcam": False,
    "capture_webcam_index": 0,
    # 抓拍分辨率：0 = 该设备支持的最高；默认 1280x720（640x360 太糊）
    "capture_webcam_width": 1280,
    "capture_webcam_height": 720,
    "capture_webcam_timeout_seconds": 8,
    "capture_max_width": 1600,
    "capture_jpeg_quality": 90,
    "disarm_on_local_verify": True,   # 本机应答窗凭据通过（人已回到桌面）→ 自动解除武装
    # 远程应答只接受关联原邮件、正文为独立数字口令的回复。
    # 用 sentinel_cli.py set-code <新口令> 修改；不要用生日/连续数字等易猜值。
    "reply_code": FACTORY_REPLY_CODE,
    # 本机静默撤防单键：默认 Delete；控制台/首次向导可自定义，但界面不回显。
    # 只支持非修饰键（Delete/F1-F24/字母/数字/方向键等）。锁屏界面通常收不到。
    "local_disarm_key": "DELETE",
    "pause_tasks_on_lock": [],  # 锁屏前暂停依赖桌面的自动化
    "ack_email_account": "",
    "whitelist_processes": [],
    # 锁屏界面自身的进程：这上面的点击/按键是主人在输密码解锁，不是入侵。
    # 报警后是哨兵自己锁的屏，主人只能从这里回来；不豁免会"报警→锁屏→解锁→再报警"。
    "lock_screen_processes": ["LockApp.exe", "LogonUI.exe"],
    "stdin_ok": False,
}

_lock = threading.Lock()


# ----------------------------------------------------------------- 时间
def now() -> datetime:
    return datetime.now(tz=BEIJING)


def iso(dt: datetime | None = None) -> str:
    return (dt or now()).isoformat()


def fmt_human(dt: datetime | None = None) -> str:
    return (dt or now()).strftime("%Y-%m-%d %H:%M:%S")


def parse_iso(value: str) -> datetime | None:
    try:
        dt = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=BEIJING)
    return dt


# ----------------------------------------------------------------- 配置
def checked_document(path: Path, state=False) -> dict:
    """Missing is allowed on first use. An unreadable file is never an empty state."""
    try:
        doc = json.loads(path.read_text(encoding="utf-8-sig"))
    except FileNotFoundError:
        return {}
    if not isinstance(doc, dict):
        raise ValueError("Invalid document")
    if state:
        if not isinstance(doc.get("armed", False), bool):
            raise ValueError("Invalid protection state")
    else:
        for key, default in DEFAULT_CONFIG.items():
            if isinstance(default, bool) and not isinstance(doc.get(key, default), bool):
                raise ValueError("Invalid switch: " + key)
    return doc


def protection_inputs():
    import sentinel_authorization as auth
    return (checked_document(STATE_PATH, state=True),
            auth.decode({**DEFAULT_CONFIG, **checked_document(CONFIG_PATH)}))


def load_config(path: Path | None = None) -> dict[str, Any]:
    cfg = dict(DEFAULT_CONFIG)
    p = path or CONFIG_PATH
    try:
        raw = json.loads(Path(p).read_text(encoding="utf-8-sig"))
        if isinstance(raw, dict):
            cfg.update(raw)
    except FileNotFoundError:
        pass
    except Exception as exc:  # 配置损坏不能静默吞掉——否则哨兵会按默认值裸奔
        cfg["reply_code"] = ""
        if sys.stderr:   # pythonw 下没有标准流，不能直接写
            sys.stderr.write("sentinel: config unreadable (%s); using defaults\n" % exc)
    import sentinel_authorization as auth
    return auth.decode(cfg)


_config_hash_cache: dict[str, Any] = {"key": None, "value": ""}
_config_hash_lock = threading.Lock()


def config_hash() -> str:
    """配置文件内容哈希：武装期被改动即视为 R6（哨兵配置被改）。

    每 2 秒调用一次；用 (mtime_ns, size) 做缓存，避免无谓的全文件读取。
    """
    try:
        st = CONFIG_PATH.stat()
        key = (st.st_mtime_ns, st.st_size)
    except FileNotFoundError:
        return ""
    except Exception:
        key = None
    if key is not None:
        with _config_hash_lock:
            if _config_hash_cache["key"] == key:
                return _config_hash_cache["value"]
    try:
        value = hashlib.sha256(CONFIG_PATH.read_bytes()).hexdigest()
    except Exception:
        return ""
    if key is not None:
        with _config_hash_lock:
            _config_hash_cache["key"] = key
            _config_hash_cache["value"] = value
    return value


# ----------------------------------------------------------------- JSON IO
def read_json(path: Path, default: Any = None) -> Any:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except FileNotFoundError:
        return default
    except Exception:
        return default


def write_json_atomic(path: Path, payload: Any) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    data = json.dumps(payload, ensure_ascii=False, indent=2)
    last: Exception | None = None
    # Windows 下固定 ".tmp" 名会被杀软/索引器短暂占用；用唯一名 + 重试替代。
    for _ in range(6):
        tmp = p.with_name("%s.%08x.tmp" % (p.name, random.getrandbits(32)))
        try:
            tmp.write_text(data, encoding="utf-8")
            os.replace(tmp, p)
            return
        except OSError as exc:
            last = exc
            try:
                tmp.unlink()
            except OSError:
                pass
            time.sleep(0.05)
    if last is not None:
        raise last


def append_jsonl(path: Path, record: dict[str, Any]) -> None:
    """append-only 事件流。单进程单线程写；跨进程只读，不争夺。"""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(record, ensure_ascii=False)
    with _lock:
        with p.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")
            fh.flush()


# ----------------------------------------------------------------- 标识
def app_version() -> dict[str, Any]:
    """版本唯一来源：version.json（打包后随资源分发）。读不到时给安全默认值。"""
    doc = read_json(paths.app_root() / "version.json", default={}) or {}
    if not isinstance(doc, dict):
        doc = {}
    return {"version": str(doc.get("version") or "0.0.0"),
            "schema_version": int(doc.get("schema_version") or 1)}


def new_session_id() -> str:
    import secrets
    return now().strftime("ARM-%Y%m%d-%H%M%S-") + secrets.token_hex(5)


def new_token() -> str:
    import secrets
    return "SENT-" + secrets.token_hex(16)


def new_incident_id() -> str:
    import secrets
    return "INC-" + now().strftime("%Y%m%d%H%M%S-") + secrets.token_hex(8)


# ----------------------------------------------------------------- 证据目录
def session_dir(session_id: str) -> Path:
    d = EVIDENCE_DIR / session_id
    d.mkdir(parents=True, exist_ok=True)
    return d


def events_path(session_id: str) -> Path:
    return session_dir(session_id) / "events.jsonl"


def incidents_path(session_id: str) -> Path:
    return session_dir(session_id) / "incidents.json"


def answers_dir(session_id: str) -> Path:
    d = session_dir(session_id) / "answers"
    d.mkdir(parents=True, exist_ok=True)
    return d


def undelivered_dir(session_id: str) -> Path:
    d = session_dir(session_id) / "undelivered"
    d.mkdir(parents=True, exist_ok=True)
    return d


def record_event(session_key: str, kind: str, **fields: Any) -> dict[str, Any]:
    rec: dict[str, Any] = {"ts": iso(), "session": session_key, "kind": kind}
    rec.update(fields)
    append_jsonl(events_path(session_key), rec)
    return rec


# ----------------------------------------------------------------- 状态
def load_state() -> dict[str, Any]:
    return read_json(STATE_PATH, default={}) or {}


def save_state(state: dict[str, Any]) -> None:
    write_json_atomic(STATE_PATH, state)


# ----------------------------------------------------------------- 回环密钥
def new_loopback_key() -> str:
    """本机应答器 ↔ 哨兵核心的回环共享密钥（**每武装周期一把**；凭据校验才是主闸）。

    刻意**不落盘**：计划 C3c 要求"本次武装周期随机密钥"。长期固定、明文落盘的密钥
    一旦被读过（别的进程、备份、同步盘）就等于**永久**持有这个回环口的钥匙——
    再配上"允许判定缺字段即默认通过"那类问题，即可凭空伪造一条"允许"。
    生命周期 = 一次武装周期：核心进程启动时生成，只经环境变量交给应答器，跨周期即失效。
    """
    return secrets.token_hex(16)


# ----------------------------------------------------------------- 本机口令单键
# 本机静默撤防只认一个键。单键没有修饰键顺序问题，也不会出现
# "组合键还没按完，先按下的 Ctrl/Alt 就被判成入侵"的误报。
LOCAL_KEY_VK: dict[str, int] = {
    "DELETE": 0x2E, "INSERT": 0x2D,
    "HOME": 0x24, "END": 0x23,
    "PAGEUP": 0x21, "PAGEDOWN": 0x22,
    "PAUSE": 0x13, "SCROLLLOCK": 0x91, "CAPSLOCK": 0x14,
    "SPACE": 0x20,
    "UP": 0x26, "DOWN": 0x28, "LEFT": 0x25, "RIGHT": 0x27,
}
for _i in range(1, 25):
    LOCAL_KEY_VK["F%d" % _i] = 0x6F + _i
for _c in "0123456789":
    LOCAL_KEY_VK[_c] = 0x30 + int(_c)
for _c in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
    LOCAL_KEY_VK[_c] = ord(_c)

_LOCAL_VK_NAME = {code: name for name, code in LOCAL_KEY_VK.items()}
_LOCAL_KEY_ALIASES = {
    "DEL": "DELETE", "INS": "INSERT",
    "PRIOR": "PAGEUP", "NEXT": "PAGEDOWN",
}

# 导航/确认键与纯修饰键不能作为本机口令：前者会把正常操作变成误撤防，
# 后者单独按下没有明确意图，也容易与系统快捷键冲突。
MODIFIER_VKS = frozenset({
    0x10, 0x11, 0x12,          # Shift / Ctrl / Alt
    0x5B, 0x5C,                # LWin / RWin
    0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5,
})
RESERVED_LOCAL_VKS = frozenset({0x08, 0x09, 0x0D, 0x1B}) | MODIFIER_VKS


def parse_local_key(spec: str) -> dict[str, Any] | None:
    """把配置值/键名解析成 ``{"vk": int, "name": "DELETE"}``。

    空值按默认 Delete 处理；纯修饰键、Tab/Enter/Esc/Backspace 和无法识别
    的键返回 None。支持名称（DELETE、F9、A、1）或数字 VK（如 46、0x2E）。
    """
    raw = str(spec or "").strip()
    if not raw:
        raw = str(DEFAULT_CONFIG.get("local_disarm_key") or "DELETE")
    upper = raw.upper().replace("-", "").replace("_", "")
    if upper in ("OFF", "NONE", "DISABLED", "关闭"):
        return None
    name = _LOCAL_KEY_ALIASES.get(upper, upper)
    vk = LOCAL_KEY_VK.get(name)
    if vk is None:
        try:
            vk = int(raw, 0)
        except ValueError:
            return None
    vk = int(vk)
    if vk in RESERVED_LOCAL_VKS or vk not in _LOCAL_VK_NAME:
        return None
    return {"vk": vk, "name": _LOCAL_VK_NAME[vk]}


_KEYSYM_NAMES = {
    "Delete": "DELETE", "Insert": "INSERT",
    "Home": "HOME", "End": "END",
    "Prior": "PAGEUP", "Next": "PAGEDOWN",
    "Pause": "PAUSE", "Scroll_Lock": "SCROLLLOCK", "Caps_Lock": "CAPSLOCK",
    "space": "SPACE",
    "Up": "UP", "Down": "DOWN", "Left": "LEFT", "Right": "RIGHT",
}


def keysym_to_local_key(keysym: str) -> str | None:
    """Tk ``<KeyPress>`` 的 keysym → 可保存的单键名；不支持的键返回 None。"""
    s = str(keysym or "")
    if s in _KEYSYM_NAMES:
        return _KEYSYM_NAMES[s]
    if len(s) == 1 and s.isascii() and s.isalnum():
        return s.upper()
    if s[:1].upper() == "F" and s[1:].isdigit() and 1 <= int(s[1:]) <= 24:
        return "F%d" % int(s[1:])
    return None


if __name__ == "__main__":
    sys.stdout.write(json.dumps({
        "sentinel_dir": str(SENTINEL_DIR),
        "evidence_dir": str(EVIDENCE_DIR),
        "config": {k:v for k,v in load_config().items() if k not in ("reply_code", "reply_protected", "local_disarm_key")},
        "now": fmt_human(),
        "tz": str(BEIJING),
    }, ensure_ascii=False, indent=2) + "\n")
