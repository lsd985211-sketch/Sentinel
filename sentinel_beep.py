#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""蜂鸣报警：S2/S3 工单触发时播放 5 秒适度音量提示音，可指定输出设备。

为什么用 winmm `waveOut` 而不是 `winsound.PlaySound`：
  - `PlaySound` / `MessageBeep` 只能播到系统默认设备，无法选择“内置扬声器 / USB 耳机 / HDMI”；
  - `waveOut` 按端点枚举设备，并能把 PCM 直接写到指定设备（本机实测 6 个输出端点，
    与 `Get-PnpDevice -Class AudioEndpoint` 的 OK 端点一一对应）。

默认设备 = 内置扬声器（优先 Realtek 的 Speaker）。未选择/设备已拔出时自动回退。
音量 = 控制台选择的百分比；播放前通过 Core Audio 把所选端点临时设为该音量、
需要时临时取消静音，播放结束或失败均恢复并回读。无法接管时报告降级。
同一时间只播一个；dry-run 下完全静音。
"""
from __future__ import annotations

import contextlib
import ctypes
import math
import os
import re
import struct
import threading
import time
import uuid
import wave
import winsound
from ctypes import wintypes
from pathlib import Path
from typing import Any

import sentinel_paths as paths

HERE = Path(__file__).resolve().parent
# 播放音在运行时生成/缓存，必须落在可写数据根，打包后不能写入 Program Files
TONE_PATH = paths.data_root() / "alarm-tone.wav"
_LOCK = threading.Lock()
_winmm = ctypes.WinDLL("winmm", use_last_error=True)

WAVE_MAPPER = 0xFFFFFFFF
WHDR_DONE = 0x00000001
WAVE_FORMAT_PCM = 1
SAMPLE_RATE = 8000
BLOCK_ALIGN = 2


class WAVEFORMATEX(ctypes.Structure):
    _fields_ = [
        ("wFormatTag", wintypes.WORD),
        ("nChannels", wintypes.WORD),
        ("nSamplesPerSec", wintypes.DWORD),
        ("nAvgBytesPerSec", wintypes.DWORD),
        ("nBlockAlign", wintypes.WORD),
        ("wBitsPerSample", wintypes.WORD),
        ("cbSize", wintypes.WORD),
    ]


class WAVEHDR(ctypes.Structure):
    _fields_ = [
        ("lpData", ctypes.c_void_p),
        ("dwBufferLength", wintypes.DWORD),
        ("dwBytesRecorded", wintypes.DWORD),
        ("dwUser", ctypes.c_void_p),
        ("dwFlags", wintypes.DWORD),
        ("dwLoops", wintypes.DWORD),
        ("lpNext", ctypes.c_void_p),
        ("reserved", ctypes.c_void_p),
    ]


class WAVEOUTCAPS(ctypes.Structure):
    _fields_ = [
        ("wMid", wintypes.WORD),
        ("wPid", wintypes.WORD),
        ("vDriverVersion", wintypes.UINT),
        ("szPname", wintypes.WCHAR * 64),
        ("dwFormats", wintypes.DWORD),
        ("wChannels", wintypes.WORD),
        ("wReserved1", wintypes.WORD),
        ("dwSupport", wintypes.DWORD),
    ]


def _setup() -> None:
    _winmm.waveOutGetNumDevs.restype = wintypes.UINT
    _winmm.waveOutGetDevCapsW.argtypes = [ctypes.c_size_t, ctypes.POINTER(WAVEOUTCAPS),
                                          wintypes.UINT]
    _winmm.waveOutGetDevCapsW.restype = wintypes.UINT
    _winmm.waveOutOpen.argtypes = [ctypes.POINTER(ctypes.c_void_p), wintypes.UINT,
                                   ctypes.POINTER(WAVEFORMATEX), ctypes.c_void_p,
                                   ctypes.c_void_p, wintypes.DWORD]
    _winmm.waveOutOpen.restype = wintypes.UINT
    _winmm.waveOutPrepareHeader.argtypes = [ctypes.c_void_p, ctypes.POINTER(WAVEHDR),
                                            wintypes.UINT]
    _winmm.waveOutWrite.argtypes = [ctypes.c_void_p, ctypes.POINTER(WAVEHDR), wintypes.UINT]
    _winmm.waveOutReset.argtypes = [ctypes.c_void_p]
    _winmm.waveOutUnprepareHeader.argtypes = [ctypes.c_void_p, ctypes.POINTER(WAVEHDR),
                                              wintypes.UINT]
    _winmm.waveOutClose.argtypes = [ctypes.c_void_p]


_setup()


def list_devices() -> list[dict[str, Any]]:
    """枚举当前可用的波形输出设备（等价于当前已连接/活动的音频端点）。"""
    out: list[dict[str, Any]] = []
    try:
        n = int(_winmm.waveOutGetNumDevs())
        for i in range(n):
            caps = WAVEOUTCAPS()
            if _winmm.waveOutGetDevCapsW(ctypes.c_size_t(i), ctypes.byref(caps),
                                         ctypes.sizeof(caps)) == 0:
                name = (caps.szPname or "").strip()
                if name:
                    out.append({"index": i, "name": name})
    except Exception:
        pass
    return out


def default_device_name(devices: list[dict[str, Any]] | None = None) -> str:
    """默认内置扬声器：优先 Realtek 的 Speaker，其次任意非虚拟/非耳机扬声器。"""
    devs = devices if devices is not None else list_devices()
    bad = re.compile(r"headphone|耳机|virtual|steam|nvidia|hdmi|usb|bluetooth|蓝牙", re.I)
    speakers = [d for d in devs
                if re.search(r"speaker|扬声器", d["name"], re.I) and not bad.search(d["name"])]
    realtek = [d for d in speakers if "realtek" in d["name"].lower()]
    if realtek:
        return realtek[0]["name"]
    if speakers:
        return speakers[0]["name"]
    return devs[0]["name"] if devs else ""


def resolve_device_name(want: str, devices: list[dict[str, Any]] | None = None) -> str:
    """把配置里的设备名解析到当前设备；找不到就回退到内置扬声器。"""
    devs = devices if devices is not None else list_devices()
    want = (want or "").strip()
    if want:
        for d in devs:
            if d["name"].lower() == want.lower():
                return d["name"]
        for d in devs:
            if want.lower() in d["name"].lower():
                return d["name"]
    return default_device_name(devs)


def _index_for(name: str, devices: list[dict[str, Any]]) -> int | None:
    for d in devices:
        if d["name"] == name:
            return int(d["index"])
    return None


# ---------------------------------------------------------------- 端点音量（Core Audio）
# 为什么要接管端点音量：waveOut 的 PCM 仍会经过系统/设备音量，设备调到 10% 时
# 报警几乎听不见。用户要求「音量可选、不跟随设备当前音量」，因此播放前把所选
# 端点临时设为选定音量、播完立即恢复；控制台只保存百分比，不改其它设置。
class GUID(ctypes.Structure):
    _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD),
                ("Data3", wintypes.WORD), ("Data4", ctypes.c_ubyte * 8)]


_CLSID_MMDE = "BCDE0395-E52F-467C-8E3D-C4579291692E"
_IID_MMDE = "A95664D2-9614-4F35-A746-DE8DB63617E6"
_IID_EPV = "5CDF2C82-841E-4546-9722-0CF74078229A"
_CLSCTX_ALL = 23
_eRender = 0
_COINIT_APARTMENTTHREADED = 0x2


def _guid(text: str) -> GUID:
    u = uuid.UUID(text)
    return GUID(u.time_low, u.time_mid, u.time_hi_version,
                (ctypes.c_ubyte * 8)(*u.bytes[8:]))


def _com(ptr: ctypes.c_void_p, index: int, restype, *argtypes):
    """取 COM vtable 第 index 项（0/1/2 是 IUnknown）。"""
    vtbl = ctypes.cast(ptr, ctypes.POINTER(ctypes.POINTER(ctypes.c_void_p))).contents
    return ctypes.WINFUNCTYPE(restype, ctypes.c_void_p, *argtypes)(vtbl[index])


def _release(ptr: ctypes.c_void_p | None) -> None:
    if not ptr:
        return
    try:
        _com(ptr, 2, ctypes.c_long)(ptr)
    except Exception:
        pass


def _norm_volume(volume: Any) -> int:
    """音量百分比：5–100，非法值回 30。"""
    try:
        v = int(volume)
    except (TypeError, ValueError):
        return 30
    return max(5, min(100, v))


def _wave_endpoint(index: int) -> str:
    """Use the driver's endpoint ID. Display names can collide or be truncated."""
    message = _winmm.waveOutMessage
    message.argtypes = [ctypes.c_void_p, wintypes.UINT, ctypes.c_void_p, ctypes.c_size_t]
    size = wintypes.DWORD()
    # DRV_QUERYFUNCTIONINSTANCEIDSIZE, DRV_QUERYFUNCTIONINSTANCEID
    if message(index, 0x812, ctypes.byref(size), 0) or not 2 <= size.value <= 65536:
        return ""
    buf = ctypes.create_unicode_buffer(size.value // 2)
    return "" if message(index, 0x811, buf, ctypes.sizeof(buf)) else buf.value


def _open_endpoint_volume(index: int | None):
    """None refers to the default multimedia endpoint used by PlaySound."""
    enum, dev, ep = (ctypes.c_void_p() for _ in range(3))
    ptr = ctypes.POINTER(ctypes.c_void_p)
    ole32 = ctypes.WinDLL("ole32")
    clsid, iid = _guid(_CLSID_MMDE), _guid(_IID_MMDE)
    try:
        if ole32.CoCreateInstance(ctypes.byref(clsid), None, _CLSCTX_ALL,
                                  ctypes.byref(iid), ctypes.byref(enum)) != 0:
            return None
        if index is None:
            rc = _com(enum, 4, ctypes.c_long, ctypes.c_int, ctypes.c_int, ptr)(
                enum, _eRender, 1, ctypes.byref(dev))
        else:
            key = _wave_endpoint(index)
            if not key:
                return None
            rc = _com(enum, 5, ctypes.c_long, ctypes.c_wchar_p, ptr)(
                enum, key, ctypes.byref(dev))
        if rc != 0:
            return None
        iid = _guid(_IID_EPV)
        rc = _com(dev, 3, ctypes.c_long, ctypes.POINTER(GUID), wintypes.DWORD,
                  ctypes.c_void_p, ptr)(dev, ctypes.byref(iid), _CLSCTX_ALL, None, ctypes.byref(ep))
        return ep if rc == 0 else None
    finally:
        _release(dev)
        _release(enum)


def _levels(ep):
    volume, mute = ctypes.c_float(), wintypes.BOOL()
    for slot, value in ((9, volume), (15, mute)):
        hr = _com(ep, slot, ctypes.c_long, ctypes.POINTER(type(value)))(ep, ctypes.byref(value))
        if hr != 0:
            raise OSError("GetMasterVolumeLevelScalar/GetMute failed")
    return float(volume.value), bool(mute.value)


def _set(ep, slot, value):
    # IAudioEndpointVolume::SetMasterVolumeLevelScalar / SetMute. S_FALSE
    # means mute was already in the requested state.
    try:
        typ = ctypes.c_float if slot == 7 else wintypes.BOOL
        return _com(ep, slot, ctypes.c_long, typ, ctypes.c_void_p)(ep, typ(value), None) >= 0
    except Exception:
        return False


def _restore(ep, original, info):
    level, muted = original
    info["restored"] = False
    for attempt in range(3):
        if attempt:
            time.sleep(0.05 * attempt)
        # Re-mute first so restoring a high prior level cannot produce a burst.
        if muted:
            _set(ep, 14, True)
        _set(ep, 7, level)
        _set(ep, 14, muted)
        try:
            v, m = _levels(ep)
            info.update(final_volume=round(v*100, 2), final_muted=m)
            if abs(v-level) < 0.001 and m == muted:
                info["restored"] = True
                break
        except Exception:
            continue


@contextlib.contextmanager
def _volume_override(index, percent, info):
    """Never change a control without a complete, restorable snapshot."""
    ole32 = ctypes.WinDLL("ole32")
    hr = ole32.CoInitializeEx(None, _COINIT_APARTMENTTHREADED)
    ep, original, ready = None, None, False
    try:
        try:
            ep = _open_endpoint_volume(index)
            if ep:
                original = _levels(ep)
                level, muted = original
                info.update(original_volume=round(level*100, 2), original_muted=muted)
                if _set(ep, 7, percent/100):
                    if muted:
                        _set(ep, 14, False)
                    v, m = _levels(ep)
                    info.update(play_volume=round(v*100, 2), play_muted=m)
                    ready = not m and v > 0 and abs(v-percent/100) <= 0.025
            if not ready:
                info["volume_error"] = "endpoint_not_ready"
        except Exception as exc:
            info["volume_error"] = type(exc).__name__
        yield ready
    finally:
        try:
            if original is not None:
                _restore(ep, original, info)
        finally:
            _release(ep)
            if hr in (0, 1):
                ole32.CoUninitialize()


def _tone_path(volume: int) -> Path:
    return TONE_PATH.with_name("alarm-tone-%d.wav" % max(5, min(90, int(volume))))


def _ensure_tone(volume: int = 30, path: Path | None = None) -> Path:
    """生成 880Hz、250ms 响 + 150ms 停的循环 WAV；用于 waveOut 不可用时的默认设备回退。"""
    p = path or _tone_path(volume)
    try:
        if p.exists() and p.stat().st_size > 1000:
            return p
    except OSError:
        pass
    rate = SAMPLE_RATE
    freq = 880
    on_ms, off_ms = 250, 150
    amp = max(0.05, min(0.90, float(volume) / 100.0))
    n_on = int(rate * on_ms / 1000)
    n_off = int(rate * off_ms / 1000)
    frames = bytearray()
    for i in range(n_on):
        v = int(32767 * amp * math.sin(2 * math.pi * freq * i / rate))
        frames += struct.pack("<h", v)
    frames += b"\x00\x00" * n_off
    p.parent.mkdir(parents=True, exist_ok=True)
    with wave.open(str(p), "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(rate)
        w.writeframes(bytes(frames))
    return p


def _pcm_frames(seconds: float, volume: int) -> bytes:
    """生成整段 PCM（不是循环文件）：8kHz / 16-bit / 单声道。"""
    rate = SAMPLE_RATE
    on_ms, off_ms = 250, 150
    amp = max(0.05, min(0.90, float(volume) / 100.0))
    n_on = int(rate * on_ms / 1000)
    n_off = int(rate * off_ms / 1000)
    cycle = bytearray()
    for i in range(n_on):
        cycle += struct.pack("<h", int(32767 * amp * math.sin(2 * math.pi * 880 * i / rate)))
    cycle += b"\x00\x00" * n_off
    total = int(rate * max(0.1, float(seconds)))
    out = bytearray()
    while len(out) < total * BLOCK_ALIGN:
        out += cycle
    return bytes(out[:total * BLOCK_ALIGN])


def _play_pcm(device_id: int, frames: bytes) -> bool:
    """把 PCM 写到指定 waveOut 设备；阻塞到播放完成。"""
    h = ctypes.c_void_p()
    wf = WAVEFORMATEX(WAVE_FORMAT_PCM, 1, SAMPLE_RATE,
                      SAMPLE_RATE * BLOCK_ALIGN, BLOCK_ALIGN, 16, 0)
    rc = _winmm.waveOutOpen(ctypes.byref(h), int(device_id), ctypes.byref(wf),
                            None, None, 0)
    if rc != 0:
        return False
    hdr = WAVEHDR()
    buf = ctypes.create_string_buffer(frames, len(frames))
    hdr.lpData = ctypes.cast(buf, ctypes.c_void_p)
    hdr.dwBufferLength = len(frames)
    prepared = False
    try:
        if _winmm.waveOutPrepareHeader(h, ctypes.byref(hdr), ctypes.sizeof(hdr)) != 0:
            return False
        prepared = True
        if _winmm.waveOutWrite(h, ctypes.byref(hdr), ctypes.sizeof(hdr)) != 0:
            return False
        # 以缓冲区时长为准释放锁；WHDR_DONE 仅作提前结束信号（部分驱动不置位）。
        deadline = time.monotonic() + len(frames) / float(SAMPLE_RATE * BLOCK_ALIGN) + 2
        while time.monotonic() < deadline:
            if hdr.dwFlags & WHDR_DONE:
                return True
            time.sleep(0.02)
        return False
    finally:
        try:
            _winmm.waveOutReset(h)
        except Exception:
            pass
        if prepared:
            try:
                _winmm.waveOutUnprepareHeader(h, ctypes.byref(hdr), ctypes.sizeof(hdr))
            except Exception:
                pass
        try:
            _winmm.waveOutClose(h)
        except Exception:
            pass


def _play_default(seconds: float, volume: int) -> bool:
    path = _ensure_tone(volume)
    winsound.PlaySound(str(path), winsound.SND_FILENAME | winsound.SND_ASYNC |
                       winsound.SND_LOOP | winsound.SND_NODEFAULT)
    try:
        time.sleep(seconds)
    finally:
        winsound.PlaySound(None, 0)
    return True


def _emit(report, kind, info):
    if report:
        try:
            report(kind, dict(info))
        except Exception:
            pass  # Diagnostic I/O must never prevent restoration or locking.


@contextlib.contextmanager
def _exclusive():
    """Serialize test and alarm processes in this Windows session."""
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    create = kernel.CreateMutexW
    create.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
    create.restype = wintypes.HANDLE
    handle = create(None, False, r"Local\SentinelAlarmPlayback")
    if not handle:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        kernel.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        acquired = kernel.WaitForSingleObject(handle, 0) in (0, 0x80)
        try:
            yield acquired
        finally:
            if acquired:
                kernel.ReleaseMutex(ctypes.c_void_p(handle))
    finally:
        kernel.CloseHandle(ctypes.c_void_p(handle))


def _play(config, report):
    secs = max(1., min(30., float(config.get("alarm_beep_seconds", 5) or 5)))
    vol = _norm_volume(config.get("alarm_beep_volume", 30))
    devs = list_devices()
    chosen = resolve_device_name(str(config.get("alarm_beep_device") or ""), devs)
    idx = _index_for(chosen, devs)
    attempts = []
    for index in ([idx, None] if idx is not None else [None]):
        info = dict(device=chosen if index is not None else "Windows 默认设备",
                    method="waveOut" if index is not None else "PlaySound",
                    volume=vol, seconds=secs, played=False)
        attempts.append(info)
        try:
            with _volume_override(index, vol, info) as ready:
                _emit(report, "beep_start", info)
                strength = 100 if ready else vol
                if index is not None:
                    info["played"] = _play_pcm(index, _pcm_frames(secs, strength))
                else:
                    info["played"] = _play_default(secs, strength)
        except Exception as exc:
            info["error"] = type(exc).__name__
        if info.get("restored") is False or info["played"]:
            break
    ok = bool(info["played"] and info.get("restored") and not info.get("volume_error"))
    return dict(ok=ok, attempts=attempts, **info)


def alarm(config: dict[str, Any] | None = None, report=None) -> str:
    """Async. 'started' only means scheduled. Report completion after restoration."""
    cfg = config or {}
    if os.environ.get("SENTINEL_DRY_RUN") == "1":
        return "dry_run"
    if cfg.get("alarm_beep_enabled") is not True:
        return "disabled"
    if not _LOCK.acquire(blocking=False):
        return "busy"

    def _run() -> None:
        try:
            with _exclusive() as acquired:
                result = _play(cfg, report) if acquired else dict(ok=False, error="busy")
        except Exception as exc:
            result = dict(ok=False, error=type(exc).__name__)
        finally:
            _LOCK.release()
        _emit(report, "beep_done" if result["ok"] else "beep_error", result)

    try:
        # A fast owner unlock must not kill the worker mid-override.
        threading.Thread(target=_run, name="sentinel-alarm", daemon=False).start()
        return "started"
    except Exception:
        _LOCK.release()
        return "error"
