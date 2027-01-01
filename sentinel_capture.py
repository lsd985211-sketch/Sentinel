#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""哨兵现场取证：屏幕截图 + MSIX 打包相机抓拍。

设计约束：
  * **失败绝不抛异常**、绝不阻塞判定；调用方按"有就附上、没有就跳过"处理。
  * 屏幕截图在 **锁屏之前** 同步完成（锁屏后只剩安全桌面），耗时 ~40-110ms。
  * 相机抓拍走 **MSIX 打包应用**（SentinelCam，声明 webcam 能力）：
      - Windows 只给这个包单独授权；未打包桌面应用保持 Deny；
      - 哨兵在 **锁屏之前** 写入一次性请求并启动它，锁屏后由告警线程收集结果；
      - 锁屏后 Explorer 可能无法再激活打包应用，所以启动必须前置。
  * 图片只存本地 evidence/<session>/captures/ 并随告警邮件发给白名单收件人。
"""
from __future__ import annotations

import json
import os
import secrets
import shutil
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import sentinel_common as sc  # noqa: E402
import sentinel_paths as paths  # noqa: E402

CAM_PKG_DIR = paths.app_root() / "camera"


def _resolve_cam_pkg_dir() -> Path:
    """相机包目录：打包态 _internal\\camera / exe\\camera，开发态 sentinel_cam。"""
    for cand in (paths.app_root() / "camera", paths.exe_dir() / "camera",
                 paths.script_dir() / "sentinel_cam"):
        if (cand / "SentinelCam.msix").is_file():
            return cand
    return CAM_PKG_DIR


CAM_PKG_DIR = _resolve_cam_pkg_dir()
PFN_PATH = CAM_PKG_DIR / "pfn.txt"
CREATE_NO_WINDOW = 0x08000000


def captures_dir(session: str) -> Path:
    d = sc.session_dir(session) / "captures"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _stamp() -> str:
    return time.strftime("%Y%m%d-%H%M%S") + "-%03d" % (int(time.time() * 1000) % 1000)


def _local_base() -> Path:
    base = os.environ.get("LOCALAPPDATA")
    return Path(base) if base else (Path.home() / "AppData" / "Local")


def _request_path() -> Path:
    return _local_base() / "Sentinel" / "cam-request.json"


def _pfn() -> str:
    try:
        return PFN_PATH.read_text(encoding="ascii").strip()
    except Exception:
        return ""


def _local_state(pfn: str) -> Path | None:
    d = _local_base() / "Packages" / pfn / "LocalState"
    return d if d.is_dir() else None


def _cleanup_state(state: Path, days: int = 3) -> None:
    cutoff = time.time() - days * 86400
    for p in state.glob("capture-*.*"):
        try:
            if p.stat().st_mtime < cutoff:
                p.unlink()
        except OSError:
            pass


# ------------------------------------------------------------------ 屏幕
def capture_screen(session: str, max_width: int = 1600, quality: int = 75) -> dict:
    """主屏截图；Pillow 已在哨兵运行时中可用。"""
    if os.environ.get("SENTINEL_DRY_RUN") == "1":
        return {"ok": False, "reason": "dry_run"}
    try:
        from PIL import ImageGrab
        t0 = time.time()
        im = ImageGrab.grab()
        w, h = im.size
        if max_width and w > max_width:
            im = im.resize((int(max_width), int(h * max_width / w)))
        p = captures_dir(session) / (_stamp() + "-screen.jpg")
        im.save(p, "JPEG", quality=int(quality))
        return {"ok": True, "path": str(p), "bytes": p.stat().st_size,
                "ms": int((time.time() - t0) * 1000)}
    except Exception as exc:
        return {"ok": False, "reason": "%s: %s" % (type(exc).__name__, exc)}


# ------------------------------------------------------------------ 相机（MSIX）
def start_webcam(timeout: int = 8, width: int = 0, height: int = 0) -> dict:
    """写入一次性请求并启动打包抓拍器；立即返回上下文，不等待照片。

    必须在 LockWorkStation **之前** 调用：锁屏后 Explorer 可能无法再激活打包应用。
    width/height = 0 表示让抓拍器选该设备支持的最高分辨率。
    """
    if os.environ.get("SENTINEL_DRY_RUN") == "1":
        return {"ok": False, "reason": "dry_run"}
    pfn = _pfn()
    if not pfn:
        return {"ok": False, "reason": "package_not_installed"}
    state = _local_state(pfn)
    if state is None:
        return {"ok": False, "reason": "package_state_missing"}
    _cleanup_state(state)
    req = _request_path()
    try:
        req.parent.mkdir(parents=True, exist_ok=True)
        sc.write_json_atomic(req, {"nonce": secrets.token_hex(16),
                                   "exp": int(time.time()) + max(15, int(timeout)),
                                   "width": max(0, int(width)),
                                   "height": max(0, int(height))})
    except Exception as exc:
        return {"ok": False, "reason": "request_write_failed: %s: %s"
                                        % (type(exc).__name__, exc)}
    t0 = time.time()
    try:
        subprocess.Popen(
            ["explorer.exe", "shell:AppsFolder\\%s!SentinelCam" % pfn],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            creationflags=CREATE_NO_WINDOW)
    except Exception as exc:
        return {"ok": False, "reason": "launch_failed: %s: %s"
                                        % (type(exc).__name__, exc)}
    return {"ok": True, "pfn": pfn, "state": str(state), "request": str(req),
            "started_at": t0, "timeout": max(2, int(timeout)), "windowed": True}


def _camera_failure(path):
    # SentinelCam 1.0.2.0 writes Media Foundation errors containing literal
    # CR/LF. Read *only* an explicit failure leniently; never infer success.
    try:
        result = json.loads(path.read_text(encoding="utf-8-sig"), strict=False)
    except (OSError, ValueError):
        return None
    if not isinstance(result, dict) or result.get("ok") is not False:
        return None
    message = str(result.get("error", "")).lower()
    if "媒体源无法从停止状态变为暂停状态" in message or (
            "media source" in message and "stopped" in message and "paused" in message):
        return "camera_stream_failed"
    if message == "timeout":
        return "timeout"
    return "capture_failed"


def collect_webcam(session: str, ctx: dict, max_width: int = 1600,
                   quality: int = 75) -> dict:
    """轮询打包抓拍器的输出，复制到证据目录；失败静默返回 ok=False。"""
    if os.environ.get("SENTINEL_DRY_RUN") == "1":
        return {"ok": False, "reason": "dry_run"}
    if not ctx or not ctx.get("ok"):
        return {"ok": False, "reason": (ctx or {}).get("reason") or "not_started"}
    state = Path(ctx.get("state") or "")
    if not state.is_dir():
        return {"ok": False, "reason": "package_state_missing"}
    t0 = float(ctx.get("started_at") or time.time())
    deadline = t0 + int(ctx.get("timeout") or 8)
    found: Path | None = None
    # The helper also writes a result when no JPEG was produced. Treat only a
    # timestamped failure from this request window as terminal.
    from datetime import datetime
    def in_window(stem, modified):
        try:
            started = datetime.strptime(stem, "capture-%Y%m%d-%H%M%S-%f").timestamp()
        except (ValueError, OSError, OverflowError):
            started = modified
        return t0 - .002 <= started <= deadline and modified <= deadline + .25
    # Inspect once even after the deadline: a restarted delivery worker may be
    # collecting an already completed photo rather than waiting for a new one.
    while True:
        for p in sorted(state.glob("capture-*.jpg*"),reverse=True):
            if p.name.endswith(".jpg.json") and ctx.get("windowed"):
                try:
                    modified = p.stat().st_mtime
                    if modified >= t0 and in_window(p.name[:-9], modified):
                        reason = _camera_failure(p)
                        if reason:
                            return {"ok": False, "reason": reason}
                except OSError:
                    pass
                continue
            if p.suffix.lower() != ".jpg":
                continue
            try:
                stat = p.stat()
                if stat.st_size < 4 or stat.st_mtime < t0 - 1.0:
                    continue
                if ctx.get("windowed"):
                    # The helper names the output at launch, before copying the JPEG.
                    # A late write from an earlier request must not count as a new photo.
                    if not in_window(p.stem,stat.st_mtime):
                        continue
                with p.open("rb") as image:
                    image.seek(-2,2)
                    if image.read(2) != b"\xff\xd9":
                        continue
                found = p
                break
            except OSError:
                continue
        if found or time.time() >= deadline:
            break
        elapsed = time.time()-t0
        interval = .04 if .65 <= elapsed <= 4 else .15
        time.sleep(max(0,min(interval,deadline-time.time())))
    if not found:
        return {"ok": False, "reason": "timeout"}
    meta = sc.read_json(Path(str(found) + ".json"), default={}) or {}
    if meta.get("ok") is False:
        return {"ok": False, "reason": meta.get("error") or "capture_failed"}
    dest = captures_dir(session) / (_stamp() + "-webcam.jpg")
    try:
        from PIL import Image
        with Image.open(found) as im:
            if im.format != "JPEG":
                return {"ok": False, "reason": "copy_failed"}
            im.load()
            w, h = im.size
            if max_width and w > max_width:
                with im.resize((int(max_width), int(h * max_width / w))) as resized:
                    with resized.convert("RGB") as rgb:
                        rgb.save(dest, "JPEG", quality=int(quality))
            else:
                # 不缩放时直接复制原始 JPEG，避免二次压缩损失细节。
                shutil.copyfile(found, dest)
    except Exception as exc:
        return {"ok": False, "reason": "copy_failed: %s" % type(exc).__name__}
    return {"ok": True, "path": str(dest), "bytes": dest.stat().st_size,
            "ms": int((time.time() - t0) * 1000), "source": "msix"}


def capture_webcam(session: str, index: int = 0, timeout: int = 8,
                   max_width: int = 1600, quality: int = 75,
                   width: int = 0, height: int = 0) -> dict:
    """兼容旧调用：启动 + 收集（直接调用时使用；告警链路用 start/collect 分离）。"""
    ctx = start_webcam(timeout=timeout, width=width, height=height)
    if not ctx.get("ok"):
        return ctx
    return collect_webcam(session, ctx, max_width=max_width, quality=quality)


if __name__ == "__main__":
    import json
    sid = sys.argv[1] if len(sys.argv) > 1 else "manual"
    print(json.dumps({"screen": capture_screen(sid),
                      "webcam": capture_webcam(sid)}, ensure_ascii=False, indent=2))
