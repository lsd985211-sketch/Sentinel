#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""统一日志：UTF-8、按大小轮转、统一脱敏。

日志文件（都在数据根 logs\\ 下，打包后 = %LOCALAPPDATA%\\Sentinel\\logs）：
  app.log       控制台 / CLI 操作        5 × 2 MB
  core.log      核心循环                 5 × 2 MB
  watchdog.log  看门狗巡检               2 × 1 MB

写入前统一过 ``redact()``：口令、授权码、reply_code 绝不落盘。
"""
from __future__ import annotations

import logging
import re
from logging.handlers import RotatingFileHandler
from pathlib import Path

LOGS_DIR = None  # 延迟到调用时取 sentinel_common，避免导入期写入

_ROTATION = {
    "app": ("app.log", 2 * 1024 * 1024, 5),
    "core": ("core.log", 2 * 1024 * 1024, 5),
    "watchdog": ("watchdog.log", 1 * 1024 * 1024, 2),
}

_SENSITIVE_KEYS = (
    "password", "passwd", "pwd", "auth_code", "authorization_code",
    "authorization", "reply_code", "secret", "token", "授权码", "口令",
)
_KEY_RE = re.compile(
    r'(?i)("?(?:%s)"?\s*[:=]\s*)("?)([^\s",;}\]]+)' % "|".join(_SENSITIVE_KEYS)
)

_configured: dict[str, logging.Logger] = {}


def redact(text: str) -> str:
    """掩码敏感值；保留键名，便于排障时知道是哪类字段。"""
    if not text:
        return ""
    return _KEY_RE.sub(lambda m: "%s%s***" % (m.group(1), m.group(2)), str(text))


class _RedactFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        try:
            record.msg = redact(record.getMessage())
            record.args = ()
        except Exception:
            pass
        return True


def get_logger(name: str) -> logging.Logger:
    """按用途取 logger（app / core / watchdog）；未知名称归到 app.log。"""
    if name in _configured:
        return _configured[name]
    import sentinel_common as sc

    fname, max_bytes, backups = _ROTATION.get(name, _ROTATION["app"])
    logger = logging.getLogger("sentinel.%s" % name)
    logger.setLevel(logging.INFO)
    logger.propagate = False
    if not logger.handlers:
        try:
            logs_dir = Path(sc.LOGS_DIR)
            logs_dir.mkdir(parents=True, exist_ok=True)
            handler = RotatingFileHandler(
                logs_dir / fname, maxBytes=max_bytes, backupCount=backups,
                encoding="utf-8", delay=True)
            handler.setFormatter(logging.Formatter(
                "%(asctime)s %(levelname)s %(message)s", "%Y-%m-%d %H:%M:%S"))
            handler.addFilter(_RedactFilter())
            logger.addHandler(handler)
        except OSError:
            logger.addHandler(logging.NullHandler())
    _configured[name] = logger
    return logger


def reset() -> None:
    """测试/迁移用：关闭并清空已配置的 handler。"""
    for logger in _configured.values():
        for h in list(logger.handlers):
            try:
                h.close()
            except Exception:
                pass
            logger.removeHandler(h)
    _configured.clear()
