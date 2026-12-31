#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""子进程启动命令解析：开发态用 python + 脚本，打包态用同级 exe + 子命令。

集中一处，避免每个模块各写一份 ``sys.executable + 脚本名``。
打包结构（PyInstaller onedir）::

    Sentinel.exe          CLI（console 子系统）
    SentinelConsole.exe   Tk 控制台（windowed）
    SentinelTask.exe      core / watchdog / guard / responder 分发（windowed）
"""
from __future__ import annotations

import sys

import sentinel_paths as paths

KIND_SCRIPT = {
    "cli": "sentinel_cli.py",
    "console": "sentinel_console.py",
    "core": "sentinel_core.py",
    "watchdog": "sentinel_watchdog.py",
    "guard": "sentinel_system_guard.py",
    "responder": "sentinel_responder.py",
}

KIND_EXE = {
    "cli": "Sentinel.exe",
    "console": "SentinelConsole.exe",
    "core": "SentinelTask.exe",
    "watchdog": "SentinelTask.exe",
    "guard": "SentinelTask.exe",
    "responder": "SentinelTask.exe",
}

# 需要以子命令形式分发的入口（SentinelTask.exe <kind>）
DISPATCH_KINDS = ("core", "watchdog", "guard", "responder")


def command(kind: str, *args: str) -> list[str]:
    """返回可直接交给 subprocess 的 argv（不含 shell）。"""
    if kind not in KIND_SCRIPT:
        raise ValueError("unknown sentinel entry: %s" % kind)
    if paths.is_frozen():
        exe = paths.exe_dir() / KIND_EXE[kind]
        if kind in DISPATCH_KINDS:
            return [str(exe), kind, *args]
        return [str(exe), *args]
    return [sys.executable, str(paths.script_dir() / KIND_SCRIPT[kind]), *args]
