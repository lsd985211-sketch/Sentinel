#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""哨兵路径解析：数据根 / 资源根 / 特权数据根。

唯一职责是把“东西放哪”集中到一处，避免各模块各拼一份路径后彼此漂移。

数据根优先级：
1. 环境变量 ``SENTINEL_HOME``（测试、便携运行、排障时显式指定）
2. 打包态（``sys.frozen``）→ ``%LOCALAPPDATA%\\Sentinel``
3. 开发态 → 脚本所在目录（保持现状，不破坏当前使用）

资源根（随包只读文件，如 alarm-tone-*.wav、sentinel_cam\\）：
- 打包态 → PyInstaller 解包目录（onedir 的 ``_internal``）
- 开发态 → 脚本所在目录

特权数据根：``SENTINEL_PROGRAMDATA`` 或 ``C:\\ProgramData\\Sentinel``（SYSTEM 采集器/守卫写）。
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

APP_NAME = "Sentinel"
HOME_ENV = "SENTINEL_HOME"
PROGRAMDATA_ENV = "SENTINEL_PROGRAMDATA"


def script_dir() -> Path:
    """源码目录（开发态的资源根与数据根）。"""
    return Path(__file__).resolve().parent


def is_frozen() -> bool:
    return bool(getattr(sys, "frozen", False))


def local_appdata() -> Path:
    base = os.environ.get("LOCALAPPDATA")
    return Path(base) if base else (Path.home() / "AppData" / "Local")


def data_root() -> Path:
    """可变数据根：state.json / whitelist.json / sentinel_mail*.json / evidence\\。"""
    override = (os.environ.get(HOME_ENV) or "").strip()
    if override:
        return Path(override).expanduser()
    if is_frozen():
        return local_appdata() / APP_NAME
    return script_dir()


def app_root() -> Path:
    """只读资源根：随包分发的默认配置、音频、相机包。"""
    if is_frozen():
        return Path(getattr(sys, "_MEIPASS", Path(sys.executable).resolve().parent))
    return script_dir()


def exe_dir() -> Path:
    """可执行文件所在目录（打包态用于查找同级 exe；开发态等于源码目录）。"""
    if is_frozen():
        return Path(sys.executable).resolve().parent
    return script_dir()


def programdata_root() -> Path:
    override = (os.environ.get(PROGRAMDATA_ENV) or "").strip()
    if override:
        return Path(override).expanduser()
    return Path(r"C:\ProgramData") / APP_NAME


def logs_dir() -> Path:
    return data_root() / "logs"


def evidence_dir() -> Path:
    return data_root() / "evidence"


def asset(name: str) -> Path:
    """资源文件：先找数据根（允许现场覆盖），再找随包资源根。"""
    override = data_root() / name
    if override.exists():
        return override
    return app_root() / name


def shipped_script(name: str) -> Path:
    """随包脚本（.ps1）：打包态优先 exe 同级，其次 _internal。"""
    beside_exe = exe_dir() / name
    if beside_exe.exists():
        return beside_exe
    return app_root() / name


def ensure_dirs() -> None:
    for d in (data_root(), evidence_dir(), logs_dir()):
        try:
            d.mkdir(parents=True, exist_ok=True)
        except OSError:
            pass


if __name__ == "__main__":
    import json

    sys.stdout.write(json.dumps({
        "frozen": is_frozen(),
        "data_root": str(data_root()),
        "app_root": str(app_root()),
        "exe_dir": str(exe_dir()),
        "programdata_root": str(programdata_root()),
        "logs_dir": str(logs_dir()),
        "evidence_dir": str(evidence_dir()),
    }, ensure_ascii=False, indent=2) + "\n")
