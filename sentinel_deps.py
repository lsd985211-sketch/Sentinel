#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""查找供诊断使用的外部 Python。打包版自带运行环境。"""
from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path
from typing import Any

import sentinel_paths as paths

PYTHON_ENV = "SENTINEL_PYTHON"


def _config_value(key: str) -> str:
    try:
        import sentinel_common as sc
        raw = sc.read_json(sc.CONFIG_PATH, default={}) or {}
        if isinstance(raw, dict):
            return str(raw.get(key) or "").strip()
    except Exception:
        pass
    return ""


def python_runtime(config: dict[str, Any] | None = None) -> Path:
    """外部 Python 运行时（供探针/诊断报告使用；应用自身不再依赖系统 Python）。"""
    candidates: list[Path] = []
    env = (os.environ.get(PYTHON_ENV) or "").strip()
    if env:
        candidates.append(Path(env))
    cfg_val = str((config or {}).get("python_runtime") or "").strip()
    if cfg_val:
        candidates.append(Path(cfg_val))
    cfg_val = _config_value("python_runtime")
    if cfg_val:
        candidates.append(Path(cfg_val))
    found = shutil.which("python")
    if found:
        candidates.append(Path(found))
    if sys.executable:
        candidates.append(Path(sys.executable))
    for cand in candidates:
        try:
            if cand.is_file():
                return cand
        except OSError:
            continue
    return candidates[0] if candidates else Path("python")
