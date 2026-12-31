#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""打包态子进程分发入口（SentinelTask.exe）。

用法：``SentinelTask.exe <core|watchdog|guard|responder> [args...]``

windowed 子系统：任何子命令都不会分配控制台窗口（计划任务每分钟运行不会闪黑框）。
只用惰性导入，SYSTEM 的 guard 路径不会加载 tkinter。
"""
from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

KINDS = {
    "core": "sentinel_core",
    "watchdog": "sentinel_watchdog",
    "guard": "sentinel_system_guard",
    "responder": "sentinel_responder",
}


def main(argv: list[str] | None = None) -> int:
    argv = list(argv if argv is not None else sys.argv[1:])
    if not argv or argv[0] in ("-h", "--help", "help"):
        if sys.stderr:
            sys.stderr.write("usage: SentinelTask.exe <core|watchdog|guard|responder> [args...]\n")
        return 2
    kind, rest = argv[0], argv[1:]
    mod_name = KINDS.get(kind)
    if not mod_name:
        if sys.stderr:
            sys.stderr.write("unknown task: %s\n" % kind)
        return 2
    try:
        mod = __import__(mod_name)
        return int(mod.main(rest) or 0)
    except SystemExit:
        raise
    except Exception:
        # windowed 子系统（尤其 SYSTEM 会话）没有可见控制台，异常必须落盘，
        # 否则表现成"任务每分钟跑一次但什么都没发生"。
        try:
            import sentinel_logging as logmod
            logmod.get_logger("app").exception("task %s crashed", kind)
        except Exception:
            pass
        return 1


if __name__ == "__main__":
    sys.exit(main())
