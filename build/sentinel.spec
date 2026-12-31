# -*- mode: python ; coding: utf-8 -*-
"""Three entry points sharing one Python runtime."""
from pathlib import Path
import json
from PyInstaller.utils.win32 import versioninfo as vi

BUILD_DIR = Path(SPECPATH).resolve()
PROJ = BUILD_DIR.parent

APP_ICON = str(PROJ / "icons" / "sentinel.ico")
VERSION = json.loads((PROJ / "version.json").read_text(encoding="utf-8-sig"))["version"]


def version_resource(name):
    numeric = tuple(map(int, VERSION.split("."))) + (0,)
    description = {"SentinelConsole": "哨兵控制台", "SentinelTask": "哨兵后台任务",
                   "Sentinel": "哨兵命令行"}[name]
    fields = {"ProductName": "哨兵控制台", "FileDescription": description,
              "FileVersion": VERSION + ".0", "ProductVersion": VERSION,
              "OriginalFilename": name + ".exe", "InternalName": name}
    table = vi.StringTable("080404B0", [vi.StringStruct(k, v) for k, v in fields.items()])
    return vi.VSVersionInfo(
        ffi=vi.FixedFileInfo(filevers=numeric, prodvers=numeric, mask=0x3f,
                             flags=0, OS=0x40004, fileType=1, subtype=0, date=(0, 0)),
        kids=[vi.StringFileInfo([table]), vi.VarFileInfo([vi.VarStruct("Translation", [2052, 1200])])],
    )


DATAS = [
    (APP_ICON, "icons"),
    (str(PROJ / "alarm-tone-30.wav"), "."),
    (str(PROJ / "version.json"), "."),
]

HIDDEN = [
    "PIL", "PIL.Image", "PIL.ImageGrab", "PIL.ImageTk",
    "tkinter", "tkinter.ttk", "tkinter.scrolledtext",
    "tkinter.simpledialog", "tkinter.messagebox",
    "winsound", "zoneinfo", "ctypes.wintypes",
    # sentinel_task / sentinel_core 用 __import__ 动态加载，静态分析看不到
    "sentinel_ack", "sentinel_beep", "sentinel_camsetup", "sentinel_capture",
    "sentinel_common", "sentinel_blackout",
    "sentinel_console", "sentinel_core", "sentinel_deps", "sentinel_launch",
    "sentinel_lock", "sentinel_logging", "sentinel_mail", "sentinel_notify",
    "sentinel_paths", "sentinel_probe", "sentinel_responder",
    "sentinel_system_guard", "sentinel_task", "sentinel_watchdog",
]

EXCLUDES = [
    "numpy", "pandas", "matplotlib", "scipy",
    "PyQt5", "PyQt6", "PySide2", "PySide6",
    "IPython", "pytest", "setuptools", "pip",
]


def build(name, script, console, disable_traceback=False):
    a = Analysis(
        [str(PROJ / script)],
        pathex=[str(PROJ)],
        binaries=[],
        datas=list(DATAS),
        hiddenimports=HIDDEN,
        hookspath=[],
        hooksconfig={},
        runtime_hooks=[],
        excludes=EXCLUDES,
        noarchive=False,
    )
    pyz = PYZ(a.pure)
    exe = EXE(
        pyz, a.scripts,
        exclude_binaries=True,
        name=name,
        icon=APP_ICON,
        version=version_resource(name),
        debug=False,
        strip=False,
        upx=False,
        console=console,
        # SYSTEM/core tasks must never pop a traceback window (invisible session);
        # failures go through sentinel_task -> sentinel_logging instead.
        disable_windowed_traceback=disable_traceback,
    )
    return a, exe


a_cli, exe_cli = build("Sentinel", "sentinel_cli.py", True)
a_con, exe_con = build("SentinelConsole", "console_entry.py", False)
a_task, exe_task = build("SentinelTask", "sentinel_task.py", False, True)

# 三入口共用 PyInstaller 运行时与依赖目录（体积≈单入口，避免 3 倍膨胀）
MERGE(
    (a_cli, "Sentinel", "Sentinel"),
    (a_con, "SentinelConsole", "SentinelConsole"),
    (a_task, "SentinelTask", "SentinelTask"),
)

COLLECT(
    exe_cli, exe_con, exe_task,
    a_cli.binaries, a_cli.datas,
    strip=False,
    upx=False,
    name="Sentinel",
)
