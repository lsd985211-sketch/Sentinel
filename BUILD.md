# 构建说明

安装包由三部分组成：相机组件（MSIX）、PyInstaller 打包的程序目录、Inno Setup 生成的安装程序。仓库里的 `version.json` 决定版本号，三处构建共用它。

## 环境

- Windows 10 / 11 x64。
- Python 3.12（`version.json` 里的 `python` 字段会校验主次版本）。
- Inno Setup 7（或 6，脚本会自动查找，可用 `INNO_SETUP_ISCC` 指定 `ISCC.exe`）。
- .NET Framework 4 的 `csc.exe`，用来编译黑屏遮挡和计划任务入口。
- Windows SDK 10 的 `makeappx.exe`、`signtool.exe`，只在重建相机组件时才需要；`sentinel_cam\build-msix.ps1` 里写的是 10.0.26100.0，SDK 版本不同就改这两行路径。

安装构建依赖：

```powershell
python -m venv "$env:LOCALAPPDATA\SentinelBuild\venv"
& "$env:LOCALAPPDATA\SentinelBuild\venv\Scripts\python.exe" -m pip install -r build\requirements-build.txt
```

`build-engine.ps1` 默认从 `%LOCALAPPDATA%\SentinelBuild\venv` 找解释器，也可以用 `SENTINEL_BUILD_PYTHON` 指定。

## 构建顺序

相机组件（仓库里已带可用的 `SentinelCam.msix`，只有改了 `sentinel_cam\src\Program.cs` 才需要重建）：

```powershell
.\sentinel_cam\build-msix.ps1
```

它会编译、打包、用当前用户的 `CN=SentinelCam` 自签证书签名，并注册到本机。相机权限本身不在这里授予，由用户在 Windows 设置里决定。

程序目录：

```powershell
.\build\build-engine.ps1
```

产物在 `build\dist\Sentinel`，同时写出 `build\build-receipt.json`（各 exe 的 SHA-256 和签名状态）。这一步会把 `使用说明.md`（安装后名为 `README.md`）、`LICENSE`、`notices`、`sentinel_config.json`、`version.json` 和三个 PowerShell 脚本复制到程序目录，缺少任何一个都会直接报错。

安装包：

```powershell
.\build\build-installer.ps1
```

产物是 `build\dist\Sentinel-Setup-<版本>.exe`，校验信息写在 `build\installer-receipt.json`。安装包未签名，Windows 会提示未知发布者，发布时请把 SHA-256 一并给出。

三个脚本都用 ASCII 注释，因为 Windows PowerShell 5.1 会把无 BOM 的 UTF-8 当作 ANSI 读取。

## 测试

测试全程隔离：不锁屏、不发信、不动计划任务，路径指向临时目录。

```powershell
$env:SENTINEL_HOME = "$env:TEMP\sentinel-test-home"
$env:SENTINEL_PROGRAMDATA = "$env:TEMP\sentinel-test-programdata"
$env:SENTINEL_DRY_RUN = "1"
$env:SENTINEL_NO_RESPONDER = "1"
& "$env:LOCALAPPDATA\SentinelBuild\venv\Scripts\python.exe" -B -X utf8 -m pytest -p no:cacheprovider tests -q
```

控制台测试需要一个可用的桌面会话（Tk 窗口），在无桌面的会话里会失败。1.2.9 在 Python 3.12 下通过了 621 项测试和 54 个子测试。

## 目录

- `sentinel_core.py`：判定与报警主循环。
- `sentinel_resume.py` 用于核对唤醒前后的存储设备身份和登录采集器恢复时间。
- `sentinel_console.py`：控制台界面。
- `sentinel_ack.py`、`sentinel_mail.py`：邮件应答与收发。
- `sentinel_system_guard.py`、`sentinel_watchdog.py`：登录前守护与看门狗。
- `sentinel_camsetup.py`、`sentinel_privacy.py`：可选相机组件的注册与同意。
- `build\Sentinel.iss`：安装程序的来源，安装选项、数据和任务注册都在这里。
- `tests\`：回归测试。

## 许可

AGPL-3.0-or-later。分发修改版时按同一许可提供对应源码。
