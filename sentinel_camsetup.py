#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""按需注册相机组件。相机权限仅由用户在 Windows 设置中管理。"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import sentinel_paths as paths  # noqa: E402

CREATE_NO_WINDOW = 0x08000000
PKG_NAME = "SentinelCam"
MSIX_NAME = "SentinelCam.msix"
CER_NAME = "SentinelCam.cer"
WEB_CONSENT = (r"HKCU:\Software\Microsoft\Windows\CurrentVersion"
               r"\CapabilityAccessManager\ConsentStore\webcam")
MAX_OUTPUT = 2000

_PROBE = r"""
$base = '%(base)s'
$p = Get-AppxPackage -Name '%(name)s' -ErrorAction SilentlyContinue
$pfn = ''; $ver = ''; $full = ''; $st = ''
if ($p) {
  $pfn = $p.PackageFamilyName
  $ver = $p.Version.ToString()
  $full = $p.PackageFullName
  $st = [string]$p.Status
}
$consent = ''
if ($pfn) {
  $k = Join-Path $base $pfn
  $consent = [string](Get-ItemProperty -Path $k -Name Value -ErrorAction SilentlyContinue).Value
}
$global = [string](Get-ItemProperty -Path $base -Name Value -ErrorAction SilentlyContinue).Value
$thumb = '%(thumb)s'
$trusted = $false
if ($thumb) {
  $store = New-Object System.Security.Cryptography.X509Certificates.X509Store('TrustedPeople','CurrentUser')
  $store.Open('ReadOnly')
  $trusted = @($store.Certificates | Where-Object { $_.Thumbprint -eq $thumb }).Count -gt 0
  $store.Close()
}
$interactive = ''
try { $interactive = [string](Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue).UserName } catch {}
$r = [pscustomobject]@{
  installed = [bool]$p
  pfn = $pfn
  version = $ver
  full_name = $full
  status = $st
  consent = $consent
  global = $global
  cert_trusted = [bool]$trusted
  running_user = $env:USERNAME
  interactive_user = $interactive
}
"""

_IMPORT_CERT = r"""
$c = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2('%(cer)s')
$store = New-Object System.Security.Cryptography.X509Certificates.X509Store('TrustedPeople','CurrentUser')
$store.Open('ReadWrite')
$store.Add($c)
$store.Close()
$r = [pscustomobject]@{ thumbprint = $c.Thumbprint; subject = $c.Subject }
"""

_ADD_PACKAGE = r"""
$p = @{ Path = '%(msix)s' }
Add-AppxPackage @p %(extra)s -ErrorAction Stop
$pkg = Get-AppxPackage -Name '%(name)s' -ErrorAction Stop
$r = [pscustomobject]@{ pfn = $pkg.PackageFamilyName; version = $pkg.Version.ToString() }
"""

_UNINSTALL = r"""
$p = Get-AppxPackage -Name '%(name)s' -ErrorAction SilentlyContinue
$pfn = ''
if ($p) {
  $pfn = $p.PackageFamilyName
  Remove-AppxPackage -Package $p.PackageFullName -ErrorAction SilentlyContinue
}
$thumb = '%(thumb)s'
$certRemoved = $false
if ($thumb) {
  $store = New-Object System.Security.Cryptography.X509Certificates.X509Store('TrustedPeople','CurrentUser')
  $store.Open('ReadWrite')
  $hits = @($store.Certificates | Where-Object { $_.Thumbprint -eq $thumb })
  foreach ($c in $hits) { $store.Remove($c) }
  $store.Close()
  $certRemoved = $hits.Count -gt 0
}

$r = [pscustomobject]@{
  removed = [bool]$p
  pfn = $pfn
  cert_removed = [bool]$certRemoved
}
"""


# ------------------------------------------------------------------ 路径 / 文件
def camera_dirs() -> list[Path]:
    """所有随包相机目录（新版使用 exe\\camera，兼容旧版内置目录）。"""
    out: list[Path] = []
    for cand in (paths.app_root() / "camera", paths.exe_dir() / "camera",
                 paths.script_dir() / "sentinel_cam"):
        if cand in out:
            continue
        if (cand / MSIX_NAME).is_file():
            out.append(cand)
    return out


def camera_dir() -> Path:
    dirs = camera_dirs()
    return dirs[0] if dirs else (paths.app_root() / "camera")


def cert_thumbprint(cer: Path) -> str:
    """DER 证书的 SHA1 指纹 = 证书管理器里显示的 Thumbprint（PEM 也兼容）。"""
    try:
        raw = cer.read_bytes()
    except OSError:
        return ""
    if b"-----BEGIN CERTIFICATE-----" in raw:
        try:
            body = b"".join(line.strip() for line in raw.splitlines()
                            if b"-----" not in line)
            raw = base64.b64decode(body)
        except Exception:
            return ""
    return hashlib.sha1(raw).hexdigest().upper()


def msix_version(msix: Path) -> tuple[int, ...]:
    """从 msix（zip）内的 AppxManifest.xml 读 Identity Version。"""
    try:
        with zipfile.ZipFile(msix) as zf:
            xml = zf.read("AppxManifest.xml").decode("utf-8", "replace")
    except (OSError, KeyError, zipfile.BadZipFile):
        return ()
    m = re.search(r'<Identity\b[^>]*\bVersion="([0-9]+(?:\.[0-9]+)*)"', xml)
    if not m:
        return ()
    try:
        return tuple(int(x) for x in m.group(1).split("."))
    except ValueError:
        return ()


def _ver_tuple(text: Any) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", str(text or "")))


def _sync_pfn(pfn: str) -> bool:
    """把实际 PFN 写回所有 pfn.txt；PFN 变化（换签名/换包）时运行期才不会找不到包。"""
    changed = False
    for d in camera_dirs():
        p = d / "pfn.txt"
        try:
            cur = p.read_text(encoding="ascii").strip() if p.is_file() else ""
        except OSError:
            cur = ""
        if cur == pfn:
            continue
        try:
            p.write_text(pfn, encoding="ascii")
            changed = True
        except OSError:
            pass
    return changed


# ------------------------------------------------------------------ PowerShell
def _decode(proc: subprocess.CompletedProcess) -> str:
    raw = (proc.stdout or b"") + (proc.stderr or b"")
    for enc in ("utf-8", "gbk"):
        try:
            return raw.decode(enc).strip()[-MAX_OUTPUT:]
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", "replace").strip()[-MAX_OUTPUT:]


def _child_env() -> dict[str, str]:
    """隔离 PSModulePath。

    pwsh7 会把 PowerShell\\Modules 路径写进 PSModulePath；Windows PowerShell 5.1
    继承后会先加载 7.x 的 Microsoft.PowerShell.Security，报 TypeData 冲突并导致
    ``Cert:`` 驱动不可用。这里只保留 5.1 自己的模块目录。
    """
    env = os.environ.copy()
    root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    dirs = [
        root / "System32" / "WindowsPowerShell" / "v1.0" / "Modules",
        Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
        / "WindowsPowerShell" / "Modules",
    ]
    paths = [str(p) for p in dirs if p.is_dir()]
    if paths:
        env["PSModulePath"] = os.pathsep.join(paths)
    return env


def _ps_json(script: str, timeout: int = 120) -> dict[str, Any]:
    """执行 PowerShell，脚本用 $r 输出对象；结果经临时 UTF-8 文件回传，避免编码歧义。"""
    fd, tmp = tempfile.mkstemp(prefix="sentinel-ps-", suffix=".json")
    os.close(fd)
    tmp_path = Path(tmp)
    body = (script.rstrip() + "\n"
            "$json = $r | ConvertTo-Json -Depth 6 -Compress\n"
            "[IO.File]::WriteAllText('%s', $json, (New-Object Text.UTF8Encoding($false)))\n"
            % tmp.replace("'", "''"))
    try:
        encoded = base64.b64encode(body.encode("utf-16-le")).decode("ascii")
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
             "-EncodedCommand", encoded],
            capture_output=True, timeout=timeout, creationflags=CREATE_NO_WINDOW,
            env=_child_env())
        try:
            data = json.loads(tmp_path.read_text(encoding="utf-8"))
        except Exception:
            data = None
        if proc.returncode != 0 or data is None:
            return {"ok": False, "rc": proc.returncode, "error": _decode(proc),
                    "data": data}
        return {"ok": True, "rc": 0, "error": "", "data": data}
    except Exception as exc:
        return {"ok": False, "rc": -1,
                "error": "%s: %s" % (type(exc).__name__, exc), "data": None}
    finally:
        try:
            tmp_path.unlink()
        except OSError:
            pass


def _probe(thumb: str) -> dict[str, Any]:
    res = _ps_json(_PROBE % {"base": WEB_CONSENT, "name": PKG_NAME, "thumb": thumb})
    return res.get("data") if res.get("ok") and isinstance(res.get("data"), dict) else {}


def _import_cert(cer: Path) -> dict[str, Any]:
    return _ps_json(_IMPORT_CERT % {"cer": str(cer).replace("'", "''")})


def _add_package(msix: Path, force_update: bool) -> dict[str, Any]:
    return _ps_json(_ADD_PACKAGE % {
        "msix": str(msix).replace("'", "''"), "name": PKG_NAME,
        "extra": "-ForceUpdateFromAnyVersion" if force_update else ""})


def _appx_hint(text: str) -> str:
    pairs = (
        ("0x800B0109", "证书不受信任：把 SentinelCam.cer 导入“受信任人”后重试"),
        ("0x80073CFF", "系统禁止旁加载：开启“开发人员模式”或组策略允许受信任应用"),
        ("0x80073CF3", "包依赖或冲突：先卸载旧的 SentinelCam 再安装"),
        ("0x80073D02", "包文件被占用：关闭正在使用相机的程序后重试"),
        ("0x80073CFB", "已安装相同版本：加 --force 强制重装"),
    )
    for code, hint in pairs:
        if code.lower() in (text or "").lower():
            return hint
    return "查看安装日志 install.log 中的 Add-AppxPackage 错误"


def _user_mismatch(data: dict[str, Any]) -> bool:
    running = str(data.get("running_user") or "").rsplit("\\", 1)[-1].casefold()
    interactive = str(data.get("interactive_user") or "").rsplit("\\", 1)[-1].casefold()
    return bool(running and interactive and running != interactive)


# ------------------------------------------------------------------ 对外
def install(force: bool = False) -> dict[str, Any]:
    """安装/升级相机包，不更改系统相机权限；幂等，可重复调用。"""
    d = camera_dir()
    msix, cer = d / MSIX_NAME, d / CER_NAME
    if not msix.is_file() or not cer.is_file():
        return {"ok": False, "error": "camera_payload_missing", "payload_dir": str(d),
                "hint": "安装目录缺少 camera\\SentinelCam.msix 或 SentinelCam.cer"}
    thumb = cert_thumbprint(cer)
    desired = msix_version(msix)
    out: dict[str, Any] = {
        "ok": False, "payload_dir": str(d), "actions": [],
        "msix_version": ".".join(str(x) for x in desired), "cert_thumbprint": thumb,
    }

    before = _probe(thumb)
    if not before:
        return {**out, "error": "appx_probe_failed",
                "hint": "无法查询 Appx 包状态；请确认 Windows PowerShell 可用"}

    if _user_mismatch(before):
        return {**out, "error":"account_mismatch", "hint":"请在实际使用哨兵的账户下安装相机组件。"}
    if not before.get("cert_trusted"):
        res = _import_cert(cer)
        if not res.get("ok"):
            return {**out, "error": "cert_import_failed",
                    "detail": res.get("error", ""),
                    "hint": "请以管理员身份运行安装程序，或手动把证书导入“受信任人”"}
        out["actions"].append("cert_imported")

    installed_ver = _ver_tuple(before.get("version"))
    need_install = (force or not before.get("installed")
                    or (bool(desired) and installed_ver < desired))
    if need_install:
        res = _add_package(msix, force_update=bool(before.get("installed")))
        if not res.get("ok"):
            return {**out, "error": "appx_install_failed",
                    "detail": res.get("error", ""),
                    "hint": _appx_hint(res.get("error", ""))}
        out["actions"].append("package_installed")
    else:
        out["actions"].append("package_skipped")

    after = _probe(thumb)
    pfn = str(after.get("pfn") or "")
    if not pfn:
        return {**out, "error": "package_not_registered",
                "hint": "Add-AppxPackage 返回成功，但当前用户没有该包"}
    cdata = after
    if _sync_pfn(pfn):
        out["actions"].append("pfn_updated")

    out.update({
        "pfn": pfn, "version": str(after.get("version") or ""),
        "cert_trusted": bool(after.get("cert_trusted")),
        "consent": str(cdata.get("consent") or ""),
        "global_consent": str(cdata.get("global") or ""),
        "running_user": str(after.get("running_user") or ""),
        "interactive_user": str(after.get("interactive_user") or ""),
    })
    out["ok"] = True
    if _user_mismatch(out):
        out["warning"] = ("提权账户 %s 与桌面登录用户 %s 不一致：相机包和授权只对前者生效，"
                          "请在目标用户下重新安装" % (out["running_user"], out["interactive_user"]))
    return out


def uninstall() -> dict[str, Any]:
    """移除当前用户的相机包、受信任证书（卸载安装时调用）。"""
    d = camera_dir()
    cer = d / CER_NAME
    thumb = cert_thumbprint(cer) if cer.is_file() else ""
    res = _ps_json(_UNINSTALL % {"name": PKG_NAME, "thumb": thumb, "base": WEB_CONSENT})
    if not res.get("ok"):
        return {"ok": False, "error": "camera_uninstall_failed",
                "detail": res.get("error", "")}
    data = res.get("data") or {}
    return {"ok": True, "removed": bool(data.get("removed")),
            "pfn": str(data.get("pfn") or ""),
            "cert_removed": bool(data.get("cert_removed"))}


def status() -> dict[str, Any]:
    """供 doctor / 诊断使用：相机包、证书、逐应用授权是否就绪。"""
    d = camera_dir()
    msix, cer = d / MSIX_NAME, d / CER_NAME
    thumb = cert_thumbprint(cer) if cer.is_file() else ""
    data = _probe(thumb)
    installed = bool(data.get("installed"))
    consent = str(data.get("consent") or "")
    ok = installed and consent == "Allow" and data.get("global") != "Deny"
    if not data:
        detail = "无法查询相机包状态（PowerShell 不可用或无响应）"
    elif not (msix.is_file() and cer.is_file()):
        detail = "安装目录缺少 camera 组件"
    elif not installed:
        detail = "相机包未安装（摄像头抓拍不可用）"
    elif not ok:
        detail = "相机组件已安装。请在 Windows 相机隐私设置中检查访问权限。"
    else:
        detail = ("相机包 %s 已安装并授权（%s）"
                  % (data.get("version") or "?", data.get("pfn") or "?"))
    return {"ok": ok, "detail": detail, "installed": installed,
            "pfn": str(data.get("pfn") or ""), "version": str(data.get("version") or ""),
            "consent": consent, "global": str(data.get("global") or ""),
            "cert_trusted": bool(data.get("cert_trusted")),
            "payload_dir": str(d),
            "msix_version": (".".join(str(x) for x in msix_version(msix))
                             if msix.is_file() else "")}
