"""Installer and manual, elevated, owner-bound provisioning for the pre-login guard."""
import base64
import ctypes
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import winreg
import sentinel_common as sc
import sentinel_mail as mail
import sentinel_shutdown as sd
import sentinel_authorization as auth


def root():
    return Path(r"C:\ProgramData\Sentinel\GuardPrivate")


def profile(sid):
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList" + "\\" + sid) as key:
        return Path(os.path.expandvars(winreg.QueryValueEx(key, "ProfileImagePath")[0]))/"AppData"/"Local"/"Sentinel"


def digest(path):
    if path.is_symlink() or path.is_junction() or path.resolve() != path.absolute() or path.stat().st_size > 1048576:
        raise ValueError("untrusted profile")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _check_tasks():
    # Running under another administrator's credentials must not rebind the owner.
    check = r"""
$ErrorActionPreference='Stop'
$service=New-Object -ComObject Schedule.Service
$service.Connect()
$tasks=$service.GetFolder('\')
$core=$tasks.GetTask('SentinelCoreRunner')
$guard=$tasks.GetTask('SentinelSystemGuard')
$collector=$tasks.GetTask('SentinelSecurityCollector')
$who=[Security.Principal.WindowsIdentity]::GetCurrent()
$user=$core.Definition.Principal.UserId
if($user -ne $who.User.Value -and $user -ne $who.Name){
    if(([Security.Principal.NTAccount]$user).Translate([Security.Principal.SecurityIdentifier]).Value -ne $who.User.Value){exit 1}
}
foreach($task in @($guard,$collector)){
    if($task.Definition.Principal.UserId -notin @('SYSTEM','NT AUTHORITY\SYSTEM','S-1-5-18')){exit 2}
}
$state=Join-Path $env:LOCALAPPDATA 'Sentinel\state.json'
if($collector.Definition.Actions.Item(1).Arguments.IndexOf($state,[StringComparison]::OrdinalIgnoreCase) -lt 0){exit 3}
if($guard.Definition.Actions.Item(1).Arguments.Trim() -ne 'guard'){exit 4}
if(!$guard.Enabled -or !$collector.Enabled -or !$core.Enabled){exit 5}
"""
    ps = Path(os.environ["SystemRoot"])/"System32"/"WindowsPowerShell"/"v1.0"/"powershell.exe"
    subprocess.run([str(ps), "-NoProfile", "-NonInteractive", "-Command", check],
                   check=True, capture_output=True, timeout=20, creationflags=0x08000000)


def _settings(cfg):
    for key in ("shutdown_after_failed_logons","shutdown_failed_window_seconds","shutdown_grace_seconds","max_arm_seconds"):
        if type(cfg.get(key)) is not int or cfg[key] < (0 if key=="max_arm_seconds" else 1):
            raise ValueError("保护参数无效，请检查失败次数、计时和保护期限。")
    if not 30 <= cfg["shutdown_grace_seconds"] <= 600 or type(cfg.get("remote_cancel",True)) is not bool:
        raise ValueError("请检查关机等待时间和应答设置。")
    return {k:v for k,v in cfg.items() if k.startswith("shutdown_")
            or k in ("max_arm_seconds","remote_cancel","mail_device_name")}


def _remote(cfg):
    """Optional transport. No fallback to the public factory PIN or an old mailbox."""
    pin = cfg.get("reply_code")
    if not auth.usable(pin) or pin == sc.FACTORY_REPLY_CODE:
        return None
    paths = [sc.CONFIG_PATH, mail.config_path()] + [
        mail._secret_path_for(x["id"]) for x in mail.enabled_accounts()]
    pinned = {p.name:digest(p) for p in paths}
    if len(paths) < 3 or not auth.targets():
        return None
    copies = {paths[1].name:sc.read_json(paths[1])}
    for path in paths[2:]:
        machine = sc.read_json(path)["machine"]
        value = mail._dpapi(base64.b64decode(machine), encrypt=False, machine=True)
        if not json.loads(value).get("auth_code"):
            return None
        copies[path.name] = {"machine":machine}
    blob = mail._dpapi(pin.encode("ascii"), encrypt=True, machine=True)
    return pinned, copies, base64.b64encode(blob).decode("ascii")


def provision(sid):
    who = sd.identity()
    if not (getattr(sys,"frozen",False) and ctypes.windll.shell32.IsUserAnAdmin() and
            sid and who.get("owner_sid")==sid and not os.getenv("SENTINEL_HOME") and
            not os.getenv("SENTINEL_PROGRAMDATA") and not os.getenv("SENTINEL_DRY_RUN")):
        raise ValueError("请使用原 Windows 账户管理员权限。")
    home = profile(sid)
    folder = root()
    if home != sc.SENTINEL_DIR or folder.parent.resolve() != folder.parent or folder.resolve() != folder:
        raise ValueError("保护目录异常。")
    _check_tasks()
    with sd.transaction():
        config_hash = digest(sc.CONFIG_PATH)
        state, cfg = sc.protection_inputs()
        if (state.get("armed") or state.get("shutdown_pending_at") or state.get("shutdown_commit")
                or state.get("owner_sid") not in (None, "", sid)):
            raise ValueError("请在原账户撤防，并确认没有待处理的关机。")
        settings = _settings(cfg)
        policyfile = folder/"policy.json"
        if policyfile.exists():
            previous = sc.checked_document(policyfile)
            if previous.get("owner",{}).get("owner_sid") != sid:
                raise ValueError("已绑定其他账户，未覆盖登录前策略。")
        try:
            remote = _remote(cfg)
        except (OSError,ValueError,KeyError,TypeError,AttributeError):
            remote = None
        if digest(sc.CONFIG_PATH) != config_hash:
            raise ValueError("设置已更改，请重新同步。")
        folder.mkdir(exist_ok=True)
        subprocess.run([str(Path(os.environ["SystemRoot"])/"System32"/"icacls.exe"),str(folder),"/inheritance:r",
                        "/grant:r","*S-1-5-18:(OI)(CI)F","*S-1-5-32-544:(OI)(CI)F"],
                       check=True, capture_output=True,creationflags=0x08000000)
        doc = dict(version=2, owner=who, config=settings)
        if remote:
            pinned, copies, code = remote
            if any(digest(home/name)!=value for name,value in pinned.items()):
                raise ValueError("邮箱已更改，请重新同步。")
            for name,data in copies.items():
                sc.write_json_atomic(folder/name,data)
            doc.update(pinned=pinned, code=code, copies={name:digest(folder/name) for name in copies})
            protected = sc.checked_document(sc.CONFIG_PATH).get("reply_protected")
            if protected:
                doc["protected_digest"] = hashlib.sha256(protected.encode("ascii")).hexdigest()
        if digest(sc.CONFIG_PATH) != config_hash or sc.checked_document(sc.STATE_PATH,state=True).get("armed"):
            raise ValueError("保护状态或设置已更改，请撤防后重新同步。")
        sc.write_json_atomic(policyfile, doc)
        return bool(remote)


def install_command():
    try:
        return 0 if provision(sd.identity().get("owner_sid")) else 10
    except subprocess.CalledProcessError as exc:
        return 20 + min(9,abs(exc.returncode))
    except ValueError:
        return 2
    except OSError:
        return 3
    except Exception:
        return 1


def sync_command(args):
    try:
        remote = provision(args[0])
        text = ("登录前本机保护已同步，远程应答已配置。" if remote else
                "登录前本机保护已同步。远程应答未配置，请检查邮箱和独立口令。日常模式下无法确认预警时暂停关机。")
        text += " 更改保护策略、邮箱或口令后请重新同步。"
        rc = 0
    except Exception as exc:
        text = str(exc) if type(exc) is ValueError else "同步失败，请核对原账户权限及保护设置。"
        rc = 1
    ctypes.windll.user32.MessageBoxW(None,text,"哨兵 · 登录前保护",0x10 if rc else 0x40)
    return rc


def _configure_remote(doc, home, folder, cfg):
    try:
        if not doc.get("pinned") or not doc.get("copies"):
            return False
        for base,key in ((home,"pinned"),(folder,"copies")):
            for name,value in doc[key].items():
                if digest(base/name)==value:
                    continue
                # Desktop-only preferences can change without replacing the remote code.
                if key!="pinned" or name!="sentinel_config.json" or not doc.get("protected_digest"):
                    return False
                protected = sc.checked_document(base/name).get("reply_protected","")
                if hashlib.sha256(protected.encode("ascii")).hexdigest()!=doc["protected_digest"]:
                    return False
        pin = mail._dpapi(base64.b64decode(doc["code"]),encrypt=False,machine=True).decode("ascii")
        if not auth.usable(pin) or pin == sc.FACTORY_REPLY_CODE:
            return False
        cfg["reply_code"] = pin
        return True
    except (KeyError,ValueError,OSError,TypeError,AttributeError):
        return False


def _load(folder):
    doc = sc.checked_document(folder/"policy.json")
    if doc.get("version") not in (1,2) or folder.resolve()!=folder:
        raise ValueError("policy")
    who = doc["owner"]
    home = profile(who["owner_sid"])
    cfg = dict(doc["config"])
    if doc["version"] == 1:
        if any(digest(home/name)!=value for name,value in doc["pinned"].items()):
            raise ValueError("settings")
        cfg["reply_code"] = mail._dpapi(base64.b64decode(doc["code"]),encrypt=False,machine=True).decode("ascii")
    else:
        path = home/"sentinel_config.json"
        digest(path)
        live = _settings({**sc.DEFAULT_CONFIG, **sc.checked_document(path)})
        if live != cfg:
            raise ValueError("settings")
        if not _configure_remote(doc,home,folder,cfg):
            cfg["_guard_local_only"] = True
            cfg["remote_cancel"] = False
            if not cfg.get("shutdown_strict"):
                cfg["shutdown_enabled"] = False
    return who,home,cfg


def _system():
    return bool(getattr(sys,"frozen",False) and not os.getenv("SENTINEL_DRY_RUN")
                and sd.identity().get("owner_sid")=="S-1-5-18")


def readiness():
    """One startup check, independent of the current arm state. No network or actions."""
    try:
        if _system():
            _,_,cfg = _load(root())
            return "local" if cfg.get("_guard_local_only") else "local_remote"
    except Exception:
        pass
    return "unavailable"


def inputs():
    if not _system():
        return {}, {}
    try:
        folder = root()
        who,home,cfg = _load(folder)
        path = home/"state.json"
        digest(path)
        state = sc.checked_document(path,state=True)
        if (not state.get("armed") or state.get("owner_sid")!=who["owner_sid"] or sd.expired(state,cfg)
                or not state.get("session") or not sc.parse_iso(state.get("armed_at"))):
            return {}, {}
        sc.SENTINEL_DIR = folder/"local-only" if cfg.get("_guard_local_only") else folder
        return dict(who, armed=True, session=state["session"], armed_at=state["armed_at"],
                    expire_at=state.get("expire_at", "")), cfg
    except (KeyError,ValueError,OSError,TypeError,AttributeError):
        return {}, {}
