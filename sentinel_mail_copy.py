"""哨兵邮件文案。仅呈现已记录事实，不参与应答、锁屏或关机判定。"""
from datetime import datetime
from pathlib import Path
import re
import time
from html import escape

import sentinel_common as sc
import sentinel_authorization as auth
import sentinel_presentation as labels


def stamp(value):
    dt = sc.parse_iso(value)
    return sc.fmt_human(dt.astimezone(sc.BEIJING)) if dt else "时间未记录"


def duration(value, default):
    try:
        seconds = int(float(value))
    except (ValueError, TypeError, OverflowError):
        seconds = default
    return f"{seconds // 60} 分钟" if seconds >= 60 and seconds % 60 == 0 else f"{seconds} 秒"


def describe(rule, summary, evidence=None):
    """Only store a safe description, never an input value, title or device path."""
    ev = evidence or {}
    text = str(summary or "")
    if rule in ("R2", "R3") or text.startswith(("非白名单外接输入设备", "非白名单可移动设备")):
        name = labels.safe_name(text.partition("：")[2])
        if labels.SECRET.search(name) or re.search(r"[\r\n@/]", name):
            name = ""
        title = "非白名单可移动设备接入" if rule == "R2" or "可移动设备" in text else "非白名单外接输入设备接入"
        return title, "设备名称：" + (name or "未识别") + "。请核对是否为预期的连接。"
    if rule == "R1":
        black = ev.get("blackout_input") or "黑屏" in text
        key = ev.get("button") or ev.get("axis") or ev.get("device")
        if not key:
            key = text.partition("（")[2].split("，")[0].split("）")[0]
        action = {"keyboard": "键盘输入", "mouse": "鼠标操作", "left": "鼠标左键点击",
                  "right": "鼠标右键点击", "middle": "鼠标中键点击", "x1": "鼠标侧键 1 点击",
                  "x2": "鼠标侧键 2 点击", "vertical": "鼠标滚轮纵向滚动",
                  "horizontal": "鼠标滚轮横向滚动"}.get(str(key), "键鼠操作")
        app = labels.APPS.get(str(ev.get("fg", "")).lower()) if not black else None
        return ("黑屏期间检测到" if black else "警戒期间检测到") + action, (
            ("当时的前台应用为" + app + "。") if app else "") + "无法判断操作者身份。"
    if rule == "R4":
        if str(ev.get("logon_type")) == "10" or "LogonType=10" in text:
            return "Windows 记录到远程交互式登录", "请核对当时是否有人获准远程登录这台电脑。"
        return "Windows 登录状态发生变化", "请在本机查看登录活动。"
    if rule == "R6" and "配置" in text:
        return "警戒期间哨兵配置被修改", "请核对本机保护设置是否符合预期。"
    if rule == "R6":
        gap = re.search(r"中断 (\d+) 秒", text)
        return "哨兵监控已重新启动", ("上次状态报告距重启约 %s 秒。" % gap[1] if gap else "上次状态报告时间不明。") + "无法确认这段时间的保护状态。"
    return "哨兵记录到异常活动", "请在本机查看事件详情。"


def picture_error(reason):
    return {"timeout": "抓拍超时", "package_not_installed": "未安装相机组件",
            "package_state_missing": "相机组件未就绪", "launch_failed": "相机启动失败",
            "request_write_failed": "无法提交抓拍请求", "copy_failed": "照片保存失败",
            "camera_stream_failed": "相机画面启动失败",
            "not_started": "相机未启动", "dry_run": "演练未采集", "camera_busy": "相机正忙",
            "blackout_stop_timeout": "黑屏遮罩未及时退出"}.get(str(reason).split(":")[0], "采集失败")


def device_name(value):
    name = " ".join(str(value or "").split())
    if (not name or len(name) > 18 or re.search(r"[@/\\<>\x00-\x1f]|\d{4}",name)
            or labels.SECRET.search(name)):
        return ""
    return name


def _device(cfg):
    return device_name(cfg.get("mail_device_name")) or "电脑"


def closed(inc):
    if inc.get("decision") in ("allowed", "denied", "unconfirmed"):
        return True
    state = inc.get("state")
    return state in ("ALLOWED","DENIED","UNCONFIRMED") or (state=="LOCKED" and inc.get("lock_reason")!="lock_on_alarm")


def answerable(inc, cfg):
    t = inc.get("ticket") or {}
    return bool(not closed(inc) and not t.get("used") and t.get("ref","").startswith("A")
                and t.get("deadline",0) > time.time() and cfg.get("remote_confirm",True)
                and auth.usable(cfg.get("reply_code")))


def pictures(inc, paths):
    names = [Path(p).name.casefold() for p in (paths or [])]
    missing = []
    for kind,title in (("screen","截图"),("webcam","现场照片")):
        note = inc.get("mail_"+kind)
        if not note or note in ("未启用", "未随信附上") or any(n.endswith(kind+".jpg") for n in names):
            continue
        if note == "未能及时附上":
            missing.append(title+"未能及时附上。")
        elif note in ("抓拍超时","采集失败","演练未采集","未安装相机组件","相机组件未就绪","相机启动失败",
                       "无法提交抓拍请求","照片保存失败","相机未启动","相机正忙","黑屏遮罩未及时退出"):
            missing.append("未附"+title+"（"+note+"）。")
    return "".join(missing)


def protection(inc,cfg):
    if tag_for_unlock(inc):
        return "已解锁", "本机已解锁。"
    if inc.get("mail_confirmed"):
        return "电脑已锁屏", ""
    result = inc.get("mail_lock")
    if result=="failed":
        return "锁屏失败", "请尽快在本机按 Win + L 锁屏。"
    if result in ("requested","unconfirmed"):
        return ("已请求锁屏" if result=="requested" else "锁屏未确认"), "尚未确认 Windows 锁屏结果，请检查电脑。"
    if result=="skipped":
        return "未执行锁屏", "已使用本机解除键。"
    if result=="disabled" or cfg.get("lock_enabled") is False:
        return "锁屏已关闭", "本次未执行自动锁屏。"
    if inc.get("state") in ("LOCKED","DENIED","UNCONFIRMED") or inc.get("mail_immediate",cfg.get("lock_on_alarm")):
        return "锁屏未确认","尚未确认 Windows 锁屏结果。"
    return "待确认", ""


def _what(inc):
    title,detail = inc.get("mail_description") or describe(inc.get("rule_id"),inc.get("summary"))
    if inc.get("rule_id")=="R1" and "检测到" in title:
        action=title.partition("检测到")[2] or "键鼠操作"
        short = "鼠标点击" if "点击" in action else "鼠标滚动" if "滚动" in action else action
        return "检测到"+short,title
    if inc.get("rule_id") in ("R2","R3") and detail.startswith("设备名称："):
        label=detail[5:].split("。",1)[0]
        return title, title+("（"+label+"）" if label and label!="未识别" else "")
    if inc.get("rule_id")=="R6" and "上次状态报告" in detail:
        return title, title+"。"+detail.split("。")[0]
    return title,title


def _time_text(value):
    s = stamp(value)
    return f"{int(s[5:7])} 月 {int(s[8:10])} 日 {s[11:]}" if len(s)==19 else s


def _until(deadline,origin=None):
    end=deadline_text(deadline)
    start=stamp(origin) if origin else sc.fmt_human()
    return end[11:] if start[:10]==end[:10] else end


def _outcome(inc):
    decision = inc.get("decision")
    why = (inc.get("settled_by") or {}).get("why")
    if decision == "allowed" or inc.get("state") == "ALLOWED":
        if why == "windows_unlock":
            return "本机已解锁，本次操作已确认。"
        if tag_for_unlock(inc):
            return "解锁后，旧版哨兵已自动结束此次报警。"
        return "本次操作已确认。"
    if decision == "denied" or inc.get("state") == "DENIED":
        return "本次操作已被拒绝。"
    if why == "timeout_no_allow" or inc.get("lock_reason") == "timeout_no_allow":
        return "确认期限已过，本次操作未确认。"
    return "事件结束时，本次操作未确认。"


def alert(inc, cfg, paths=None, *, history=False):
    short,detail = _what(inc)
    tag,status = protection(inc,cfg)
    at = inc.get("mail_event_at") or inc.get("created_at")
    dt = stamp(at)
    event = (_device(cfg)+" · " if _device(cfg)!="电脑" else "")+detail+"。"
    t = inc.get("ticket") or {}
    prior = closed(inc)
    if history or inc.get("mail_supplement"):
        state = _outcome(inc) + "\n" if prior else ""
        return "【哨兵·历史记录】"+short, dt+"（北京时间）\n"+event+"\n"+state+"历史记录，请勿回复。\n"
    lines = [_time_text(at)+"（北京时间）",event]
    if prior:
        tag = "事件已结束"
        lines.append(_outcome(inc) + "无需回复。")
    else:
        if status:
            lines.append(status)
        locked = bool(inc.get("mail_confirmed"))
        delayed = (tag == "待确认" and cfg.get("lock_enabled", True)
                   and inc.get("state") in ("OPEN", "ESCALATED"))
        expired = t.get("ref") and t.get("deadline",0) <= time.time()
        if expired:
            lines.append("应答已过期，本次操作未确认。")
        elif answerable(inc,cfg):
            lines.append(auth.instructions(t,True,until=_until(t["deadline"],at)))
            if locked:
                lines.append("在此之前，本机解锁也会确认报警并撤防。邮件回复不会解锁电脑。")
        elif t.get("ref"):
            if locked:
                lines.append("无法通过邮件确认。如果这是你允许的操作，请在 "
                             + _until(t["deadline"],at) + " 前在本机解锁，确认报警并撤防。")
            else:
                lines.append("无法通过邮件确认，请尽快在本机核查。")
        if delayed and not expired:
            lines.append("若仍未确认，哨兵将在报警后 "+duration(cfg.get("T2_seconds"),600)+"请求锁屏。")
        if inc.get("mail_pending"):
            if cfg.get("remote_cancel",True) and auth.usable(cfg.get("reply_code")):
                lines.append("回复本邮件不能取消关机。如需取消，请回复本轮关机预警。")
            else:
                lines.append("关机倒计时仍在进行，请尽快在本机解锁以取消关机。")
    missing = pictures(inc,paths)
    if missing:
        lines.append(missing)
    return "【哨兵】"+short+"，"+tag,"\n".join(lines)+"\n"


def tag_for_unlock(inc):
    return (inc.get("settled_by") or {}).get("why") in ("windows_unlock","owner_unlocked","workstation_unlocked","unlock_not_detected")


def reason_text(reason, cfg):
    if reason == "email_shutdown":
        return "收到了允许邮箱发来的关机指令"
    match = re.fullmatch(r"failed_logons=(\d+)", str(reason))
    if match:
        window = duration(cfg.get("shutdown_failed_window_seconds") or 600, 600)
        return f"{window}内累计登录失败 {match[1]} 次"
    return "已触发关机保护"


def lock_cause(reason):
    return {"timeout_no_allow": "等待应答超时", "any_face_denied": "事件被判为异常",
            "lock_on_alarm": "报警触发了立即锁屏策略"}.get(reason, "已触发锁屏保护")


def deadline_text(deadline):
    return sc.fmt_human(datetime.fromtimestamp(deadline, sc.BEIJING))


def pending(reason, cfg, deadline, *, prelogin=False):
    when = deadline_text(deadline) if prelogin else _until(deadline)
    stage = "登录 Windows 前" if prelogin else "锁屏后"
    action = "登录 Windows" if prelogin else "解锁电脑"
    t = cfg.get("_ticket") or {}
    enabled = bool(t and auth.usable(cfg.get("reply_code")) and cfg.get("remote_cancel",True))
    lines = [f"{stage}，{reason_text(reason,cfg)}。未保存的内容可能丢失。"]
    if enabled:
        lines.append(auth.instructions(t,True,until=when))
        lines.append(f"以取消成功回执为准。未收到回执，请尽快在本机{action}。")
    else:
        lines.append(f"无法通过邮件取消，请在 {when} 前在本机{action}。")
    if cfg.get("shutdown_strict"):
        lines.append("严格模式已开启，邮件异常时仍可能关机。")
    lines.append("以上均为北京时间。")
    return f"【哨兵】{_device(cfg)}预计 {when} 关机", "\n".join(lines)


def cancelled(ref="", *, deadline=None, cfg=None, locked=None, prelogin=False):
    machine = _device(cfg or {})
    when = "原定 "+deadline_text(deadline)+"（北京时间）" if deadline else "待执行"
    status = "登录前保护仍在运行。" if prelogin else (
        "电脑仍处于锁屏状态，哨兵继续警戒。" if locked else "本次取消不会解锁电脑或解除警戒。")
    return "【哨兵】本轮关机已取消", f"{machine}{when}的关机已取消。\n{status}"


def acknowledged(inc,cfg,*,locked=False,pending=False,allowed=True):
    _,detail = _what(inc)
    stamp_text = _time_text(inc.get("mail_event_at") or inc.get("created_at"))
    title="本次操作已确认" if allowed else "本次操作已被拒绝"
    first=f"{stamp_text}（北京时间）\n{_device(cfg)} · {detail}。"
    state="已收到有效口令，本次操作已确认。" if allowed else "已记录为拒绝。"
    if pending:
        state+=("关机倒计时仍在进行，如需取消，请回复关机预警。" if cfg.get("remote_cancel",True)
                else "关机倒计时仍在进行，如需取消，请在本机解锁。")
    elif locked:
        state+="电脑仍处于锁屏状态，哨兵继续警戒。"
    else:
        state+="哨兵继续警戒。"
    return "【哨兵】"+title, first+"\n"+state


def unsuccessful(t,problem,*,prelogin=False):
    cancel=t.get("ref","").startswith("B")
    tag="本次回复未取消关机" if cancel else "本次回复未确认操作"
    source="原关机预警" if cancel else "原报警邮件"
    local="登录 Windows" if prelogin else "解锁电脑"
    why={"invalid":"口令有误","frozen":"远程验证已暂停","expired":"应答已过期"}.get(problem,"应答未生效")
    title = "【哨兵】"+why+"，"+tag
    if problem=="invalid" and t.get("deadline",0)>time.time():
        body=f"请在 {_until(t['deadline'])}（北京时间）前重新回复{source}，只填数字口令。"
        if cancel:
            body += "\n若时间紧，请立即在本机"+local+"。"
    elif cancel:
        body="本次回复未取消关机，请立即在本机"+local+"。"
    elif problem=="expired" or t.get("deadline",0)<=time.time():
        body="已超过确认期限，无需再次回复。请在本机核查这次操作。"
    else:
        body="请尽快在本机核查。若电脑已锁屏，在确认期限内解锁即可确认并撤防。"
    return title, body


def html_body(text, *, urgent=False):
    """Plain text remains authoritative. No remote assets, links, forms or tracked pixels."""
    bg,ink,edge = ("#fff3eb","#8e351e","#c3522b") if urgent else ("#edf6f5","#15594f","#1d796b")
    blocks=[]
    for line in text.splitlines():
        content=escape(line)
        if not content:
            continue
        style="margin:0 0 12px;line-height:1.75;"
        if "直接回复本邮件" in line:
            style+=f"background:{bg};color:{ink};padding:10px 12px;border-left:3px solid {edge};"
            content=re.sub(r"(\d\d:\d\d:\d\d|只填数字口令)",r"<strong>\1</strong>",content)
        elif "北京时间" in line and "重新回复" not in line:
            style+="font-size:14px;"
        blocks.append(f'<p style="{style}">{content}</p>')
    return ('<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"></head>'
            '<body style="margin:0;padding:8px 2px;font:16px Microsoft YaHei,Arial,sans-serif">'
            '<div style="max-width:560px">'+"".join(blocks)+'</div></body></html>')
