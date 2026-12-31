"""Pure, human-facing labels. Raw events and protection decisions are unchanged."""
from datetime import datetime
import hashlib
import json
import re

from sentinel_logging import redact

HARDWARE = re.compile(r'(?:HID|USBSTOR|USB|STORAGE|BTHENUM)[#\\][^\s，。；）)<>]+', re.I)
TECHNICAL = re.compile(r'VID_|PID_|\{[0-9a-f-]{36}\}|\b(?:pid|rc|incident_id|token|logon_type)\s*=|Port_#|Hub_#|SENT-\d|INC-\d|ARM-\d', re.I)
SECRET = re.compile(r'password|passwd|^pwd$|auth(?:orization)?_?code|authorization|reply_code|secret|api_key|access_token|loopback_key|授权码|口令', re.I)
APPS = {'explorer.exe': '文件资源管理器', 'pythonw.exe': 'Python 后台程序',
        'python.exe': 'Python 程序', 'lockapp.exe': 'Windows 锁屏界面',
        'logonui.exe': 'Windows 登录界面', 'sentinelconsole.exe': '哨兵控制台',
        'windowsterminal.exe': 'Windows 终端', 'chatgpt.exe': 'ChatGPT'}
REASONS = {
    'owner_unlocked': 'Windows 已解锁，保护随之解除。',
    'workstation_unlocked': 'Windows 已解锁，已取消后续操作。',
    'unlock_not_detected': '已确认桌面恢复解锁，保护随之解除。',
    'owner_logged_in': '本人已登录 Windows，保护随之解除。',
    'owner_logged_in_after_reboot': '重启后本人已登录，保护随之解除。',
    'local_verified': '本机身份验证已通过。', 'disarmed': '保护已解除。',
    'cli': '已手动解除保护。', 'external': '已从其他入口解除保护。',
    'email_code': '已收到正确的远程口令。',
    'recent_exemption': '刚刚确认过本人身份，本次无需执行。',
    'email_shutdown': '收到了来自允许邮箱的关机指令。',
    'lock_on_alarm': '报警后立即执行锁屏保护。',
    'any_face_denied': '已收到判为异常的处理结果。',
    'timeout': '操作超时。', 'max_arm_reached': '已达到设置的保护时长。',
    'unlocked_or_disarmed': 'Windows 已解锁或保护已解除。',
    'dry_run': '本次为演练，没有执行实际操作。',
    'disabled': '这项功能当前未启用。', 'busy': '这项操作仍在进行中。',
}
INTERNAL_TITLES = {
    'core_spawned': '已创建监控进程', 'responder_launched': '本机应答窗口已启动',
    'portable_baseline': '已完成设备初始检查', 'lock_snapshot': '已保存锁屏前的告警状态',
    'mail_scan_note': '已完成一次应答邮箱检查', 'shutdown_result': '已记录关机执行结果',
    'failed_logon_stale': '已忽略较早的密码输错记录',
    'wechat_sent': '历史通知已发送到微信',
    'wechat_send_degraded': '历史微信通知未能正常发送',
}


def safe_name(value):
    text = str(value or '').strip()
    return text[:100] if text and not HARDWARE.search(text) and not TECHNICAL.search(text) and '\ufffd' not in text and '\\' not in text else ''


def device_kind(identifier, kind=''):
    text = str(kind or '')
    value = str(identifier).upper()
    if text.startswith('鼠标'):
        return '鼠标'
    if text.startswith('键盘'):
        return '键盘'
    for label in ('摄像头', '图像设备', '打印机', '串口适配器', '游戏控制器', '多轴控制器', '触控 / 手写设备', 'USB 集线器', 'USB 外设（功能未识别）', '外接控制设备（用途未识别）'):
        if label in text:
            return label
    if '音响' in text:
        return 'USB 音响'
    if '耳机' in text:
        return '耳机'
    if '音频' in text:
        return 'USB 音频设备'
    if '键盘' in text and '鼠标' in text:
        return '键鼠接收器' if '接收器' in text else '键盘、鼠标设备'
    if '网络共享' in text:
        return '手机网络共享设备'
    if '网卡' in text or 'CAC88484-7515-4C03-82E6-71A87ABAC361' in value:
        return 'USB 网络设备'
    if '存储' in text or 'USBSTOR' in value or 'STORAGE' in value:
        return 'USB 存储设备'
    if '手机' in text or '6BDD1FC6-810F-11D0-BEC7-08002BE2092F' in value:
        return '手机或相机'
    if '鼠标' in text:
        return '鼠标'
    if '键盘' in text:
        return '键盘'
    if 'HID' in value or 'HID' in text:
        return '外接输入设备'
    return 'USB 设备' if 'USB' in value else '外接设备'


class DeviceNames:
    def __init__(self, groups=None, connected=None):
        self._items = {}
        rows = {row['id'].casefold(): row for row in connected or []}
        for row in connected or []:
            self._add(row['id'], row)
        for ident, saved in (groups or {}).items():
            live = rows.get(str(ident).casefold(), {})
            self._add(ident, {**live, **saved, 'name': safe_name(saved.get('name')) or live.get('name', ''),
                              'kind': live.get('kind') or saved.get('detected_kind', ''),
                              'interfaces': list(dict.fromkeys(list(live.get('interfaces', [])) + list(saved.get('interfaces', []))))})

    @staticmethod
    def normalize(value):
        value = str(value or '').casefold().strip()
        for prefix in ('\\\\?\\', '\\\\.\\'):
            if value.startswith(prefix):
                value = value[len(prefix):]
        return value[:-4] if value.endswith('\\kbd') else value

    def _add(self, ident, row):
        for path in [ident] + list(row.get('interfaces') or []):
            self._items[self.normalize(path)] = row

    def describe(self, identifier, kind=''):
        row = self._items.get(self.normalize(identifier), {})
        category = device_kind(identifier, row.get('kind') or kind)
        name = safe_name(row.get('name'))
        if name:
            return name if name == category or not row.get('kind') else '%s（%s）' % (name, category)
        plain = safe_name(identifier)
        return plain or category + '（名称未识别）'

    def category(self, identifier):
        row = self._items.get(self.normalize(identifier), {})
        return device_kind(identifier, row.get('kind', ''))


def session_label(session):
    try:
        value = datetime.strptime(str(session), 'ARM-%Y%m%d-%H%M%S')
        return value.strftime('%Y-%m-%d %H:%M:%S') + ' 开始的保护'
    except ValueError:
        return '保护记录'


def connection_label(value):
    text = str(value or '')
    match = re.fullmatch(r'Port_#(\d+)\.Hub_#(\d+)', text, re.I)
    if match:
        return 'USB 端口 %d（集线器 %d）' % (int(match.group(1)), int(match.group(2)))
    return text if not HARDWARE.search(text) and not TECHNICAL.search(text) else 'USB 连接'


def scrub(value):
    if isinstance(value, dict):
        return {str(k): '[敏感信息已隐藏]' if SECRET.search(str(k)) else scrub(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [scrub(v) for v in value]
    return redact(value) if isinstance(value, str) else value


def reason_text(value, kind):
    value = str(value or '').strip()
    if value in REASONS:
        if value == 'timeout' and kind.startswith('webcam'):
            return '摄像头抓拍超时，未在规定时间内返回照片。'
        if value == 'timeout' and ('mail' in kind or 'notify' in kind):
            return '连接邮件服务超时，稍后会自动重试。'
        return REASONS[value]
    match = re.fullmatch(r'failed_logons=(\d+)', value)
    if match:
        return '连续输错了 %s 次 Windows 密码。' % match.group(1)
    if 'Header values may not contain' in value:
        return '当时邮件标题编码失败，告警邮件未能发出。'
    if 'screen grab failed' in value:
        return '当时无法读取桌面画面，未保存屏幕截图。'
    if 'capture_attachment_missing' in value:
        return '现场图片缺失，邮件已保留以便排查。'
    if re.search(r'auth.*fail|authentication|SMTPAuthenticationError', value, re.I):
        return '邮箱登录未通过，请检查邮箱设置中的授权信息。'
    if re.search(r'timeout|timed out', value, re.I):
        return '连接或操作超时，未能及时完成。'
    if re.search(r'PermissionError|access denied|拒绝访问', value, re.I):
        return '系统拒绝了这次访问。'
    if '\ufffd' in value or '找不到任何' in value:
        return '当时系统没有返回可用的事件信息。'
    if value and re.search(r'error|fail|失败|出错', kind, re.I):
        return '这项操作当时未能完成，展开技术详情可查看原始原因。'
    if value and re.search(r'[\u4e00-\u9fff]', value) and not TECHNICAL.search(value) and not HARDWARE.search(value) and not re.search(r'\b\w+\.exe\b|\w+=', value):
        return value
    return ''


def present_event(record, entry, names):
    result = dict(entry)
    kind = str(record.get('kind') or '')
    event_kind = str(record.get('event_kind') or '')
    if kind == 'device' or (kind == 'event' and event_kind == 'device'):
        ident = str(record.get('name') or record.get('device') or '')
        action = ('设备已移除' if record.get('action') in ('removal', 'departure') else
                  '设备已接入' if record.get('action') == 'arrival' else '设备状态已更新')
        result.update(title=action + '：' + names.describe(ident, str(record.get('cls') or '')), detail='')
    elif kind == 'rule_hit':
        rule, summary = record.get('rule_id'), str(record.get('summary') or '')
        if rule in ('R2', 'R3'):
            match = HARDWARE.search(summary)
            result['detail'] = ('保护期间接入了未豁免的设备：%s。' % names.describe(match.group(0))
                                if match else '保护期间检测到未豁免的外接设备。')
        elif rule == 'R1':
            device = '鼠标' if 'mouse' in summary else '键盘' if 'keyboard' in summary else '键盘或鼠标'
            app = re.search(r'([A-Za-z0-9_.-]+\.exe)', summary)
            result['detail'] = '保护期间检测到非豁免的%s操作。' % device
            if app:
                result['detail'] += '前台应用：%s。' % APPS.get(app.group(1).lower(), app.group(1).removesuffix('.exe'))
        elif rule == 'R5':
            app = re.search(r'([A-Za-z0-9_.-]+\.exe)', summary)
            result['detail'] = '切换到了未登记的应用%s；本条仅作提醒。' % (
                '：' + APPS.get(app.group(1).lower(), app.group(1).removesuffix('.exe')) if app else '')
        else:
            result['detail'] = ('检测到远程登录活动。' if rule == 'R4' and '远程' in summary else
                                '登录状态发生变化，已按保护策略处理。' if rule == 'R4' else
                                '监控连续性或设置发生变化，需要检查保护状态。')
    elif kind == 'incident_open':
        result['detail'] = re.sub(r'^事件编号\s+[^。]+。', '', result['detail'])
    elif kind in INTERNAL_TITLES:
        result.update(title=INTERNAL_TITLES[kind], detail='')
        if kind == 'portable_baseline':
            count = record.get('count')
            if isinstance(count, int):
                result['detail'] = '开始保护时记录到 %d 个受监控设备接口。' % count
    elif kind == 'settle':
        if record.get('verdict') == 'unconfirmed':
            result['detail'] = ('已到应答截止时间。' if record.get('why')=='timeout_no_allow'
                                else '保护结束时，没有收到有效确认。')
        elif record.get('verdict') not in ('allow', 'deny'):
            result['detail'] = '已保存事件处理结果。'
    elif kind == 'local_answer':
        result['detail'] = {'allow': '本机已确认允许这次操作。', 'deny': '本机判定为异常操作。'}.get(record.get('verdict'), '已保存本机处理结果。')
    elif kind == 'failed_logon':
        result['detail'] = '达到设定次数时可能触发关机保护。'
    elif kind in ('auto_paused', 'auto_restored', 'paused_restored'):
        result['title'] = result['title'].split('：', 1)[0]
        result['detail'] = ''
    elif str(result.get('title', '')).startswith('系统记录：'):
        result.update(title='其他运行记录', detail='这是一条系统运行记录，具体字段可在技术详情中查看。')
    elif kind != 'shutdown_pending':
        value = next((record.get(k) for k in ('detail', 'error', 'reason', 'hint', 'gap_seconds', 'why') if record.get(k)), '')
        result['detail'] = reason_text(value, kind)

    if kind == 'mail_repeat' and record.get('status') != 'sent':
        result.update(title='提醒邮件未能发出' if record.get('status') == 'failed' else '已记录提醒邮件的发送结果',
                      level='warn' if record.get('status') == 'failed' else 'info')
    if kind == 'locked' and record.get('ok') is False:
        result.update(title='锁屏未能完成', level='danger')

    # A single presentation boundary protects new event kinds as well as old
    # logs; opaque fields never fall back into default user-facing copy.
    for field in ('title', 'detail'):
        text = str(result.get(field) or '')
        if TECHNICAL.search(text) or HARDWARE.search(text) or '\ufffd' in text:
            result[field] = '已记录设备或系统状态变化' if field == 'title' else '具体信息可在技术详情中查看。'
    technical = scrub(record)
    identity_fields = {k: record.get(k) for k in ('kind', 'event_kind', 'name', 'device', 'action', 'rule_id', 'error', 'reason', 'why', 'task', 'path')}
    identity = hashlib.sha256(json.dumps(identity_fields, ensure_ascii=False, sort_keys=True, default=str).encode('utf-8')).hexdigest()
    key = hashlib.sha256((str(record.get('session', '')) + str(record.get('ts', '')) + identity).encode('utf-8')).hexdigest()
    result.update(technical=[technical], identity=identity, key=key)
    return result
