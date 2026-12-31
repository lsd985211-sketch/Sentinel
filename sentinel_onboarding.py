"""Task-focused onboarding copy and a read-only, replayable Tk guide.

This module never starts protection, sends mail, captures images or saves settings.
"""
from __future__ import annotations

import tkinter as tk
from tkinter import ttk
from typing import Any

STEP_TITLES = ("使用保护", "配置告警邮箱", "设置远程口令", "设置本机口令键",
               "当前策略", "使用检查")


def preparation_status(mail_info: dict[str, Any], code_confirmed: bool,
                       test_status: str = "", local_key_confirmed: bool = True) -> str:
    if mail_info.get("partial"):
        email = "部分邮箱配置未完成，请检查"
    else:
        email = "已保存（尚不代表连通）" if mail_info.get("ok") else "未设置或不可用"
    test = {
        "sent": "已发送，请亲自检查收件箱",
        "partial": "部分发送失败，请检查各邮箱",
        "failed": "发送失败，请检查邮箱设置与网络",
        "dry_run": "仅完成隔离演练，未真实发送",
    }.get(test_status, "本次打开尚未测试")
    return "邮箱：%s\n远程口令：%s\n本机口令键：%s\n测试邮件：%s" % (
        email, "已确认保存" if code_confirmed else "尚未完成首次确认",
        "已设置（不回显）" if local_key_confirmed else "未设置（将使用默认 Delete）", test)


def sections(step: int, cfg: dict[str, Any], mail_info: dict[str, Any] | None = None,
             code_confirmed: bool = False, test_status: str = "") -> list[tuple[str, str]]:
    """Build copy from current configuration without disclosing credentials."""
    if step == 0:
        return [
            ("离开电脑", "点「启用保护」留出离开时间，或选「立即警戒」跳过倒计时。两种方式均需确认。"),
            ("保护期间", "哨兵监控键鼠操作、设备接入和登录异常。关闭控制台不会解除保护。"),
            ("返回电脑", "在桌面按本机解除键，或点「解除保护」并验证 Windows 账户密码。已锁屏时先解锁 Windows。"),
        ]
    if step == 1:
        return [
            ("可跳过邮箱", "没有邮箱也能在本机保护电脑。需要邮件告警和远程应答时，在「设置」中添加邮箱。"),
            ("发送和接收", "在邮箱中开启 SMTP 和 IMAP，生成授权码。其他服务器地址可在账户设置中填写。"),
            ("允许回复的地址", "从白名单内的邮箱回复到应答邮箱。保存后可发送测试邮件，并检查收件箱。"),
        ]
    if step == 2:
        return [
            ("允许的操作", "本机解锁会确认有效期内的报警并撤防。远程确认请直接回复原报警邮件，只填 4–8 位数字口令。"),
            ("取消关机", "用数字口令回复本轮关机预警。回复报警只确认该事件，不能取消关机或解锁电脑。"),
            ("修改口令", "在设置中输入新口令并验证 Windows 账户密码。邮箱授权码和 Windows Hello PIN 均不能替代账户密码。"),
        ]
    if step == 3:
        return [
            ("本机解除键", "按一次即可在桌面解除保护，默认 Delete。设置后不会显示具体按键。"),
            ("选择按键", "建议选不常用的键。Ctrl/Alt/Shift/Win 不能单独使用。按其他键可能触发报警。"),
            ("锁屏时", "锁屏后请用 Windows 密码解锁。邮件口令和本机解除键均不能解锁 Windows。"),
        ]
    if step == 4:
        grace = max(0, int(cfg.get("grace_seconds", 30)))
        if cfg.get("dry_run"):
            locking = "当前为隔离演练，不执行真实发信、锁屏或关机。"
        elif not cfg.get("lock_enabled", True):
            locking = "真实锁屏已关闭。邮件和关机设置独立生效。"
        elif cfg.get("lock_on_alarm", False):
            locking = "报警后立即锁屏。请用 Windows 解锁。"
        else:
            locking = "告警后 %d 秒内未应答将锁屏。" % int(cfg.get("T2_seconds", 600))
        if cfg.get("shutdown_enabled", False):
            shutdown = ("关机兜底已开启：%d 秒内累计 %d 次符合规则的登录失败后，进入 %d 秒豁免期；"
                        "未及时取消可能关机并影响未保存工作。本人解锁或有效回复本轮预警可取消本次关机。" % (
                            int(cfg.get("shutdown_failed_window_seconds", 600)),
                            int(cfg.get("shutdown_after_failed_logons", 4)),
                            int(cfg.get("shutdown_grace_seconds", 30))))
        else:
            shutdown = "关机兜底已关闭。"
        enabled = [label for key, label in (("capture_on_alarm", "屏幕截图"), ("capture_webcam", "尝试摄像头抓拍"))
                   if cfg.get(key, False)]
        images = ("报警时启用" + "和".join(enabled) + "，并可随告警邮件发给配置的收件人。"
                  if enabled else "告警取证已关闭，不因告警抓取屏幕或摄像头图片。")
        return [
            ("当前离开时间：%d 秒" % grace, "选「立即警戒」可跳过倒计时。"),
            ("当前锁屏策略", locking), ("当前关机兜底", shutdown),
            ("现场图片与收件人", images + " 相机不可用时可能没有照片。图片保存在本机证据目录。"),
            ("需要调整时", "解除保护后可在设置中修改。"),
        ]
    if step == 5:
        return [
            ("开始前检查", preparation_status(
                mail_info or {}, code_confirmed, test_status,
                local_key_confirmed=bool(cfg.get("local_disarm_key")))),
            ("离开前", "检查锁屏、关机和抓拍设置。只豁免可信设备。"),
            ("立即警戒", "跳过本次倒计时。已开启黑屏伪装时，屏幕会同时变黑。"),
            ("关闭窗口不等于解除保护", "回到电脑后先解除保护，在总览确认状态。"),
        ]
    raise ValueError("invalid guide step")


def fill_sections(parent, content):
    """Add wrapped, resize-aware task descriptions to an existing scrollable page."""
    for title, body in content:
        box = ttk.LabelFrame(parent, text=title, padding=12)
        box.pack(fill="x", padx=12, pady=7)
        label = ttk.Label(box, text=body, wraplength=510, justify="left", anchor="w")
        label.pack(fill="x")
        label.bind("<Configure>", lambda event, item=label:
                   item.configure(wraplength=max(180, event.width)))


class GuideDialog(tk.Toplevel):
    """Replayable reference: navigation and closing have no side effects."""
    def __init__(self, master, context, fit_window):
        super().__init__(master)
        self.title("哨兵 · 使用指南")
        fit_window(self, 760, 680, 560, 420)
        self.context = context
        self.step = 0
        self.transient(master)
        top = ttk.Frame(self, padding=16)
        top.pack(fill="x")
        ttk.Label(top, text="使用指南", font=("Microsoft YaHei UI", 16, "bold")).pack(anchor="w")
        self.step_label = ttk.Label(top)
        self.step_label.pack(anchor="w", pady=(7, 0))
        footer = ttk.Frame(self, padding=14)
        footer.pack(side="bottom", fill="x")
        ttk.Button(footer, text="关闭指南", command=self.destroy).pack(side="left")
        self.next_button = ttk.Button(footer, text="下一步", command=self.next)
        self.next_button.pack(side="right")
        self.back_button = ttk.Button(footer, text="上一步", command=self.back)
        self.back_button.pack(side="right", padx=8)
        frame = ttk.Frame(self, padding=(16, 0))
        frame.pack(fill="both", expand=True)
        self.body = tk.Text(frame, wrap="word", padx=14, pady=8, relief="flat",
                            font=("Microsoft YaHei UI", 11), background="#f4f6f8",
                            foreground="#253746", takefocus=True)
        scrollbar = ttk.Scrollbar(frame, orient="vertical", command=self.body.yview)
        scrollbar.pack(side="right", fill="y")
        self.body.configure(yscrollcommand=scrollbar.set)
        self.body.pack(fill="both", expand=True)
        self.body.tag_configure("heading", font=("Microsoft YaHei UI", 12, "bold"), spacing1=12, spacing3=5)
        self.body.tag_configure("copy", spacing3=12)
        self.body.bind("<Tab>", lambda e: self._move_focus(e, False))
        self.body.bind("<Shift-Tab>", lambda e: self._move_focus(e, True))
        self.protocol("WM_DELETE_WINDOW", self.destroy)
        self.bind("<Escape>", lambda _e: self.destroy())
        self.show()
        self.next_button.focus_set()

    @staticmethod
    def _move_focus(event, backwards):
        target = event.widget.tk_focusPrev() if backwards else event.widget.tk_focusNext()
        target.focus_set()
        return "break"

    def show(self):
        cfg, mail_info, confirmed, tested = self.context()
        self.step_label.configure(text="%d / %d  %s" % (
            self.step + 1, len(STEP_TITLES), STEP_TITLES[self.step]))
        self.body.configure(state="normal")
        self.body.delete("1.0", "end")
        for title, body in sections(self.step, cfg, mail_info, confirmed, tested):
            self.body.insert("end", title + "\n", "heading")
            self.body.insert("end", body + "\n", "copy")
        self.body.configure(state="disabled")
        self.body.yview_moveto(0)
        self.back_button.configure(state="disabled" if self.step == 0 else "normal")
        self.next_button.configure(text="完成阅读" if self.step == len(STEP_TITLES) - 1 else "下一步")

    def next(self):
        if self.step == len(STEP_TITLES) - 1:
            self.destroy()
            return
        self.step += 1
        self.show()

    def back(self):
        self.step = max(0, self.step - 1)
        self.show()
