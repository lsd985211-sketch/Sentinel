# <img src="icons/sentinel.svg" width="36" height="36" align="absmiddle" alt=""> 哨兵

离开 Windows 电脑前，打开哨兵。警戒期间有人动了键鼠、接入新设备，或尝试登录，哨兵会记录活动，并按你的设置锁屏或发邮件提醒。**不配置邮箱也能在本机使用。**

**[下载最新版（Windows x64）](https://github.com/lsd985211-sketch/Sentinel/releases/latest)**　·　[使用指南](docs/usage.md)　·　[更新记录](https://github.com/lsd985211-sketch/Sentinel/releases)　·　[反馈问题](https://github.com/lsd985211-sketch/Sentinel/issues)

## 离开前启用，回来后解除

点**启用保护**，确认后默认有 30 秒离开座位。想跳过倒计时，选**立即警戒**。关闭控制台后，保护仍在继续。

<details open>
<summary>控制台演示 · 从未启用到进入警戒（示例数据，仅展示倒计时最后 3 秒）</summary>

<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="docs/demo/guard.png">
  <img src="docs/demo/overview.gif" width="680" alt="总览页从未启用保护切换到离开倒计时，倒计时结束后显示本机解除键和解除保护按钮">
</picture>

</details>

回来时，屏幕还没锁就先按本机解除键（默认 <kbd>Delete</kbd>）。**已经锁屏时，请正常解锁 Windows**，哨兵会自动解除保护。[查看其他解除方式](docs/usage.md#启用与解除)

## 查一查刚接入的设备

打开**设备**，在“当前连接”里输入设备名，核对实际功能和豁免状态。想知道离开期间接入过什么，切到**历史接入**。

<details open>
<summary>设备演示 · 搜索“键盘”，确认办公键盘已豁免（示例数据）</summary>

<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="docs/demo/devices.png">
  <img src="docs/demo/lookup.gif" width="680" alt="设备列表从四项筛选到办公键盘一项，右侧显示已豁免">
</picture>

</details>

只给确认过的设备设置豁免。电脑唤醒时，哨兵会核对移动硬盘的断开与恢复记录，减少重复报警。[设备识别与睡眠唤醒](docs/usage.md#设备与睡眠唤醒)

## 收到邮件后怎么处理

| 你想做什么 | 操作 |
| --- | --- |
| 确认这一次报警 | 用独立数字口令回复对应的报警邮件。电脑仍处于保护中。 |
| 取消这一次关机 | 回复本轮**关机预警**邮件。回复普通报警邮件不能取消关机。 |
| 解锁并结束保护 | 在电脑上解锁 Windows。邮件口令不能远程解锁。 |

远程应答需要先配置邮箱和口令。可以在设置中[发送测试邮件](docs/usage.md#邮件与远程应答)，不用触发真实报警。

## 安装与隐私

支持 Windows 10 / 11 x64。[下载安装包](https://github.com/lsd985211-sketch/Sentinel/releases/latest)后按提示授予管理员权限，无需另装 Python。安装包未签名，Windows 可能提示未知发布者。

截图、拍照和多次登录失败后关机默认关闭。启用取证和邮件通知后，截图或照片可能作为附件发给指定收件人。[安装选项](docs/usage.md#安装与升级) · [数据与隐私](docs/usage.md#数据与隐私) · [关机条件](docs/usage.md#关机与登录前保护)

## 开发与许可

哨兵使用 Python 和 Tkinter 构建控制台，通过 Windows 计划任务运行后台组件。

[构建与测试](BUILD.md) · [第三方组件](notices/README.txt) · [AGPL-3.0-or-later](LICENSE)
