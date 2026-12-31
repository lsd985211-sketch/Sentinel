"""Per-arm blackout lease. Never owns or terminates the standalone BlackScreen.

The helper needs a live stdin lease, exits on EOF/lease expiry, and has its own
brightness-restoring worker. One attempt per arm session prevents flashing loops.
Only the known helper's foreground transition is exempt; input is never exempt.
"""
from __future__ import annotations

import ctypes
import os
import subprocess
import threading
import time
from pathlib import Path

import sentinel_common as sc
import sentinel_paths as paths


def helper_path() -> Path:
    return paths.exe_dir() / 'SentinelBlackout.exe' if paths.is_frozen() else paths.script_dir() / 'build' / 'dist' / 'Sentinel' / 'SentinelBlackout.exe'


_SHELL_PROCS = {'searchhost.exe', 'startmenuexperiencehost.exe', 'shellexperiencehost.exe'}
_SHELL_CLASSES = {'XamlExplorerHostIslandWindow', 'MultitaskingViewFrame', 'Windows.UI.Core.CoreWindow'}


def is_shell_flyout(name: str, cls: str = '') -> bool:
    """Windows 11 开始菜单/搜索等 Shell 面板会压在全屏置顶窗口之上。"""
    name = (name or '').lower()
    if name in _SHELL_PROCS:
        return True
    return name == 'explorer.exe' and cls in _SHELL_CLASSES


def status(session: str) -> dict:
    doc = sc.read_json(sc.SENTINEL_DIR / 'blackout-status.json', default={}) or {}
    return doc if doc.get('session') == session else {}


def grace_seconds(state: dict, config: dict) -> int:
    """黑屏伪装要等多久：勾选“立即进入警备”时必须跳过离开倒计时。

    判定线程（judge）已经在 immediate_arm 时把宽限期按 0 处理，黑屏线程
    必须用同一口径，否则会出现“已经立即警备，但黑屏仍等 30 秒”的割裂。
    """
    if state.get('immediate_arm'):
        return 0
    try:
        return max(0, int(config.get('grace_seconds', 30)))
    except (TypeError, ValueError):
        return 30


class Blackout:
    def __init__(self, core):
        self.core = core
        self.proc = None
        self.pid = 0
        self.previous_pid = 0
        self.return_until = 0.0
        self.visible = False
        self.attempted = False
        self.disabled = threading.Event()
        self.wake = threading.Event()
        self.lock = threading.RLock()
        self.thread = None
        self.phase = 'waiting'
        self.reason = ''
        self._preflight_failures = 0
        self._dismiss_at = 0.0
        self._dismiss_reset = 0.0
        self._dismiss_count = 0

    def _publish(self, phase, reason=''):
        if (phase, reason) == (self.phase, self.reason):
            return
        self.phase, self.reason = phase, reason
        try:
            sc.write_json_atomic(sc.SENTINEL_DIR / 'blackout-status.json', {
                'session': self.core.session, 'ts': sc.iso(), 'phase': phase,
                'reason': reason, 'pid': self.pid, 'owner_pid': os.getpid(),
                'attempted': self.attempted,
            })
            sc.record_event(self.core.session, 'blackout_' + phase, reason=reason)
        except Exception:
            pass  # Display failures must not interrupt protection.

    def owns(self, pid):
        # Keep identity for already queued events after the helper exits.
        return bool(self.pid and pid == self.pid and self.proc is not None and
                    (self.proc.poll() is None or time.monotonic() < self.return_until))

    def foreground_exempt(self, pid):
        return self.owns(pid) or bool(pid and pid == self.previous_pid and time.monotonic() < self.return_until)

    def _shell_flyout_foreground(self) -> bool:
        try:
            from sentinel_core import foreground_process, user32
            name, _pid = foreground_process(fresh=True)
            cls = ''
            if name.lower() == 'explorer.exe':
                hwnd = user32.GetForegroundWindow()
                buf = ctypes.create_unicode_buffer(256)
                if hwnd and user32.GetClassNameW(hwnd, buf, 256):
                    cls = buf.value
            return is_shell_flyout(name, cls)
        except Exception:
            return False

    def _dismiss_shell_flyout(self) -> None:
        """黑屏已可见但 Shell 面板仍在上面时，用一次 Esc 让出来（有节流和次数上限）。"""
        now = time.monotonic()
        if now - self._dismiss_at < 0.5:
            return
        self._dismiss_at = now
        if now > self._dismiss_reset:
            self._dismiss_reset = now + 3.0
            self._dismiss_count = 0
        if self._dismiss_count >= 4 or not self._shell_flyout_foreground():
            return
        self._dismiss_count += 1
        self.core.send_escape()

    def start(self):
        if not self.core.config.get('blackout_on_arm', False):
            return
        if os.environ.get('SENTINEL_DRY_RUN') == '1':
            self._publish('skipped', 'dry_run')
            return
        self.thread = threading.Thread(target=self._run, name='blackout-lease', daemon=True)
        self.thread.start()

    def _send(self, line):
        with self.lock:
            if self.proc and self.proc.poll() is None and self.proc.stdin:
                self.proc.stdin.write(line + '\n')
                self.proc.stdin.flush()

    def _read(self, proc):
        try:
            for line in proc.stdout:
                with self.lock:
                    if line.strip() == 'VISIBLE' and not self.disabled.is_set():
                        self.visible = True
                        self._publish('active')
                        self._dismiss_shell_flyout()
                    elif line.startswith('EXIT '):
                        self.reason = line.strip()[5:]
                        self.return_until = time.monotonic() + 1.0
        except (OSError, ValueError):
            pass

    def _launch(self):
        with self.lock:
            if self.disabled.is_set():
                return
            self.attempted = True
            self._publish('starting')
            from sentinel_core import foreground_process
            self.previous_pid = foreground_process(fresh=True)[1]
            self.proc = subprocess.Popen([str(helper_path()), '--managed'],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                text=True, encoding='ascii', bufsize=1, creationflags=0x08000000)
            self.pid = self.proc.pid  # Register BEFORE allowing helper to show a window.
            threading.Thread(target=self._read, args=(self.proc,), daemon=True).start()
            self._send('START')

    def _run(self):
        try:
            prior = status(self.core.session)
            if prior.get('attempted'):
                self.attempted = True
                self._publish('skipped', 'already_attempted')
                return
            disk = sc.load_state()
            self._publish('waiting', 'immediate' if disk.get('immediate_arm') else 'grace')
            last_ping = 0.0
            started = 0.0
            while not self.disabled.wait(0.2):
                if self.wake.is_set():
                    self.stop('input')
                    return
                disk = sc.load_state()
                if not disk.get('armed') or disk.get('session') != self.core.session or self.core._stop.is_set():
                    self.stop('disarmed')
                    return
                if disk.get('locked') or self.core.state.get('locked') or self.core._has_open_incident():
                    self.stop('alarm_or_lock')
                    return
                if self.proc is not None:
                    rc = self.proc.poll()
                    if rc is not None:
                        self.visible = False
                        self.return_until = time.monotonic() + 1.0
                        self._publish('ended' if rc == 0 else 'failed', self.reason or 'exit_%s' % rc)
                        return
                    if not self.visible and time.monotonic() - started > 5:
                        self.stop('startup_timeout')
                        self._publish('failed', 'startup_timeout')
                        return
                    brain = sc.parse_iso(self.core._last_brain_ts)
                    if not brain or (sc.now() - brain).total_seconds() > 60:
                        self.stop('core_unresponsive')
                        self._publish('failed', 'core_unresponsive')
                        return
                    if self.visible:
                        self._dismiss_shell_flyout()
                    if time.monotonic() - last_ping >= 1:
                        self._send('PING')
                        last_ping = time.monotonic()
                    continue
                self._publish('waiting', 'immediate' if disk.get('immediate_arm') else 'grace')
                armed_at = sc.parse_iso(disk.get('armed_at'))
                if not armed_at:
                    self._publish('failed', 'missing_armed_at')
                    return
                wait = grace_seconds(disk, self.core.config)
                if wait and (sc.now() - armed_at).total_seconds() < wait:
                    continue
                # No black screen if input capture failed or the desktop is uncertain.
                # 启动瞬间探测偶发失败时短暂重试，避免“这一次永远没有黑屏”。
                if len(self.core._hooks) != 2 or self.core._probe_locked() is not False:
                    self._preflight_failures += 1
                    if self._preflight_failures < 10:
                        continue
                    self._publish('skipped', 'desktop_or_hooks_unavailable')
                    return
                self._launch()
                started = time.monotonic()
        except Exception as exc:
            self.stop('helper_error')
            self._publish('failed', type(exc).__name__)

    def stop(self, reason='stopped') -> bool:
        """Bounded removal before capture/lock; never kills the restoration worker."""
        self.disabled.set()
        with self.lock:
            proc = self.proc
            self.return_until = time.monotonic() + 1.0
            if proc and proc.poll() is None:
                try:
                    self._send('STOP')
                    proc.wait(timeout=0.35)
                except Exception:
                    try:
                        proc.kill()  # Handle-bound, not a process-name or tree kill.
                        proc.wait(timeout=0.2)
                    except Exception:
                        self._publish('failed', 'stop_timeout')
                        return False
            self.visible = False
            if proc and proc.stdin:
                try:
                    proc.stdin.close()
                except OSError:
                    pass
            if self.core.config.get('blackout_on_arm', False):
                self._publish('ended', reason)
            return True
