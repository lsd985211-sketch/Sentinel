"""Window activation and change notification. No protection or configuration writes."""
from __future__ import annotations
import ctypes as ct
from ctypes import wintypes as wt
import os
import sys
import threading
import hashlib

kernel = ct.WinDLL("kernel32", use_last_error=True)

def _win(name, result, *args):
    fn = getattr(kernel, name)
    fn.restype, fn.argtypes = result, args
    return fn

_event = _win("CreateEventW", wt.HANDLE, wt.LPVOID, wt.BOOL, wt.BOOL, wt.LPCWSTR)
_set = _win("SetEvent", wt.BOOL, wt.HANDLE)
_close = _win("CloseHandle", wt.BOOL, wt.HANDLE)
_wait = _win("WaitForMultipleObjects", wt.DWORD, wt.DWORD, ct.POINTER(wt.HANDLE), wt.BOOL, wt.DWORD)
_watch = _win("FindFirstChangeNotificationW", wt.HANDLE, wt.LPCWSTR, wt.BOOL, wt.DWORD)
_rearm = _win("FindNextChangeNotification", wt.BOOL, wt.HANDLE)
_end_watch = _win("FindCloseChangeNotification", wt.BOOL, wt.HANDLE)
_INVALID = ct.c_void_p(-1).value


class DesktopEvents:
    """One auto-reset event per interactive session, executable and data directory."""
    def __init__(self, directory):
        self.directory = os.path.normcase(os.path.abspath(directory))
        identity = os.path.normcase(os.path.abspath(sys.executable)) + "|" + self.directory
        self.name = "Local\\Sentinel.Console." + hashlib.sha256(identity.encode()).hexdigest()[:32]
        self.activate = self.stop = self.change = None
        self.thread = None
        self.passive = False
        self.closing = threading.Event()

    def claim(self):
        ct.set_last_error(0)
        handle = _event(None, False, False, self.name)
        exists = ct.get_last_error() == 183
        if not handle:
            # A broken notification channel must not lock out the real console.
            return True
        if exists:
            notified = _set(handle)
            _close(handle)
            return not notified
        self.activate = handle
        return True

    def start(self, root):
        if self.thread is not None:
            return
        self.stop = _event(None, True, False, None)
        if not self.stop:
            return
        # Only direct children (state, settings and mailbox files). Large evidence
        # trees and log writes never trigger a refresh of the overview.
        watch = _watch(self.directory, False, 0x01 | 0x08 | 0x10)
        self.change = None if watch in (None, _INVALID) else watch
        self.thread = threading.Thread(target=self._wait, args=(root,), name='ConsoleEvents', daemon=True)
        self.thread.start()

    def _wait(self, root):
        try:
            while not self.closing.is_set():
                handles = [h for h in (self.stop, self.activate, self.change) if h]
                vector = (wt.HANDLE * len(handles))(*handles)
                index = _wait(len(handles), vector, False, 0xffffffff)
                if index == 0 or index >= len(handles):
                    break
                if handles[index] == self.activate:
                    root.event_generate("<<SentinelActivate>>", when="tail")
                else:
                    if not _rearm(self.change):
                        _end_watch(self.change)
                        self.change = None
                    # The regular timer handles live countdowns while armed.
                    if not self.passive and not self.closing.is_set():
                        root.event_generate("<<SentinelChanged>>", when="tail")
        except (RuntimeError, OSError):
            pass
        except Exception:
            # Tk tears the interpreter down before the worker during a close.
            if not self.closing.is_set():
                raise
        finally:
            self._release()

    def _release(self):
        if self.change:
            _end_watch(self.change)
            self.change = None
        for field in ("activate", "stop"):
            handle = getattr(self, field)
            setattr(self, field, None)
            if handle:
                _close(handle)

    def close(self):
        if self.closing.is_set():
            return
        self.closing.set()
        if self.thread is None:
            self._release()
        elif self.stop:
            _set(self.stop)
