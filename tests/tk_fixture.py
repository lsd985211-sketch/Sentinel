"""One Tcl interpreter per test process, with a fresh window per test."""
import atexit
import tkinter as tk

_owner = None


def interpreter():
    global _owner
    if _owner is None:
        _owner = tk.Tk()
        _owner.withdraw()
        atexit.register(_owner.destroy)
    return _owner
