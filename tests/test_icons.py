from pathlib import Path
from PIL import Image
import unittest

ROOT = Path(__file__).resolve().parents[1]


class IconTests(unittest.TestCase):
    def test_windows_sizes(self):
        for name in ("sentinel", "setup"):
            with Image.open(ROOT / "icons" / (name + ".ico")) as icon:
                for n in (16, 20, 24, 28, 32, 36, 40, 48, 60, 64, 72, 80, 96, 128, 256):
                    with self.subTest(name=name, size=n):
                        self.assertIn((n, n), icon.ico.sizes())
                        img = icon.ico.getimage((n, n))
                        self.assertEqual(img.mode, "RGBA")
                        self.assertEqual(img.getpixel((0, 0))[3], 0)
                        self.assertGreater(img.getpixel((n // 2, n // 2))[3], 240)

    def test_installer_is_distinct_at_small_sizes(self):
        with Image.open(ROOT / "icons/sentinel.ico") as app, Image.open(ROOT / "icons/setup.ico") as setup:
            for n in (16, 24, 48, 256):
                def gold(image):
                    return sum(1 for r, g, b, a in image.ico.getimage((n,n)).get_flattened_data()
                               if r > 210 and r > g > b + 50 and a > 150)
                self.assertEqual(gold(app), 0)
                self.assertGreater(gold(setup), n*n*.09)

    @unittest.skipUnless(__import__("sys").platform == "win32", "Windows desktop")
    def test_window_uses_both_system_icon_sizes(self):
        import ctypes as ct
        import tkinter as tk
        from tk_fixture import interpreter
        from sentinel_console import _use_windows_icons

        window = tk.Toplevel(interpreter())
        handles = {}
        user = ct.windll.user32
        try:
            window.geometry("80x40+0+0")
            _use_windows_icons(window, handles)
            window.update()
            hwnd = ct.c_void_p(int(window.wm_frame(), 0))
            for kind, metric in ((0, 49), (1, 11)):
                expected = handles[user.GetSystemMetrics(metric)]
                self.assertTrue(expected)
                self.assertEqual(user.SendMessageW(hwnd, 0x7f, kind, 0), expected)
        finally:
            window.destroy()
            for handle in handles.values():
                if handle:
                    user.DestroyIcon(ct.c_void_p(handle))
