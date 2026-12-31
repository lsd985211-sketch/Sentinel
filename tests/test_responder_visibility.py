"""Exercise the real Tk window without network, credentials or focus stealing."""
import tkinter as tk
import unittest
from unittest.mock import patch
from tk_fixture import interpreter
import sentinel_responder as responder


class ResponderVisibility(unittest.TestCase):
    def test_hidden_until_first_incident_and_hidden_after_resolution(self):
        root = tk.Toplevel(interpreter())
        self.addCleanup(root.destroy)
        mapped = []
        root.bind("<Map>", lambda e: mapped.append(True) if e.widget is root else None)
        app = responder.Responder()
        with patch.object(tk, "Tk", return_value=root), \
             patch.object(root, "mainloop"), patch.object(root, "after") as timer, \
             patch.object(app, "refresh"), patch.object(responder, "_force_foreground") as focus:
            app.run()
            root.update()
            self.assertFalse(mapped, "Startup must never show the responder, even briefly")
            self.assertFalse(root.winfo_ismapped())
            focus.assert_not_called()

            tick = timer.call_args.args[1]
            app.incidents = [dict(severity="S2", token="TEST", summary="test", seconds_left=30)]
            tick()
            root.update()
            self.assertTrue(mapped)
            self.assertTrue(root.winfo_viewable())
            focus.assert_called_once_with(root)

            app.incidents.clear()
            tick()
            root.update()
            self.assertFalse(root.winfo_ismapped())
            focus.assert_called_once_with(root)
