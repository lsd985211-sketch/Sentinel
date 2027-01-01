"""Reconcile storage interfaces only across a measured Windows sleep interval."""
import ctypes
import re

from sentinel_device_inventory import USB_DEVICE_GUID

# Port-based instance IDs (e.g. 6&...&0&3) cannot distinguish two identical sticks.
_SERIAL = re.compile(r'usb\\vid_[\da-f]{4}&pid_[\da-f]{4}\\[a-z0-9_.-]{4,}', re.I)


_tick = ctypes.WinDLL("kernel32").GetTickCount64
_tick.argtypes = []
_tick.restype = ctypes.c_ulonglong


def clocks():
    """Return cumulative sleep and working seconds, independent of calendar changes."""
    k = ctypes.windll.kernel32
    awake = ctypes.c_ulonglong()
    try:
        full_ms = _tick()
        if k.QueryUnbiasedInterruptTime(ctypes.byref(awake)) and _tick() - full_ms < 100:
            return full_ms / 1000 - awake.value / 1e7, awake.value / 1e7
    except (AttributeError, OSError):
        pass
    return None


def usb_parent(path):
    prefix = '\\\\?\\'
    suffix = '#{' + USB_DEVICE_GUID + '}'
    if path.startswith(prefix) and path.endswith(suffix):
        parent = path[len(prefix):-len(suffix)].replace('#', '\\')
        if _SERIAL.fullmatch(parent):
            return parent
    return ''


def storage(api):
    if api is None:
        return {}
    return {path.casefold(): row['id'].casefold() for path, row in api.storage_mapping().items()
            if _SERIAL.fullmatch(row.get('id', ''))}


class Resume:
    def __init__(self):
        self.previous = clocks()
        self.before = {}
        self.live = {}
        self.until = self.feed_until = 0
        self.removed = set()
        self.restored = set()
        self.awake = 0
        self.sleep_seconds = 0
        self.pending = []
        self.defer_until = 0

    def sample(self):
        sample = clocks()
        prev, self.previous = self.previous, sample
        if not sample or not prev:
            self.before.clear()
            self.feed_until = self.until = 0
            return False
        bias, self.awake = sample
        if bias - prev[0] < 1:
            if self.awake > self.until:
                self.before.clear()
            return False
        self.defer_until = 0
        self.sleep_seconds = bias - prev[0]
        self.before = self.live.copy()
        self.live = {}
        self.removed.clear()
        self.restored.clear()
        # Bound even a delayed first iteration by the last pre-sleep sample.
        self.until = prev[1] + 9
        self.feed_until = prev[1] + 30
        return True

    def wait_for_mapping(self, batch, mapping):
        """Hold only returning identities with an incomplete PnP snapshot.
        A different USB serial or volume always proceeds in this iteration.
        """
        if not self.before or self.awake > self.until:
            return batch
        ready = []
        for ev in batch:
            if ev.get('kind') == 'device' and ev.get('action') == 'arrival':
                path = str(ev.get('name') or '').casefold()
                parent = usb_parent(path)
                ambiguous = ((ev.get('cls') == 'volume' and path in self.before and not mapping.get(path))
                             or (ev.get('source') == 'wpd_poll' and parent in self.before.values()))
                if ambiguous:
                    if not self.defer_until:
                        self.defer_until = min(self.until, self.awake + 1.5)
                    # A stable volume in this batch lets us resolve the raw fallback now.
                    present = parent and any(x.get('cls') == 'volume' and x.get('action') == 'arrival'
                        and mapping.get(str(x.get('name') or '').casefold()) == parent for x in batch)
                    if not present and self.awake < self.defer_until and len(self.pending) < 32:
                        self.pending.append(ev)
                        continue
            ready.append(ev)
        return ready

    def reconcile(self, batch, mapping):
        """Return per-event identity and reason. Never suppress unknown/new volumes."""
        devices = [e for e in batch if e.get('kind') == 'device']
        result = {}
        for ev in devices:
            if ev.get('cls') != 'volume':
                continue
            path = str(ev.get('name') or '').casefold()
            if ev.get('action') == 'removal':
                self.live.pop(path, None)
                stamp = ev.get("sleep_bias")
                if path in self.before and (stamp is None or (
                        self.previous and abs(stamp - self.previous[0]) < 0.5)):
                    self.removed.add(path)
                continue
            if ev.get('action') != 'arrival':
                continue
            parent = mapping.get(path, '')
            if parent:
                self.live[path] = parent
            matched = (self.awake <= self.until and path in self.removed and parent
                       and self.before.get(path) == parent)
            # A second unplug/replug, even inside this window, is a new action.
            self.before.pop(path, None)
            self.removed.discard(path)
            if matched:
                self.restored.add(parent)
            result[id(ev)] = (parent, 'resume_volume' if matched else '')
        for ev in devices:
            if ev.get('cls') == 'portable' and ev.get('source') == 'wpd_poll':
                parent = usb_parent(str(ev.get('name') or '').casefold())
                if not parent or ev.get('action') != 'arrival':
                    continue
                # Only the raw fallback for a freshly verified volume can be redundant.
                matched = (self.awake <= self.until and parent in self.restored
                           and parent in mapping.values())
                result[id(ev)] = (parent, 'resume_usb' if matched else '')
                self.restored.discard(parent)
        return result
