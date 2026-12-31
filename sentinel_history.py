"""Read-only session history with complete logs and per-file invalidation.

The UI chooses how many sessions to expand. No database or new collector is
needed: the original event files remain the source of truth.
"""
from collections import OrderedDict
import json
from pathlib import Path


class HistoryReader:
    def __init__(self, root):
        self.root = Path(root)
        self._cache = OrderedDict()
        self._cache_bytes = 0
        self._revision = 0
        self._views = {}

    def sessions(self, current=''):
        names = sorted((p.parent.name for p in self.root.glob('*/events.jsonl') if p.is_file()), reverse=True)
        if current and Path(current).name == current and current not in ('.', '..'):
            names = [current] + [name for name in names if name != current]
        return names

    @staticmethod
    def _fingerprint(path):
        stat = path.stat()
        return stat.st_mtime_ns, stat.st_ino, stat.st_size, stat.st_ctime_ns

    def _read(self, session):
        path = self.root / session / 'events.jsonl'
        try:
            fingerprint = self._fingerprint(path)
            cached = self._cache.get(session)
            if cached and cached[0] == fingerprint:
                self._cache.move_to_end(session)
                return cached[1], cached[2], ''
            rows, invalid = [], 0
            with path.open('rb') as stream:
                # A file is appendable only while its identity and last complete
                # boundary match. An unfinished line must be read again.
                if cached and cached[0][1] == fingerprint[1] and fingerprint[2] > cached[0][2]:
                    offset, anchor, size, errors = cached[3:]
                    stream.seek(max(0, offset - len(anchor)))
                    if stream.read(len(anchor)) == anchor:
                        rows, invalid = cached[1][:size], errors
                        stream.seek(offset)
                    else:
                        stream.seek(0)
                offset, size, errors = stream.tell(), len(rows), invalid
                decode = json.JSONDecoder().decode
                remaining = fingerprint[2] - offset
                carry = b""
                while remaining > 0:
                    block = stream.read(min(512 * 1024, remaining))
                    if not block:
                        break
                    remaining -= len(block)
                    joined = carry + block
                    boundary = joined.rfind(b"\n") + 1
                    if not boundary:
                        carry = joined
                        continue
                    carry = joined[boundary:]
                    text = joined[:boundary].decode("utf-8" if offset else "utf-8-sig", errors="replace")
                    for line in text.split("\n"):
                        if not line.strip():
                            continue
                        try:
                            record = decode(line)
                            if not isinstance(record, dict):
                                raise ValueError("not an event object")
                            rows.append(record)
                        except (ValueError, RecursionError):
                            invalid += 1
                    offset += boundary
                    size, errors = len(rows), invalid
                if carry.strip():
                    try:
                        record = decode(carry.decode("utf-8" if offset else "utf-8-sig"))
                        if not isinstance(record, dict):
                            raise ValueError("not an event object")
                        rows.append(record)
                    except (ValueError, RecursionError):
                        invalid += 1
                stream.seek(max(0, offset - 128))
                anchor = stream.read(min(offset, 128))
            self._revision += 1
            if cached:
                self._cache_bytes -= cached[0][2]
            self._cache_bytes += fingerprint[2]
            self._cache[session] = (fingerprint, rows, invalid, offset, anchor, size, errors)
            self._cache.move_to_end(session)
            # Byte budget refers to file size, not the size of Python objects.
            while len(self._cache) > 128 or (len(self._cache)>1 and self._cache_bytes > 32*1024*1024):
                _, old = self._cache.popitem(last=False)
                self._cache_bytes -= old[0][2]
            return rows, invalid, ''
        except (FileNotFoundError, OSError) as exc:
            old = self._cache.pop(session, None)
            if old:
                self._cache_bytes -= old[0][2]
                self._revision += 1
            error = '' if isinstance(exc, FileNotFoundError) else '%s: %s' % (session, type(exc).__name__)
            return [], 0, error

    @property
    def revision(self):
        return self._revision

    def projected_page(self, current, count, panel, context, project):
        """Reuse per-session display rows even when their raw JSON has been evicted.

        Only keep the latest projection per panel. A changed filter or device
        name mapping invalidates it. Never publish a partially rebuilt view.
        """
        if panel not in ("devices", "events"):
            raise ValueError("unknown history panel")
        previous, cached, flat = self._views.get(panel, (None, {}, None))
        if previous != context:
            cached = {}
        sessions = self.sessions(current)
        selected = sessions if count is None else sessions[:count]
        parts, errors, invalid = {}, [], 0
        changed = flat is None or list(cached) != selected
        for session in selected:
            part = cached.get(session)
            if part is not None and part[0] is not None:
                try:
                    if part[0] == self._fingerprint(self.root / session / "events.jsonl"):
                        parts[session] = part
                        invalid += part[1]
                        continue
                except OSError:
                    pass  # _read reports missing/unreadable logs and drops stale data.
            records, bad, error = self._read(session)
            changed = True
            invalid += bad
            if error:
                errors.append(error)
            raw = self._cache.get(session)
            stamp = raw[0] if raw else None
            group = dict(session=session, records=records)
            parts[session] = (stamp, bad, project({"groups": [group]}))
        if changed:
            flat = [row for _, _, rows in parts.values() for row in rows]
        self._views[panel] = context, parts, flat
        return flat, dict(sessions=selected, shown=len(selected), total=len(sessions),
                          more=len(selected) < len(sessions), invalid_lines=invalid, errors=errors)

    def page(self, current='', count=1):
        if count is not None and (not isinstance(count, int) or count < 1):
            raise ValueError('history count must be positive or None')
        sessions = self.sessions(current)
        selected = sessions if count is None else sessions[:count]
        groups, errors, invalid = [], [], 0
        for session in selected:
            records, bad, error = self._read(session)
            groups.append(dict(session=session, records=records))
            invalid += bad
            if error:
                errors.append(error)
        return dict(sessions=selected, groups=groups, shown=len(selected),
                    total=len(sessions), more=len(selected) < len(sessions),
                    invalid_lines=invalid, errors=errors)
