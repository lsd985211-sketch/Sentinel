"""Incremental, read-only JSONL consumer for the current file and one rotation."""
import hashlib
import json
import os
from pathlib import Path


def _anchor(f, offset):
    f.seek(max(0, offset - 192))
    return hashlib.sha256(f.read(min(offset, 192))).hexdigest()


def records(feed: Path, cursor: dict):
    # Producer atomically replaces even on append, so inode alone is insufficient.
    # Resume only at a confirmed line boundary. On recovery, the caller also
    # de-duplicates by time and record ID. A stopped generator retries its last row.
    for path in (feed.with_name(feed.name + '.1'), feed):
        key = path.name
        try:
            stat = path.stat()
        except FileNotFoundError:
            continue
        stamp = [stat.st_ino, stat.st_mtime_ns, stat.st_size]
        prev = cursor.get(key) or {}
        if prev.get('stamp') == stamp and prev.get('offset') == stat.st_size:
            continue
        with path.open('rb') as f:
            actual = os.fstat(f.fileno())
            stamp = [actual.st_ino, actual.st_mtime_ns, actual.st_size]
            pos = prev.get('offset', 0)
            if not (isinstance(pos, int) and 0 < pos <= actual.st_size
                    and _anchor(f, pos) == prev.get('anchor')):
                pos = 0
            f.seek(pos)
            try:
                while pos < actual.st_size:
                    line = f.readline(actual.st_size - pos)
                    if not line.endswith(b'\n'):
                        break
                    try:
                        item = json.loads(line)
                    except (ValueError, RecursionError):
                        item = None
                    if isinstance(item, dict) and item.get('ts'):
                        yield item
                    else:
                        cursor['invalid'] = cursor.get('invalid', 0) + 1
                    pos += len(line)
            finally:
                cursor[key] = dict(stamp=stamp, offset=pos, anchor=_anchor(f, pos))

