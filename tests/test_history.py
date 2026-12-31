"""Read-only, cross-session history regressions; no real data or network."""
import json
import unittest
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


class HistoryTests(unittest.TestCase):
    def setUp(self):
        from sentinel_history import HistoryReader
        self.tmp = TemporaryDirectory(prefix='sentinel-history-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.reader = HistoryReader(self.root)

    def write(self, session, rows):
        path = self.root / session / 'events.jsonl'
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('\n'.join(json.dumps(row) for row in rows) + '\n', encoding='utf-8')
        return path

    def test_default_then_progressive_then_all_has_no_missing_sessions(self):
        for i in range(8):
            self.write('ARM-%02d' % i, [dict(kind='armed', ts='2026-12-01T12:00:00+08:00')])
        latest = self.reader.page('ARM-07')
        self.assertEqual(latest['sessions'], ['ARM-07'])
        self.assertEqual(latest['total'], 8)
        expanded = self.reader.page('ARM-07', 6)
        self.assertEqual(len(expanded['groups']), 6)
        full = self.reader.page('ARM-07', None)
        self.assertEqual(len(full['groups']), 8)
        self.assertEqual(len(set(full['sessions'])), 8)
        self.assertFalse(full['more'])

    def test_current_empty_session_does_not_hide_older_arrivals_when_expanded(self):
        self.write('ARM-02', [])
        self.write('ARM-01', [dict(kind='event', event_kind='device', action='arrival', name='USB-A')])
        self.assertEqual(self.reader.page('ARM-02')['groups'][0]['records'], [])
        full = self.reader.page('ARM-02', None)
        self.assertEqual(full['groups'][1]['records'][0]['name'], 'USB-A')

    def test_entire_log_is_read_including_events_before_128kb_and_400_lines(self):
        rows = [dict(kind='device', action='arrival', name='USB-early')]
        rows += [dict(kind='internal', value='x' * 400) for _ in range(600)]
        self.write('ARM-01', rows)
        page = self.reader.page('ARM-01')
        self.assertEqual(len(page['groups'][0]['records']), 601)
        self.assertEqual(page['groups'][0]['records'][0]['name'], 'USB-early')

    def test_cache_reuses_unchanged_files_and_detects_append_to_old_session(self):
        self.write('ARM-02', [dict(kind='armed')])
        path = self.write('ARM-01', [dict(kind='armed')])
        self.reader.page('ARM-02', None)
        from unittest import mock
        with mock.patch.object(Path, 'open', wraps=Path.open) as opened:
            self.reader.page('ARM-02', None)
            opened.assert_not_called()
        with path.open('a', encoding='utf-8') as out:
            out.write(json.dumps(dict(kind='mail_resent')) + '\n')
        page = self.reader.page('ARM-02', None)
        self.assertEqual(len(page['groups'][1]['records']), 2)

    def test_bad_lines_and_unreadable_file_are_reported_without_losing_other_sessions(self):
        path = self.write('ARM-02', [dict(kind='armed')])
        with path.open('a', encoding='utf-8') as out:
            out.write('invalid-json\n[]\n')
        older = self.write('ARM-01', [dict(kind='armed')])
        from unittest import mock
        original = Path.open
        def opened(path, *a, **kw):
            if path == older:
                raise PermissionError('denied')
            return original(path, *a, **kw)
        with mock.patch.object(Path, 'open', new=opened):
            page = self.reader.page('ARM-02', None)
        self.assertEqual(page['invalid_lines'], 2)
        self.assertEqual(len(page['errors']), 1)
        self.assertEqual(len(page['groups'][0]['records']), 1)
