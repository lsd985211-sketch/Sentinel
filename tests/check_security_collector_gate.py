import argparse
import json
import pathlib
import shutil
import subprocess
import tempfile

parser = argparse.ArgumentParser()
parser.add_argument('collector', type=pathlib.Path)
parser.add_argument('--only', default='')
args = parser.parse_args()
root = pathlib.Path(__file__).resolve().parent
cases = [
    ('packaged_owner_disarmed', 'packaged', None, None, False),
    ('legacy_disarmed', 'dev', {'armed': False}, None, False),
    ('explicit_disarmed', 'explicit', None, {'armed': False}, False),
    ('explicit_armed', 'explicit', None, {'armed': True}, True),
    ('explicit_overrides_legacy', 'explicit', {'armed': True}, {'armed': False}, False),
    ('string_false_fails_closed', 'explicit', None, {'armed': 'false'}, False),
    ('missing_property_fails_closed', 'explicit', None, {}, False),
    ('malformed_fails_closed', 'explicit', None, '{broken', False),
    ('missing_file_fails_closed', 'explicit', None, None, False),
]
results = []
for name, mode, legacy, explicit, should_read in cases:
    if args.only and args.only != name:
        continue
    with tempfile.TemporaryDirectory(prefix='collector-fixture-', dir=root) as temp:
        fixture = pathlib.Path(temp)
        script = fixture / 'collect-security-events.ps1'
        shutil.copy2(args.collector, script)
        if mode == 'packaged':
            (fixture / 'SentinelTask.exe').touch()  # Layout marker; never executed.
        if legacy is not None:
            (fixture / 'state.json').write_text(json.dumps(legacy), encoding='utf-8')
        if explicit is not None:
            text = explicit if isinstance(explicit, str) else json.dumps(explicit)
            (fixture / 'explicit-state.json').write_text(text, encoding='utf-8')
        call_marker = fixture / 'event-read.txt'
        out = fixture / 'feed-output'
        def psquote(path):
            return "'" + str(path).replace("'", "''") + "'"
        harness = fixture / 'run.ps1'
        state_arg = ' -StatePath ' + psquote(fixture / 'explicit-state.json') if mode == 'explicit' else ''
        harness.write_text(
            "$ErrorActionPreference='Stop'\n"
            "function Get-WinEvent {\n"
            f"  'read' | Set-Content -LiteralPath {psquote(call_marker)}\n"
            "  [pscustomobject]@{Id=4801;TimeCreated=(Get-Date).AddSeconds(-1);RecordId=9001;Properties=@()}\n"
            "}\n"
            f"& {psquote(script)} -OutDir {psquote(out)}{state_arg}\nexit $LASTEXITCODE\n",
            encoding='utf-8-sig',
        )
        result = subprocess.run(
            ['powershell.exe', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', str(harness)],
            capture_output=True, text=True, errors="replace", timeout=20,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        did_read = call_marker.exists()
        errors = []
        expected_error = mode != 'explicit' or 'fails_closed' in name
        if (result.returncode != 0) != expected_error:
            errors.append(f'child exit {result.returncode}: {result.stderr[-600:]}')
        if did_read != should_read:
            errors.append(f'event read={did_read}, expected={should_read}')
        if not should_read and out.exists():
            errors.append('disarmed collector created output directory')
        if should_read:
            feed = out / 'security-events.jsonl'
            if not feed.exists():
                errors.append('armed collector did not write event feed')
            else:
                record = json.loads(feed.read_text(encoding='utf-8-sig').splitlines()[0])
                if record['id'] != '4801' or record['rid'] != '9001':
                    errors.append('event feed data changed')
        results.append({'case': name, 'pass': not errors, 'errors': errors})
print(json.dumps({'collector': str(args.collector), 'results': results}, ensure_ascii=True))
raise SystemExit(0 if all(x['pass'] for x in results) else 1)
