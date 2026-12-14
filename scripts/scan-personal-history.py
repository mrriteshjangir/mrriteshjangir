"""Run on an isolated CI runner. User Git objects remain in tmpfs only."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

repos = json.loads(Path('audit-targets.json').read_text())
shard = int(os.environ.get('AUDIT_SHARD', '0'))
root = Path('/dev/shm/personal-cleanup-audit')
root.mkdir(mode=0o700, exist_ok=True)
config = root / 'default.toml'
config.write_text('[extend]\nuseDefault = true\n')

def run(args, **kwargs):
    return subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=300, **kwargs)

for index, repo in enumerate(repos):
    if index % 4 != shard:
        continue
    if not repo.startswith('mrriteshjangir/') or repo == 'mrriteshjangir/backups':
        raise RuntimeError('Repository outside authorized scope')
    work = root / 'current'
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(mode=0o700)
    gitdir, blobs = work / 'repo.git', work / 'blobs'
    result = {'repository': repo, 'scanner': 'gitleaks 8.30.1', 'storage': 'tmpfs', 'findings': []}
    try:
        clone = run(['git', 'clone', '--mirror', '--quiet', 'https://github.com/'+repo+'.git', str(gitdir)])
        if clone.returncode:
            result['error'] = 'clone failed'
            continue
        pull = run(['git', '-C', str(gitdir), 'fetch', '--quiet', 'origin', '+refs/pull/*:refs/pull/*'])
        result['pull_refs_fetched'] = pull.returncode == 0
        refs = run(['git', '-C', str(gitdir), 'for-each-ref', '--format=%(refname) %(objectname)']).stdout.decode()
        result['refs'] = [line.split(' ', 1) for line in refs.splitlines()]
        objects = run(['git', '-C', str(gitdir), 'rev-list', '--objects', '--all']).stdout.decode().splitlines()
        names = {line.split(' ', 1)[0]: line.split(' ', 1)[1] if ' ' in line else '' for line in objects}
        checked = run(['git', '-C', str(gitdir), 'cat-file', '--batch-check'], input=('\n'.join(names)+'\n').encode()).stdout.decode().splitlines()
        blob_ids = [line.split()[0] for line in checked if len(line.split()) > 2 and line.split()[1] == 'blob']
        blobs.mkdir(mode=0o700)
        proc = subprocess.Popen(['git', '-C', str(gitdir), 'cat-file', '--batch'], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        for sha in blob_ids:
            proc.stdin.write((sha+'\n').encode()); proc.stdin.flush()
            header = proc.stdout.readline().decode().split()
            size = int(header[2]); data = proc.stdout.read(size); proc.stdout.read(1)
            if len(data) != size: raise RuntimeError('Short blob read')
            suffix = Path(names[sha].strip('"')).suffix
            if len(suffix) > 12 or '/' in suffix: suffix = '.data'
            (blobs / (sha + suffix)).write_bytes(data)
        proc.stdin.close(); proc.wait(timeout=60)
        result['unique_blobs_scanned'] = len(blob_ids)
        report = work / 'report.json'
        cmd = ['gitleaks', 'dir', str(blobs), '--config', str(config), '--gitleaks-ignore-path', '/dev/null', '--ignore-gitleaks-allow', '--redact=100', '--no-banner', '--log-level=error', '--max-archive-depth=5', '--max-decode-depth=5', '--report-format=json', '--report-path', str(report)]
        scan = run(cmd)
        result['scan_exit'] = scan.returncode
        if scan.returncode not in [0, 1]: result['error'] = 'scanner failed'
        if report.exists():
            for finding in json.loads(report.read_text() or '[]'):
                filename = Path(finding.get('File', '')).name
                sha = filename[:40]
                result['findings'].append({'rule': finding.get('RuleID'), 'blob': sha, 'original_path': names.get(sha), 'line': finding.get('StartLine'), 'archive_path': finding.get('File') if '!' in finding.get('File', '') else None})
        messages = run(['git', '-C', str(gitdir), 'log', '--all', '--format=%B']).stdout
        message_report = work / 'messages.json'
        msg = run(['gitleaks', 'stdin', '--config', str(config), '--gitleaks-ignore-path', '/dev/null', '--ignore-gitleaks-allow', '--redact=100', '--no-banner', '--log-level=error', '--report-format=json', '--report-path', str(message_report)], input=messages)
        result['message_scan_exit'] = msg.returncode
        result['message_findings'] = [{'rule': f.get('RuleID'), 'line': f.get('StartLine')} for f in json.loads(message_report.read_text() or '[]')] if message_report.exists() else []
    except Exception as exc:
        result['error'] = type(exc).__name__
    finally:
        # Only identifiers and rule metadata leave memory. Never print raw matches or scanner stderr.
        print('AUDIT_RESULT='+json.dumps(result), flush=True)
        shutil.rmtree(work, ignore_errors=True)
