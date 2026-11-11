import json
import os
import subprocess
import time
from pathlib import Path

from .reporting import write_summary
from .store import DATA, ROOT, connect, now, serialize, update

SOURCE = ROOT / 'sources' / 'juice-shop'


def run_tool(tool, profile, folder, scan_id):
    name = f'security-scan-{scan_id}-{tool}'
    image = os.environ[tool.upper() + '_IMAGE']
    args = ['docker', 'run', '--rm', '--name', name, '--memory', '3g', '--cpus', '2']
    if tool == 'semgrep':
        args += ['-v', f'{SOURCE}:/src:ro', '-v', f'{ROOT / "rules"}:/rules:ro', image,
                 'semgrep', 'scan', '--metrics=off', '--disable-version-check', '--json', '--config', '/rules/baseline.yml']
        if profile == 'enhanced':
            args += ['--config', '/rules/custom.yml']
        args += ['--exclude', 'data/static/codefixes/**', '--exclude', 'frontend/src/assets/private/three.js', '/src']
    elif tool == 'trivy':
        args += ['-v', f'{DATA / "target-image.tar"}:/target-image.tar:ro', '-v', f'{DATA / "cache"}:/root/.cache/', image,
                 'image', '--scanners', 'vuln', '--format', 'json', '--input', '/target-image.tar']
    else:
        folder.chmod(0o777)  # ZAP writes as its unprivileged container user.
        args += ['--network', 'security-lab', '-v', f'{folder}:/zap/wrk:rw', image,
                 'zap-baseline.py', '-t', 'http://juice-shop:3000', '-m', '1', '-T', '5',
                 '-J', 'zap.json', '-r', 'zap.html']
    started = now()
    try:
        with (folder / f'{tool}.log').open('w') as log:
            if tool == 'zap':
                result = subprocess.run(args, stdout=log, stderr=subprocess.STDOUT, timeout=900)
            else:
                with (folder / f'{tool}.json').open('w') as out:
                    result = subprocess.run(args, stdout=out, stderr=log, timeout=1200)
        valid_code = result.returncode in ({0, 1, 2} if tool == 'zap' else {0})
        doc = json.loads((folder / f'{tool}.json').read_text())
        valid_schema = isinstance(doc, dict) and ({'results','errors'} <= doc.keys() if tool == 'semgrep' else ('Results' in doc if tool == 'trivy' else 'site' in doc))
        if tool == 'semgrep' and doc.get('errors'):
            valid_schema = False
        return {'status': 'completed' if valid_code and valid_schema else 'failed', 'exit_code': result.returncode,
                'started_at': started, 'finished_at': now(), 'image': image}
    except Exception as exc:
        subprocess.run(['docker', 'rm', '-f', name], capture_output=True)
        return {'status': 'failed', 'error': str(exc), 'started_at': started, 'finished_at': now(), 'image': image}


def execute(scan):
    folder = DATA / 'reports' / scan['id']
    folder.mkdir(parents=True, exist_ok=True)
    commit = subprocess.check_output(['git', '-C', str(SOURCE), 'rev-parse', 'HEAD'], text=True).strip()
    results = {}
    for tool in scan['tools']:
        results[tool] = run_tool(tool, scan['profile'], folder, scan['id'])
        (folder / 'progress.json').write_text(json.dumps(results, indent=2))
    metadata = {'scan_id': scan['id'], 'profile': scan['profile'], 'source_commit': commit,
                'finished_at': now(), 'target': 'juice-shop', 'target_image': os.environ.get('TARGET_IMAGE', '')}
    summary = write_summary(folder, metadata, results)
    status = 'completed' if all(r['status'] == 'completed' for r in results.values()) else 'failed'
    update(scan['id'], status=status, finished_at=now(), summary=json.dumps({k:v for k,v in summary.items() if k != 'findings'}))


def main():
    with connect() as db:
        db.execute("UPDATE scans SET status='failed',error='Worker interrompu',finished_at=? WHERE status='running'", (now(),))
    while True:
        with connect() as db:
            db.execute('BEGIN IMMEDIATE')
            row = db.execute("SELECT * FROM scans WHERE status='queued' ORDER BY created_at LIMIT 1").fetchone()
            if row:
                db.execute("UPDATE scans SET status='running',started_at=? WHERE id=?", (now(), row['id']))
        if row:
            try:
                execute(serialize(row))
            except Exception as exc:
                update(row['id'], status='failed', error=str(exc), finished_at=now())
        else:
            time.sleep(2)


if __name__ == '__main__':
    main()
