import json
import os
import subprocess
import time
from pathlib import Path

from .reporting import write_summary
from .store import DATA, ROOT, connect, now, serialize, update
from .deployment import deploy
from .validation import validate_target

SOURCE = ROOT / 'sources' / 'juice-shop'


def run_tool(tool, profile, folder, scan_id, target):
    name = f'security-scan-{scan_id}-{tool}'
    image = os.environ[tool.upper() + '_IMAGE']
    args = ['docker', 'run', '--rm', '--name', name, '--memory', '3g', '--cpus', '2']
    if tool == 'semgrep':
        args += ['-v', f'{target["source"]}:/src:ro', '-v', f'{ROOT / "rules"}:/rules:ro', image,
                 'semgrep', 'scan', '--metrics=off', '--disable-version-check', '--json', '--config', '/rules/baseline.yml']
        if profile == 'enhanced':
            args += ['--config', '/rules/custom.yml']
        args += ['--exclude', 'data/static/codefixes/**', '--exclude', 'frontend/src/assets/private/three.js', '/src']
    elif tool == 'trivy':
        args += ['-v', f'{target["archive"]}:/target-image.tar:ro', '-v', f'{DATA / "cache"}:/root/.cache/', image,
                 'image', '--scanners', 'vuln', '--format', 'json', '--input', '/target-image.tar']
    else:
        folder.chmod(0o777)  # ZAP writes as its unprivileged container user.
        args += ['--network', 'security-lab', '-v', f'{folder}:/zap/wrk:rw', image,
                 'zap-baseline.py', '-t', target['url'], '-m', '1', '-T', '5',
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
    if scan['target'] == 'benchmark':
        target = deploy(scan['revision'], scan['id'], folder)
    else:
        commit = subprocess.check_output(['git', '-C', str(SOURCE), 'rev-parse', 'HEAD'], text=True).strip()
        target = {'source':SOURCE,'commit':commit,'image':os.environ.get('TARGET_IMAGE',''),
                  'archive':DATA / 'target-image.tar','url':'http://juice-shop:3000','digest':None}
    results = {}
    try:
        if scan['target'] == 'benchmark':
            evidence = validate_target(target['host_url'])
            (folder / 'behavioral-validation.json').write_text(json.dumps(evidence,indent=2))
        for tool in scan['tools']:
            results[tool] = run_tool(tool, scan['profile'], folder, scan['id'], target)
            (folder / 'progress.json').write_text(json.dumps(results, indent=2))
    finally:
        if target.get('container'):
            subprocess.run(['docker','rm','-f',target['container']],capture_output=True)
            target['archive'].unlink(missing_ok=True)
    metadata = {'scan_id': scan['id'], 'profile': scan['profile'], 'source_commit': target['commit'],
                'source_digest':target['digest'], 'finished_at': now(), 'target': scan['target'], 'target_image': target['image']}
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
