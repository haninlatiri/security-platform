"""Client CI : utilise l'API privée depuis un runner installé sur EC2."""
import json
import os
import time
import urllib.request
from pathlib import Path

base = os.environ.get('PLATFORM_URL', 'http://127.0.0.1:8001').rstrip('/')
key = os.environ['PLATFORM_API_KEY']


def request(path, payload=None):
    req = urllib.request.Request(base + path, data=json.dumps(payload).encode() if payload else None,
                                 headers={'X-API-Key': key, 'Content-Type': 'application/json'})
    with urllib.request.urlopen(req, timeout=30) as response:
        return response.read()


scan = json.loads(request('/scans', {'profile': 'enhanced'}))
print('Scan:', scan['id'], flush=True)
deadline = time.monotonic() + 3600
while time.monotonic() < deadline:
    state = json.loads(request('/scans/' + scan['id']))
    if state['status'] in ('completed', 'failed'):
        output = Path('ci-reports')
        output.mkdir(exist_ok=True)
        (output / 'status.json').write_text(json.dumps(state, indent=2))
        for name in state['reports']:
            if Path(name).name != name:
                raise ValueError('Invalid report filename')
            (output / name).write_bytes(request('/scans/' + scan['id'] + '/reports/' + name))
        print(state['status'], flush=True)
        raise SystemExit(0 if state['status'] == 'completed' else 1)
    time.sleep(15)
raise TimeoutError('Scan deadline exceeded')
