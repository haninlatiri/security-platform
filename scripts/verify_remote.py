"""Smoke test authentification, validation et lancement réel, sans afficher la clé."""
import json
import urllib.error
import urllib.request
from pathlib import Path

root = Path(__file__).resolve().parents[1]
env = dict(line.split('=', 1) for line in (root / '.env').read_text().splitlines() if '=' in line)


def call(path, payload=None, auth=True):
    req = urllib.request.Request('http://127.0.0.1:8001' + path,
        data=json.dumps(payload).encode() if payload is not None else None,
        headers={'Content-Type': 'application/json', **({'X-API-Key': env['PLATFORM_API_KEY']} if auth else {})})
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, None


assert call('/health', auth=False)[0] == 200
assert call('/scans', auth=False)[0] == 401
assert call('/scans', {'tools': ['shell']})[0] == 422
assert call('/scans', {'tools': []})[0] == 422
code, scan = call('/scans', {'profile': 'baseline'})
assert code == 202
print(json.dumps({'checks': 'passed', 'scan': scan}))
