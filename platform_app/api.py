import hmac
import json
import os
import uuid
from pathlib import Path
from typing import Literal

from fastapi import Depends, FastAPI, HTTPException, Security
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.security import APIKeyHeader
from pydantic import BaseModel, Field

from .store import DATA, ROOT, connect, now, serialize

TOKEN = os.environ.get('PLATFORM_API_KEY', '')
if len(TOKEN) < 32:
    raise RuntimeError('PLATFORM_API_KEY must contain at least 32 characters')

app = FastAPI(title='Security Platform', version='0.1.0', description='Laboratoire privé SAST / DAST / SCA. Cible fixe : Juice Shop.')
key_header = APIKeyHeader(name='X-API-Key', auto_error=False)


def authenticate(key: str | None = Security(key_header)):
    if not key or not hmac.compare_digest(key, TOKEN):
        raise HTTPException(401, 'Clé API incorrecte')


class ScanRequest(BaseModel):
    profile: Literal['baseline', 'enhanced'] = 'enhanced'
    tools: list[Literal['semgrep', 'trivy', 'zap']] = Field(default_factory=lambda: ['semgrep', 'trivy', 'zap'], min_length=1, max_length=3)


@app.get('/health')
def health():
    return {'status': 'ok', 'target': 'juice-shop', 'version': '0.1.0'}


@app.get('/', response_class=HTMLResponse)
def dashboard():
    return (ROOT / 'platform_app' / 'dashboard.html').read_text(encoding='utf-8')


@app.post('/scans', status_code=202, dependencies=[Depends(authenticate)])
def create_scan(body: ScanRequest):
    scan_id = str(uuid.uuid4())
    with connect() as db:
        db.execute('BEGIN IMMEDIATE')
        if db.execute("SELECT count(*) FROM scans WHERE status IN ('queued','running')").fetchone()[0] >= 5:
            raise HTTPException(429, 'File pleine, réessayez après les scans en cours')
        db.execute('INSERT INTO scans (id,created_at,status,profile,tools) VALUES (?,?,?,?,?)',
                   (scan_id, now(), 'queued', body.profile, json.dumps(list(dict.fromkeys(body.tools)))))
    return {'id': scan_id, 'status': 'queued'}


@app.get('/scans', dependencies=[Depends(authenticate)])
def list_scans():
    with connect() as db:
        return [serialize(r) for r in db.execute('SELECT * FROM scans ORDER BY created_at DESC LIMIT 100')]


@app.get('/scans/{scan_id}', dependencies=[Depends(authenticate)])
def get_scan(scan_id: uuid.UUID):
    with connect() as db:
        row = db.execute('SELECT * FROM scans WHERE id=?', (str(scan_id),)).fetchone()
    if not row:
        raise HTTPException(404, 'Analyse inconnue')
    result = serialize(row)
    folder = DATA / 'reports' / str(scan_id)
    result['reports'] = sorted(p.name for p in folder.glob('*') if p.is_file())
    return result


@app.get('/scans/{scan_id}/reports/{filename}', dependencies=[Depends(authenticate)])
def report(scan_id: uuid.UUID, filename: str):
    if Path(filename).name != filename or filename.startswith('.'):
        raise HTTPException(400, 'Nom incorrect')
    path = DATA / 'reports' / str(scan_id) / filename
    if not path.is_file():
        raise HTTPException(404, 'Rapport indisponible')
    return FileResponse(path, filename=filename)


@app.get('/compare', dependencies=[Depends(authenticate)])
def compare(before: uuid.UUID, after: uuid.UUID):
    def findings(scan_id):
        p = DATA / 'reports' / str(scan_id) / 'summary.json'
        if not p.exists():
            raise HTTPException(404, 'Synthèse indisponible')
        return json.loads(p.read_text())
    a, b = findings(before), findings(after)
    if set(a['tools']) != set(b['tools']) or any(v['status'] != 'completed' for doc in (a,b) for v in doc['tools'].values()):
        raise HTTPException(409, 'Comparer des analyses complètes avec les mêmes outils')
    if a['source_commit'] != b['source_commit']:
        raise HTTPException(409, 'Les analyses doivent porter sur le même commit')
    def index(doc):
        return {json.dumps([f['tool'], f['rule'], f['location']], sort_keys=True): f for f in doc['findings']}
    ai, bi = index(a), index(b)
    return {'before': str(before), 'after': str(after), 'source_commit': a['source_commit'],
            'added': [bi[k] for k in sorted(bi.keys() - ai.keys())],
            'removed': [ai[k] for k in sorted(ai.keys() - bi.keys())],
            'unchanged': len(ai.keys() & bi.keys()),
            'note': 'Différence d’alertes, pas une mesure de vrais/faux positifs. Les bases CVE peuvent évoluer.'}
