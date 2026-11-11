import hmac
import json
import os
import uuid
import hashlib
import shutil
import tempfile
import re
from urllib.parse import urlsplit
from pathlib import Path
from typing import Literal

from fastapi import Depends, FastAPI, HTTPException, Security, Request
from fastapi.responses import FileResponse, HTMLResponse, Response
from fastapi.security import APIKeyHeader
from pydantic import BaseModel, Field

from .store import DATA, ROOT, connect, now, serialize

TOKEN = os.environ.get('PLATFORM_API_KEY', '')
if len(TOKEN) < 32:
    raise RuntimeError('PLATFORM_API_KEY must contain at least 32 characters')

app = FastAPI(title='Security Platform', version='0.2.0', description='Laboratoire privé SAST / DAST / SCA : Juice Shop et benchmark par révision.')
key_header = APIKeyHeader(name='X-API-Key', auto_error=False)


def authenticate(key: str | None = Security(key_header)):
    if not key or not hmac.compare_digest(key, TOKEN):
        raise HTTPException(401, 'Clé API incorrecte')


class ScanRequest(BaseModel):
    target: Literal['juice-shop', 'benchmark'] = 'juice-shop'
    revision: str | None = Field(default=None, pattern=r'^[a-f0-9]{40}$')
    profile: Literal['baseline', 'enhanced'] = 'enhanced'
    tools: list[Literal['semgrep', 'trivy', 'zap']] = Field(default_factory=lambda: ['semgrep', 'trivy', 'zap'], min_length=1, max_length=3)


@app.put('/snapshots/{revision}', dependencies=[Depends(authenticate)])
async def snapshot(revision: str, request: Request):
    if not re.fullmatch(r'[a-f0-9]{40}', revision):
        raise HTTPException(422, 'SHA Git complet requis')
    body = bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body) > 2_000_000:
            raise HTTPException(413, 'Snapshot trop volumineux')
    try:
        files = json.loads(body)
        if not isinstance(files, dict) or set(files) != {'app.js', 'package.json', 'package-lock.json'}:
            raise ValueError()
        if any(not isinstance(v, str) for v in files.values()):
            raise ValueError()
        json.loads(files['package.json'])
        json.loads(files['package-lock.json'])
    except (ValueError, TypeError):
        raise HTTPException(422, 'Trois fichiers attendus : app.js, package.json, package-lock.json')
    digest = hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()
    parent = DATA / 'snapshots'
    parent.mkdir(exist_ok=True)
    destination = parent / revision
    if destination.exists():
        if (destination / 'digest').read_text() != digest:
            raise HTTPException(409, 'Une révision publiée est immuable')
    else:
        temp = Path(tempfile.mkdtemp(dir=parent))
        try:
            for name, content in files.items():
                (temp / name).write_text(content, encoding='utf-8')
            (temp / 'digest').write_text(digest)
            try:
                temp.rename(destination)
            except OSError:
                if not destination.exists() or (destination / 'digest').read_text() != digest:
                    raise HTTPException(409, 'Publication concurrente incompatible')
        finally:
            if temp.exists():
                shutil.rmtree(temp)
    return {'revision': revision, 'source_digest': digest}


@app.get('/snapshots', dependencies=[Depends(authenticate)])
def snapshots():
    folder = DATA / 'snapshots'
    return [{'revision':p.name,'source_digest':(p / 'digest').read_text()} for p in sorted(folder.glob('*'))
            if re.fullmatch(r'[a-f0-9]{40}',p.name) and (p / 'digest').is_file()][:100]


@app.get('/health')
def health():
    return {'status': 'ok', 'targets': ['juice-shop','benchmark'], 'version': '0.2.0'}


@app.get('/', response_class=HTMLResponse)
def dashboard():
    return (ROOT / 'platform_app' / 'dashboard.html').read_text(encoding='utf-8')


@app.post('/scans', status_code=202, dependencies=[Depends(authenticate)])
def create_scan(body: ScanRequest):
    if body.target == 'benchmark' and (not body.revision or not (DATA / 'snapshots' / body.revision / 'digest').is_file()):
        raise HTTPException(422, 'Publier le snapshot avant le scan benchmark')
    if body.target == 'juice-shop' and body.revision:
        raise HTTPException(422, 'Juice Shop utilise la révision installée')
    scan_id = str(uuid.uuid4())
    with connect() as db:
        db.execute('BEGIN IMMEDIATE')
        if db.execute("SELECT count(*) FROM scans WHERE status IN ('queued','running')").fetchone()[0] >= 5:
            raise HTTPException(429, 'File pleine, réessayez après les scans en cours')
        db.execute('INSERT INTO scans (id,created_at,status,profile,tools,target,revision) VALUES (?,?,?,?,?,?,?)',
                   (scan_id, now(), 'queued', body.profile, json.dumps(list(dict.fromkeys(body.tools))),body.target,body.revision))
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
    if (folder / 'summary.json').is_file() and 'report.pdf' not in result['reports']:
        result['reports'].append('report.pdf')
    return result


@app.get('/scans/{scan_id}/reports/{filename}', dependencies=[Depends(authenticate)])
def report(scan_id: uuid.UUID, filename: str):
    if Path(filename).name != filename or filename.startswith('.'):
        raise HTTPException(400, 'Nom incorrect')
    if filename == 'report.pdf':
        summary = DATA / 'reports' / str(scan_id) / 'summary.json'
        if not summary.is_file():
            raise HTTPException(404, 'Synthèse indisponible')
        return pdf_response('scan', json.loads(summary.read_text()), f'analyse-{scan_id}.pdf')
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
    if a.get('target') != b.get('target') or a['source_commit'] != b['source_commit'] or a.get('source_digest') != b.get('source_digest'):
        raise HTTPException(409, 'Les analyses doivent porter sur le même commit')
    def index(doc):
        result = {}
        for f in doc['findings']:
            location = f['location']
            if f['tool'] == 'zap':
                # Each benchmark scan has a different Docker hostname. Compare
                # the relative URL and parameter while preserving raw evidence.
                uri, _, parameter = location.partition(' ')
                parsed = urlsplit(uri)
                location = parsed.path + ('?' + parsed.query if parsed.query else '') + ' ' + parameter
            result[json.dumps([f['tool'],f['rule'],location],sort_keys=True)] = f
        return result
    ai, bi = index(a), index(b)
    return {'before': str(before), 'after': str(after), 'source_commit': a['source_commit'],
            'added': [bi[k] for k in sorted(bi.keys() - ai.keys())],
            'removed': [ai[k] for k in sorted(ai.keys() - bi.keys())],
            'unchanged': len(ai.keys() & bi.keys()),
            'note': 'Différence d’alertes, pas une mesure de vrais/faux positifs. Les bases CVE peuvent évoluer.'}


@app.get('/evaluation', dependencies=[Depends(authenticate)])
def evaluation(before: uuid.UUID, after: uuid.UUID):
    compare(before, after)
    from scripts.evaluate import evaluate
    documents = []
    for scan_id in (before,after):
        folder = DATA / 'reports' / str(scan_id)
        doc = json.loads((folder / 'summary.json').read_text())
        if doc.get('target') != 'benchmark' or 'semgrep' not in doc['tools']:
            raise HTTPException(422, 'Évaluation réservée au corpus benchmark et à Semgrep')
        documents.append(evaluate(folder / 'semgrep.json', DATA / 'snapshots' / doc['source_commit'] / 'app.js'))
    return {'before':documents[0],'after':documents[1]}


def pdf_response(kind, data, filename):
    from .pdf_reports import render_pdf
    return Response(render_pdf(kind,data),media_type='application/pdf',
                    headers={'Content-Disposition':f'attachment; filename="{filename}"','Cache-Control':'no-store'})


@app.get('/compare.pdf', dependencies=[Depends(authenticate)])
def comparison_pdf(before: uuid.UUID, after: uuid.UUID):
    return pdf_response('comparison',compare(before,after),'comparaison-alertes.pdf')


@app.get('/evaluation.pdf', dependencies=[Depends(authenticate)])
def evaluation_pdf(before: uuid.UUID, after: uuid.UUID):
    data={**evaluation(before,after),'before_id':str(before),'after_id':str(after)}
    return pdf_response('evaluation',data,'evaluation-sast.pdf')
