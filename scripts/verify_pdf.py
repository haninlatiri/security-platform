"""Check PDF downloads with existing completed scans; never print the API key."""
import json
import urllib.request
from pathlib import Path

root=Path(__file__).resolve().parents[1]
env=dict(line.split('=',1) for line in (root/'.env').read_text().splitlines() if '=' in line)
def get(path):
    req=urllib.request.Request('http://127.0.0.1:8001'+path,headers={'X-API-Key':env['PLATFORM_API_KEY']})
    with urllib.request.urlopen(req,timeout=60) as r:
        return r.read()
scans=json.loads(get('/scans'))
pair=None
for after in scans:
    if after['status']!='completed' or after['target']!='benchmark' or after['profile']!='enhanced':
        continue
    for before in scans:
        if before['status']=='completed' and before['target']=='benchmark' and before['profile']=='baseline' and before['summary']['source_commit']==after['summary']['source_commit']:
            pair=(before,after)
            break
    if pair:
        break
if not pair:
    raise SystemExit('No comparable benchmark scans')
before,after=pair
query=f'?before={before["id"]}&after={after["id"]}'
output=root/'output'/'pdf'
output.mkdir(parents=True,exist_ok=True)
for name,url in [('comparaison-alertes.pdf','/compare.pdf'+query),('evaluation-sast.pdf','/evaluation.pdf'+query),('rapport-analyse.pdf',f'/scans/{after["id"]}/reports/report.pdf')]:
    document=get(url)
    assert document.startswith(b'%PDF-')
    (output/name).write_bytes(document)
    print(name,len(document),'bytes')
