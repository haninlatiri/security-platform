import json
import sys
import urllib.request
from pathlib import Path

root = Path(__file__).resolve().parents[1]
env = dict(line.split('=', 1) for line in (root / '.env').read_text().splitlines() if '=' in line)
def api(path, payload=None):
    req = urllib.request.Request('http://127.0.0.1:8001'+path, data=json.dumps(payload).encode() if payload else None,
        headers={'X-API-Key':env['PLATFORM_API_KEY'],'Content-Type':'application/json'})
    with urllib.request.urlopen(req) as r:
        return json.loads(r.read())
if sys.argv[1] == 'enhanced':
    print(json.dumps(api('/scans', {'profile':'enhanced'})))
elif sys.argv[1] == 'status':
    for scan in api('/scans'):
        print(json.dumps({**{k:scan[k] for k in ['id','status','profile','error']}, 'counts': (scan['summary'] or {}).get('counts')}))
elif sys.argv[1] == 'compare':
    print(json.dumps(api('/compare?before='+sys.argv[2]+'&after='+sys.argv[3])))
elif sys.argv[1] == 'evaluate':
    result=api('/evaluation?before='+sys.argv[2]+'&after='+sys.argv[3])
    print(json.dumps({p:{k:v for k,v in d.items() if k!='cases'} for p,d in result.items()}))
