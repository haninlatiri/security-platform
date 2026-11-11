"""Build fixed laboratory app from immutable snapshot. No supplied Dockerfile."""
import hashlib
import json
import os
import subprocess
import time
import urllib.request

from .store import DATA, ROOT


def deploy(revision, scan_id, folder):
    source = DATA / 'snapshots' / revision
    files = {name:(source / name).read_text(encoding='utf-8') for name in ['app.js','package.json','package-lock.json']}
    digest = hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()
    if digest != (source / 'digest').read_text():
        raise RuntimeError('Snapshot modifié après publication')
    name = 'benchmark-' + scan_id
    tag = 'security-benchmark:' + digest[:20]
    with (folder / 'deployment.log').open('w') as log:
        subprocess.run(['docker','build','--label','org.opencontainers.image.revision='+revision,'--build-arg','BASE_IMAGE='+os.environ['BENCHMARK_BASE_IMAGE'],
                        '-f',str(ROOT / 'benchmark.Dockerfile'),'-t',tag,str(source)], stdout=log, stderr=subprocess.STDOUT, check=True, timeout=600)
        image = subprocess.check_output(['docker','image','inspect',tag,'--format','{{.Id}}'],text=True).strip()
        subprocess.run(['docker','save','-o',str(folder / 'image.tar'),image],check=True,timeout=120)
        subprocess.run(['docker','run','-d','--name',name,'--network','security-lab',
            '--read-only','--cap-drop=ALL','--security-opt=no-new-privileges','--pids-limit','128',
            '--memory','256m','--cpus','0.5','--tmpfs','/tmp:rw,noexec,nosuid,size=32m',
            '-p','127.0.0.1::3000','-e','REVISION='+revision,image],stdout=log,stderr=subprocess.STDOUT,check=True)
    try:
        port = subprocess.check_output(['docker','port',name,'3000'],text=True).strip().split(':')[-1]
        for _ in range(30):
            try:
                with urllib.request.urlopen('http://127.0.0.1:'+port+'/health',timeout=2) as r:
                    if json.loads(r.read())['revision'] == revision:
                        return {'source':source,'commit':revision,'digest':digest,'image':image,'host_url':'http://127.0.0.1:'+port,
                                'archive':folder / 'image.tar','url':'http://'+name+':3000','container':name}
            except Exception:
                time.sleep(1)
        raise RuntimeError('Application cible non disponible')
    except Exception:
        with (folder / 'deployment.log').open('a') as log:
            subprocess.run(['docker','logs',name],stdout=log,stderr=subprocess.STDOUT)
        subprocess.run(['docker','rm','-f',name],capture_output=True)
        raise
