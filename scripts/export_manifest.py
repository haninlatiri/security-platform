"""Export non-secret version references only, for reproducing the laboratory."""
import json
import subprocess
from pathlib import Path

root=Path(__file__).resolve().parents[1]
env=dict(line.split('=',1) for line in (root/'.env').read_text().splitlines() if '=' in line)
target=json.loads(subprocess.check_output(['docker','image','inspect',env['TARGET_IMAGE']],text=True))[0]
manifest={name:env[name] for name in ['SEMGREP_IMAGE','TRIVY_IMAGE','ZAP_IMAGE','BENCHMARK_BASE_IMAGE']}
manifest['JUICE_SHOP_IMAGE']=target['RepoDigests'][0]
manifest['JUICE_SHOP_COMMIT']=subprocess.check_output(['git','-C',str(root/'sources/juice-shop'),'rev-parse','HEAD'],text=True).strip()
print(json.dumps(manifest,indent=2))
