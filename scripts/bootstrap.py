"""Start the fixed Juice Shop target with locked image reference. Ubuntu only."""
import json
import subprocess
from pathlib import Path

root=Path(__file__).resolve().parents[1]
lock=json.loads((root/'config/images.lock.json').read_text())
subprocess.run(['docker','network','create','security-lab'],capture_output=True)
found=subprocess.run(['docker','inspect','juice-shop'],capture_output=True).returncode==0
if not found:
    subprocess.run(['docker','run','-d','--name','juice-shop','--restart','unless-stopped','--network','security-lab',
                    '-p','127.0.0.1:3000:3000',lock['JUICE_SHOP_IMAGE']],check=True)
subprocess.run(['bash',str(root/'deploy.sh')],check=True)
