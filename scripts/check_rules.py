"""Mesure sur corpus contrôlé uniquement ; ne mesure pas la couverture Juice Shop."""
import json
import subprocess
from pathlib import Path

root = Path(__file__).resolve().parents[1]
env = dict(line.split('=', 1) for line in (root / '.env').read_text().splitlines() if '=' in line)
args = ['docker','run','--rm','-v',f'{root}:/work:ro',env['SEMGREP_IMAGE'],
        'semgrep','scan','--metrics=off','--disable-version-check','--json',
        '--config','/work/rules/baseline.yml','--config','/work/rules/custom.yml','/work/fixtures/rules.js']
r = subprocess.run(args, capture_output=True, text=True, timeout=180)
assert r.returncode == 0, r.stderr
doc = json.loads(r.stdout)
assert not doc['errors'], doc['errors']
actual = {(x['check_id'].split('.')[-1],x['start']['line']) for x in doc['results']}
expected = set()
negative = set()
for n,line in enumerate((root / 'fixtures/rules.js').read_text().splitlines(), 1):
    if '// ruleid:' in line:
        expected.add((line.split(':',1)[1].strip(), n+1))
    if '// ok:' in line:
        negative.add((line.split(':',1)[1].strip(), n+1))
tp, fp, fn = len(actual & expected), len(actual-expected), len(expected-actual)
result = {'scope':'Controlled synthetic rule fixtures only','TP':tp,'FP':fp,'FN':fn,
          'negative_cases':len(negative),'precision':tp/(tp+fp) if tp+fp else None,
          'recall':tp/(tp+fn) if tp+fn else None}
print(json.dumps(result))
assert actual == expected, (actual, expected)
