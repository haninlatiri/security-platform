"""Case-level SAST metrics on a declared, controlled corpus (not all alerts)."""
import csv
import html
import json
import sys
from pathlib import Path


def evaluate(report, source):
    lines = source.read_text(encoding='utf-8').splitlines()
    cases = []
    for n, line in enumerate(lines, 1):
        if '// CASE:' in line:
            parts = line.split('CASE:',1)[1].split(';')
            cases.append({'id':parts[0].strip(), 'vulnerable':parts[1].strip() == 'vulnerable', 'start':n})
    for i, case in enumerate(cases):
        case['end'] = cases[i+1]['start'] - 1 if i+1 < len(cases) else len(lines)
    data = json.loads(report.read_text(encoding='utf-8'))
    if data.get('errors'):
        raise ValueError('Cannot evaluate a partial/failed scan')
    findings = [f for f in data['results'] if f['path'].endswith('/app.js') or f['path'] == 'app.js']
    counts = dict(TP=0, FP=0, FN=0, TN=0)
    for case in cases:
        case['rules'] = sorted({f['check_id'] for f in findings if case['start'] < f['start']['line'] <= case['end']})
        case['detected'] = bool(case['rules'])
        case['classification'] = ('TP' if case['detected'] else 'FN') if case['vulnerable'] else ('FP' if case['detected'] else 'TN')
        counts[case['classification']] += 1
    tp,fp,fn = counts['TP'],counts['FP'],counts['FN']
    precision = tp/(tp+fp) if tp+fp else None
    recall = tp/(tp+fn) if tp+fn else None
    f1 = 2*tp/(2*tp+fp+fn) if 2*tp+fp+fn else None
    return {**counts,'precision':precision,'recall':recall,'f1':f1,'cases':cases,
            'scope':f'{len(cases)} declared SAST cases in the controlled benchmark. Case-level, not finding-level. Not generalizable to Juice Shop.'}


def main():
    baseline, enhanced, source, output = map(Path, sys.argv[1:])
    output.mkdir(parents=True,exist_ok=True)
    result = {'baseline':evaluate(baseline,source),'enhanced':evaluate(enhanced,source)}
    (output / 'metrics.json').write_text(json.dumps(result,indent=2,ensure_ascii=False),encoding='utf-8')
    with (output / 'cases.csv').open('w',newline='',encoding='utf-8') as f:
        writer = csv.writer(f)
        writer.writerow(['profile','case','vulnerable','detected','classification','rules'])
        for profile, doc in result.items():
            for c in doc['cases']:
                writer.writerow([profile,c['id'],c['vulnerable'],c['detected'],c['classification'],','.join(c['rules'])])
    rows = ''.join('<tr>'+''.join(f'<td>{html.escape(str(value))}</td>' for value in [p,*[d[k] for k in ['TP','FP','FN','TN','precision','recall','f1']]])+'</tr>' for p,d in result.items())
    (output / 'evaluation.html').write_text('<!doctype html><meta charset="utf-8"><title>Évaluation contrôlée</title><style>body{font:18px system-ui;margin:40px}td,th{padding:12px;border:1px solid #ccc}table{border-collapse:collapse}</style><h1>Évaluation SAST sur corpus contrôlé</h1><p>Six cas déclarés : trois vulnérables et trois contrôles bénins. Mesures par cas, sur ce corpus uniquement.</p><table><tr><th>Profil</th><th>TP</th><th>FP</th><th>FN</th><th>TN</th><th>Précision</th><th>Rappel</th><th>F1</th></tr>'+rows+'</table><p>Les motifs personnalisés peuvent signaler des usages bénins de MD5 et jwt.decode. Les cas.csv et metrics.json exposent chaque décision. Aucune généralisation à Juice Shop.</p>',encoding='utf-8')
    print(json.dumps({p:{k:v for k,v in d.items() if k!='cases'} for p,d in result.items()}))


if __name__ == '__main__':
    main()
