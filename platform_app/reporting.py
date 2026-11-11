import html
import json
from collections import Counter


def normalize(tool, doc):
    output = []
    if tool == 'semgrep':
        for f in doc.get('results', []):
            e = f.get('extra', {})
            output.append({'tool': tool, 'rule': f['check_id'], 'severity': e.get('severity', 'UNKNOWN'),
                           'location': f"{f['path']}:{f['start']['line']}", 'message': e.get('message', '')})
    elif tool == 'trivy':
        for target in doc.get('Results', []):
            for f in target.get('Vulnerabilities', []) or []:
                output.append({'tool': tool, 'rule': f['VulnerabilityID'], 'severity': f.get('Severity', 'UNKNOWN'),
                               'location': f"{target['Target']}:{f['PkgName']}@{f['InstalledVersion']}",
                               'message': f.get('Title', '') + ' | correctif: ' + f.get('FixedVersion', 'non disponible')})
    elif tool == 'zap':
        for site in doc.get('site', []):
            for f in site.get('alerts', []):
                for instance in f.get('instances', []) or [{'uri': site.get('@name', '')}]:
                    output.append({'tool': tool, 'rule': str(f.get('pluginid', '')), 'severity': str(f.get('riskdesc', '')),
                                   'location': instance.get('uri', '') + ' ' + instance.get('param', ''),
                                   'message': f.get('name', f.get('alert', ''))})
    # Keep one finding per tool/rule/location, preserving raw reports separately.
    return list({(f['tool'], f['rule'], f['location']): f for f in output}.values())


def write_summary(folder, metadata, results):
    findings = []
    for tool, status in results.items():
        p = folder / f'{tool}.json'
        if status['status'] == 'completed' and p.exists():
            findings.extend(normalize(tool, json.loads(p.read_text())))
    summary = {**metadata, 'tools': results, 'counts': dict(Counter(f['tool'] for f in findings)),
               'total': len(findings), 'findings': findings,
               'limitations': ['Alertes non validées manuellement.', 'ZAP baseline : exploration limitée et analyse passive, sans authentification.',
                               'Les nombres SAST/DAST/SCA ne mesurent pas la même chose.',
                               'Aucune précision ni aucun rappel sur Juice Shop sans vérité terrain validée.']}
    (folder / 'summary.json').write_text(json.dumps(summary, indent=2, ensure_ascii=False))
    esc = lambda value: html.escape(str(value))
    rows = ''.join('<tr>' + ''.join(f'<td>{esc(f[k])}</td>' for k in ('tool','severity','rule','location','message')) + '</tr>' for f in findings)
    statuses = ''.join(f'<li>{esc(k)} : {esc(v["status"])} (code {esc(v.get("exit_code"))})</li>' for k,v in results.items())
    (folder / 'report.html').write_text('''<!doctype html><html lang="fr"><meta charset="utf-8"><title>Rapport de sécurité</title>
<style>body{font:15px system-ui;margin:40px;color:#172b43}table{border-collapse:collapse;width:100%}td,th{border:1px solid #ccd5df;padding:9px;text-align:left;overflow-wrap:anywhere}th{background:#edf3fa}code{overflow-wrap:anywhere}</style>
<h1>Rapport de sécurité</h1>''' + f'<p>Analyse {esc(metadata["scan_id"])} · Profil {esc(metadata["profile"])}</p><p>Commit : <code>{esc(metadata["source_commit"])}</code></p><h2>Exécution</h2><ul>{statuses}</ul><h2>{len(findings)} alertes normalisées</h2>'
        + '<table><thead><tr><th>Outil</th><th>Gravité</th><th>Règle</th><th>Emplacement</th><th>Message</th></tr></thead><tbody>' + rows + '</tbody></table><h2>Limites</h2><ul>'
        + ''.join(f'<li>{esc(x)}</li>' for x in summary['limitations']) + '</ul></html>', encoding='utf-8')
    return summary
