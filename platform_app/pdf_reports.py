"""Generate authenticated, printable reports from structured scan data only."""
from io import BytesIO
from xml.sax.saxutils import escape
from pathlib import Path
import reportlab

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle, KeepTogether
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont

FONT_DIR=Path(reportlab.__file__).parent/'fonts'
pdfmetrics.registerFont(TTFont('Platform',str(FONT_DIR/'Vera.ttf')))
pdfmetrics.registerFont(TTFont('PlatformBold',str(FONT_DIR/'VeraBd.ttf')))


def render_pdf(kind, data):
    buffer = BytesIO()
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name='ReportTitle', fontName='PlatformBold',fontSize=21,leading=26,textColor=colors.HexColor('#173e65'),spaceAfter=20))
    styles.add(ParagraphStyle(name='ReportBody',fontName='Platform',fontSize=9,leading=13,spaceAfter=7,splitLongWords=True))
    styles.add(ParagraphStyle(name='ReportHeading',fontName='PlatformBold',fontSize=13,leading=17,spaceBefore=14,spaceAfter=9,keepWithNext=True,textColor=colors.HexColor('#173e65')))
    story=[]
    def p(value,style='ReportBody'):
        return Paragraph(escape(str(value)).replace('\n','<br/>'),styles[style])
    def add(value,style='ReportBody'):
        story.append(p(value,style))
    def table(rows,widths=None):
        cells=[[p(v) for v in row] for row in rows]
        t=Table(cells,colWidths=widths,repeatRows=1,hAlign='LEFT')
        t.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,0),colors.HexColor('#e6edf5')),
            ('VALIGN',(0,0),(-1,-1),'TOP'),('GRID',(0,0),(-1,-1),.4,colors.HexColor('#cbd5df')),
            ('LEFTPADDING',(0,0),(-1,-1),7),('RIGHTPADDING',(0,0),(-1,-1),7),('TOPPADDING',(0,0),(-1,-1),7)]))
        story.append(t);story.append(Spacer(1,12))
    def findings(items):
        if not items:
            add('Aucune alerte dans cette catégorie.')
        for i,f in enumerate(items,1):
            story.append(KeepTogether([
                p(f"{i}. {f.get('tool','')} - {f.get('severity','')} - {f.get('rule','')}",'ReportHeading'),
                p('Emplacement : '+f.get('location','')),p(f.get('message',''))]))
    add('Security Platform','ReportTitle')
    if kind=='scan':
        add('Rapport d’analyse de sécurité','ReportHeading')
        for label,key in [('Analyse','scan_id'),('Cible','target'),('Profil','profile'),('Commit','source_commit'),('Fin (UTC)','finished_at'),('Image','target_image')]:
            add(f'{label} : {data.get(key, "non disponible")}')
        rows=[['Outil','État','Alertes normalisées']]
        for tool,status in data.get('tools',{}).items():
            rows.append([tool,status['status'],data.get('counts',{}).get(tool,0)])
        table(rows,[140,180,195])
        add('Limites et interprétation','ReportHeading')
        for item in data.get('limitations',[]):
            add(item)
        add('Alertes détaillées','ReportHeading');findings(data.get('findings',[]))
    elif kind=='comparison':
        add('Comparaison des alertes','ReportHeading')
        add('Avant : '+data['before']);add('Après : '+data['after']);add('Commit : '+data['source_commit'])
        table([['Ajoutées','Retirées','Communes'],[len(data['added']),len(data['removed']),data['unchanged']]],[172,172,171])
        add(data['note'])
        add('Alertes ajoutées','ReportHeading');findings(data['added'])
        add('Alertes retirées','ReportHeading');findings(data['removed'])
    elif kind=='evaluation':
        add('Évaluation SAST du corpus contrôlé','ReportHeading')
        add('Avant : '+data['before_id']);add('Après : '+data['after_id'])
        add('Mesures par cas déclaré du benchmark, sans généralisation à Juice Shop, ZAP ou Trivy.')
        rows=[['Profil','TP','FP','FN','TN','Précision','Rappel','F1']]
        for key,label in [('before','Avant'),('after','Après')]:
            d=data[key]
            percent=lambda x:'Non définie' if x is None else f'{x*100:.1f} %'
            rows.append([label,d['TP'],d['FP'],d['FN'],d['TN'],percent(d['precision']),percent(d['recall']),'Non défini' if d['f1'] is None else f"{d['f1']:.2f}"])
        table(rows,[65,35,35,35,35,110,110,90])
        for key,label in [('before','Avant'),('after','Après')]:
            add('Décisions par cas - '+label,'ReportHeading')
            table([['Cas','Classification','Règles']]+[[c['id'],c['classification'],', '.join(c['rules']) or 'Aucune'] for c in data[key]['cases']],[130,85,300])
    else:
        raise ValueError('Unknown PDF report type')
    def footer(canvas,doc):
        canvas.setFont('Platform',8);canvas.setFillColor(colors.HexColor('#526b83'))
        canvas.drawString(40,25,'Security Platform - Rapport généré depuis les résultats archivés')
        canvas.drawRightString(A4[0]-40,25,f'Page {doc.page}')
    SimpleDocTemplate(buffer,pagesize=A4,leftMargin=40,rightMargin=40,topMargin=40,bottomMargin=48,
                      title='Security Platform - '+kind,author='Security Platform').build(story,onFirstPage=footer,onLaterPages=footer)
    return buffer.getvalue()
