from pathlib import Path
from docx import Document
from docx.shared import Inches,Pt,RGBColor
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
import re
src=Path('docs/SYSTEM_GAPS_AND_REMEDIATION.md'); out=Path('docs/MATEKK_CYBERCORE_SYSTEM_GAPS_UPDATED.docx')
d=Document(); sec=d.sections[0]; sec.top_margin=Inches(.65); sec.bottom_margin=Inches(.65); sec.left_margin=Inches(.7); sec.right_margin=Inches(.7)
for nm,size,col in [('Normal',9,'283444'),('Title',25,'12253D'),('Heading 1',16,'123B5D'),('Heading 2',12,'087E8B')]:
 s=d.styles[nm]; s.font.name='Aptos'; s.font.size=Pt(size); s.font.color.rgb=RGBColor.from_string(col); s.font.bold=nm!='Normal'
def addtext(p,t):
 # Plain text conversion retains all prose and the explicit GitHub URL.
 t=re.sub(r'\[([^]]+)\]\(([^)]+)\)',r'\1 (\2)',t); t=t.replace('**','').replace('`',''); p.add_run(t)
def shade(c,color):
 x=OxmlElement('w:shd'); x.set(qn('w:fill'),color); c._tc.get_or_add_tcPr().append(x)
lines=src.read_text(encoding='utf-8').splitlines(); i=0
while i<len(lines):
 s=lines[i].strip()
 if not s or s=='---': i+=1; continue
 if s.startswith('# '): p=d.add_paragraph(style='Title'); addtext(p,s[2:]); i+=1; continue
 if s.startswith('## '): d.add_heading(s[3:],1); i+=1; continue
 if s.startswith('### '): d.add_heading(s[4:],2); i+=1; continue
 if s.startswith('|'):
  rows=[]
  while i<len(lines) and lines[i].strip().startswith('|'):
   row=[x.strip() for x in lines[i].strip().strip('|').split('|')]; i+=1
   if not all(re.fullmatch(r':?-{3,}:?',x) for x in row): rows.append(row)
  if rows:
   n=max(map(len,rows)); tab=d.add_table(rows=0,cols=n); tab.alignment=WD_TABLE_ALIGNMENT.CENTER
   for ri,row in enumerate(rows):
    cells=tab.add_row().cells
    for ci,c in enumerate(cells):
     c.text=(re.sub(r'\*\*(.*?)\*\*',r'\1',row[ci]) if ci<len(row) else '').replace('`','')
     for p in c.paragraphs:
      p.paragraph_format.space_after=Pt(1)
      for r in p.runs:r.font.name='Aptos';r.font.size=Pt(7.2 if n>4 else 8);r.font.color.rgb=RGBColor.from_string('FFFFFF' if ri==0 else '283444');r.bold=(ri==0)
     if ri==0:shade(c,'123B5D')
     elif ri%2==0:shade(c,'F0F5F8')
   d.add_paragraph();
  continue
 if s.startswith('- '): p=d.add_paragraph(style='List Bullet'); addtext(p,s[2:]); i+=1; continue
 if re.match(r'^\d+\. ',s): p=d.add_paragraph(style='List Number'); addtext(p,re.sub(r'^\d+\. ','',s)); i+=1; continue
 p=d.add_paragraph(); addtext(p,s); i+=1
for sec in d.sections:
 p=sec.footer.paragraphs[0]; p.add_run('MATEKK CYBERCORE  |  SYSTEM GAPS').font.size=Pt(8)
d.core_properties.title='MATEKK CYBERCORE System Gaps and Remediation Plan';d.core_properties.subject='Prioritized system issues and solutions';d.save(out);print(out.resolve(),out.stat().st_size)

