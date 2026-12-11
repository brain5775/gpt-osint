import json
from io import BytesIO
from urllib.parse import urlparse
from fastapi import FastAPI, Request, Form, Depends, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware
from sqlalchemy.orm import Session
from sqlalchemy import select
from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
from app.db import Base, engine, get_db
from app.models import User, Case, Scan, Evidence
from app.security import hash_password, verify_password, session_secret
from app.intel import scan_phone, scan_email
Base.metadata.create_all(bind=engine)
app=FastAPI(title='Global OSINT Scanner',version='3.0.0')
app.add_middleware(SessionMiddleware,secret_key=session_secret(),same_site='lax',https_only=False)
app.mount('/static',StaticFiles(directory='app/static'),name='static')
templates=Jinja2Templates(directory='app/templates'); templates.env.filters['loads']=json.loads

def user_for(request,db):
    uid=request.session.get('user_id'); return db.get(User,int(uid)) if uid else None
def need_user(request,db):
    u=user_for(request,db)
    if not u: raise HTTPException(401,'Please sign in.')
    return u
def get_case(db,cid,uid):
    c=db.scalar(select(Case).where(Case.id==cid,Case.owner_id==uid))
    if not c: raise HTTPException(404,'Case not found.')
    return c
@app.get('/health')
def health(): return {'status':'ok','version':'3.0.0'}
@app.get('/',response_class=HTMLResponse)
def home(request:Request,db:Session=Depends(get_db)):
    u=user_for(request,db)
    if not u: return RedirectResponse('/login',303)
    cases=db.scalars(select(Case).where(Case.owner_id==u.id).order_by(Case.id.desc())).all()
    return templates.TemplateResponse(request=request,name='dashboard.html',context={'request':request,'user':u,'cases':cases})
@app.get('/register',response_class=HTMLResponse)
def register_page(request:Request): return templates.TemplateResponse(request=request,name='auth.html',context={'request':request,'mode':'register','error':None})
@app.post('/register')
def register(request:Request,username:str=Form(...),password:str=Form(...),db:Session=Depends(get_db)):
    username=username.strip()
    if len(username)<3 or len(password)<12: return templates.TemplateResponse(request=request,name='auth.html',context={'request':request,'mode':'register','error':'Username must be at least 3 characters; password must be at least 12.'},status_code=400)
    if db.scalar(select(User).where(User.username==username)): return templates.TemplateResponse(request=request,name='auth.html',context={'request':request,'mode':'register','error':'Username already exists.'},status_code=400)
    u=User(username=username,password_hash=hash_password(password)); db.add(u); db.commit(); db.refresh(u); request.session['user_id']=u.id
    return RedirectResponse('/',303)
@app.get('/login',response_class=HTMLResponse)
def login_page(request:Request): return templates.TemplateResponse(request=request,name='auth.html',context={'request':request,'mode':'login','error':None})
@app.post('/login')
def login(request:Request,username:str=Form(...),password:str=Form(...),db:Session=Depends(get_db)):
    u=db.scalar(select(User).where(User.username==username.strip()))
    if not u or not verify_password(password,u.password_hash): return templates.TemplateResponse(request=request,name='auth.html',context={'request':request,'mode':'login','error':'Invalid username or password.'},status_code=401)
    request.session.clear(); request.session['user_id']=u.id; return RedirectResponse('/',303)
@app.post('/logout')
def logout(request:Request): request.session.clear(); return RedirectResponse('/login',303)
@app.post('/cases')
def create_case(request:Request,title:str=Form(...),reference:str=Form(''),purpose:str=Form(''),db:Session=Depends(get_db)):
    u=need_user(request,db); title=title.strip()
    if title: db.add(Case(owner_id=u.id,title=title[:180],reference=reference[:100],purpose=purpose[:4000])); db.commit()
    return RedirectResponse('/',303)
@app.get('/cases/{cid}',response_class=HTMLResponse)
def case_page(cid:int,request:Request,db:Session=Depends(get_db)):
    u=need_user(request,db); c=get_case(db,cid,u.id)
    scans=db.scalars(select(Scan).where(Scan.case_id==cid).order_by(Scan.id.desc())).all(); ev=db.scalars(select(Evidence).where(Evidence.case_id==cid).order_by(Evidence.id.desc())).all()
    return templates.TemplateResponse(request=request,name='case.html',context={'request':request,'user':u,'case':c,'scans':scans,'evidence':ev})
@app.post('/cases/{cid}/scan')
def run_scan(cid:int,request:Request,target_type:str=Form(...),phone:str=Form(''),email:str=Form(''),region:str=Form('ZZ'),db:Session=Depends(get_db)):
    u=need_user(request,db); c=get_case(db,cid,u.id); items=[]
    if target_type in ('phone','both') and phone.strip(): items.append(('phone',phone.strip(),scan_phone(phone,region.upper() or 'ZZ')))
    if target_type in ('email','both') and email.strip(): items.append(('email',email.strip(),scan_email(email)))
    for kind,value,data in items: db.add(Scan(case_id=c.id,target_type=kind,target_value=value,result_json=json.dumps(data,ensure_ascii=False)))
    db.commit(); return RedirectResponse(f'/cases/{cid}',303)
@app.post('/cases/{cid}/evidence')
def add_evidence(cid:int,request:Request,title:str=Form(...),url:str=Form(''),note:str=Form(''),source_type:str=Form('Public web'),confidence:str=Form('Unassessed'),db:Session=Depends(get_db)):
    u=need_user(request,db); c=get_case(db,cid,u.id); url=url.strip()
    if url and urlparse(url).scheme not in ('http','https'): raise HTTPException(400,'Evidence URL must use http or https.')
    if title.strip(): db.add(Evidence(case_id=c.id,title=title[:180],url=url[:1000],note=note[:5000],source_type=source_type[:40],confidence=confidence[:30])); db.commit()
    return RedirectResponse(f'/cases/{cid}',303)
@app.post('/cases/{cid}/status')
def status(cid:int,request:Request,status:str=Form(...),db:Session=Depends(get_db)):
    u=need_user(request,db); c=get_case(db,cid,u.id)
    if status in ('Open','In progress','Closed'): c.status=status; db.commit()
    return RedirectResponse(f'/cases/{cid}',303)
@app.get('/cases/{cid}/report.pdf')
def report(cid:int,request:Request,db:Session=Depends(get_db)):
    u=need_user(request,db); c=get_case(db,cid,u.id); scans=db.scalars(select(Scan).where(Scan.case_id==cid)).all(); ev=db.scalars(select(Evidence).where(Evidence.case_id==cid)).all()
    buf=BytesIO(); doc=SimpleDocTemplate(buf,pagesize=A4,rightMargin=38,leftMargin=38,topMargin=38,bottomMargin=38); st=getSampleStyleSheet()
    story=[Paragraph('OSINT Investigation Report',st['Title']),Spacer(1,12),Paragraph(f'<b>Case:</b> {c.title}',st['BodyText']),Paragraph(f'<b>Reference:</b> {c.reference or "—"} | <b>Status:</b> {c.status}',st['BodyText']),Paragraph(f'<b>Purpose:</b> {c.purpose or "—"}',st['BodyText']),Spacer(1,14),Paragraph('Scan records',st['Heading2'])]
    for s in scans:
        d=json.loads(s.result_json); story.append(Paragraph(f'<b>{s.target_type.upper()}:</b> {s.target_value}',st['Heading3']))
        summary=(f"Valid: {d.get('valid')} | Region: {d.get('country')} | Type: {d.get('number_type')} | Carrier metadata: {d.get('carrier')}" if s.target_type=='phone' else f"Syntax valid: {d.get('syntax_valid')} | Domain: {d.get('domain')} | MX: {', '.join(d.get('mx',[])) or 'None'}")
        story.extend([Paragraph(summary,st['BodyText']),Paragraph('Metadata and search leads do not verify identity or wrongdoing.',st['Italic']),Spacer(1,7)])
    story.append(Paragraph('Evidence register',st['Heading2'])); rows=[['Title','Source','Confidence','URL / note']]
    for e in ev: rows.append([e.title[:55],e.source_type,e.confidence,(e.url or e.note or '—')[:140]])
    t=Table(rows,colWidths=[105,70,70,245],repeatRows=1); t.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,0),colors.HexColor('#dce8ee')),('GRID',(0,0),(-1,-1),.4,colors.grey),('VALIGN',(0,0),(-1,-1),'TOP'),('FONTSIZE',(0,0),(-1,-1),7)])); story.extend([t,Spacer(1,12),Paragraph('Use only where legally authorized. Verify evidence independently.',st['Italic'])]); doc.build(story)
    return Response(buf.getvalue(),media_type='application/pdf',headers={'Content-Disposition':f'attachment; filename="case-{cid}-report.pdf"'})
