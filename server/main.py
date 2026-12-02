import os, re, csv, io, secrets, html, time
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from pathlib import Path
import psycopg
from fastapi import FastAPI, HTTPException, Depends, UploadFile, File, Form, Request
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.responses import HTMLResponse, RedirectResponse
from pydantic import BaseModel, Field
security = HTTPBasic()
limits = defaultdict(deque)
def db():
    database_url = os.environ.get('DATABASE_URL')
    if database_url:
        return psycopg.connect(database_url, connect_timeout=5)
    return psycopg.connect(
        host='db', dbname='phonebook', user='phonebook',
        password=os.environ['DB_PASSWORD'], connect_timeout=5,
    )

@asynccontextmanager
async def lifespan(_app):
    if os.environ.get('DATABASE_URL'):
        schema = Path(__file__).with_name('schema.sql').read_text(encoding='utf-8')
        with db() as connection:
            connection.execute("SELECT pg_advisory_xact_lock(hashtext('yemen-phonebook-schema'))")
            connection.execute(schema)
    yield

app = FastAPI(title='Yemen Phonebook', lifespan=lifespan)
def admin(c: HTTPBasicCredentials=Depends(security)):
    if not (secrets.compare_digest(c.username.encode(), b'admin') and secrets.compare_digest(c.password.encode(), os.environ['ADMIN_PASSWORD'].encode())):
        raise HTTPException(401, 'Unauthorized', headers={'WWW-Authenticate':'Basic'})
def throttle(request: Request):
    key=request.client.host
    now=time.monotonic()
    q=limits[key]
    while q and now-q[0]>60: q.popleft()
    if len(q)>=20: raise HTTPException(429,'Too many requests')
    q.append(now)
def normalize(value):
    value=value.translate(str.maketrans('٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹','01234567890123456789'))
    value=re.sub(r'[\s()-]', '', value)
    if re.fullmatch(r'9677\d{8}',value): value='+'+value
    if value.startswith('00967'): value='+'+value[2:]
    if re.fullmatch(r'7\d{8}',value): value='+967'+value
    if not re.fullmatch(r'\+9677\d{8}',value): raise HTTPException(400,'Invalid Yemen mobile number')
    return value
@app.get('/health')
def health():
    with db() as c: c.execute('SELECT 1')
    return {'ok':True}
@app.get('/search', dependencies=[Depends(throttle)])
def search(q: str):
    q=q.strip()
    with db() as c:
        if re.match(r'^[+\d]',q):
            rows=c.execute('SELECT phone,name FROM entries WHERE published AND phone=%s LIMIT 10',(normalize(q),)).fetchall()
        else:
            if not 3<=len(q)<=100: raise HTTPException(400,'Invalid name')
            rows=c.execute('SELECT phone,name FROM entries WHERE published AND name=%s LIMIT 10',(q,)).fetchall()
    return [{'phone':p,'name':n} for p,n in rows]
class Report(BaseModel):
    phone:str
    reason:str=Field(min_length=3,max_length=500)
@app.post('/report', dependencies=[Depends(throttle)])
def report(r:Report):
    with db() as c: c.execute('INSERT INTO reports(phone,reason) VALUES(%s,%s)',(normalize(r.phone),r.reason))
    return {'ok':True}
@app.get('/admin',response_class=HTMLResponse,dependencies=[Depends(admin)])
def panel():
    with db() as c:
        rows=c.execute('SELECT id,phone,name,source,published FROM entries ORDER BY id DESC LIMIT 100').fetchall()
        reports=c.execute('SELECT phone,reason FROM reports ORDER BY id DESC LIMIT 100').fetchall()
    token=secrets.token_urlsafe(32)
    tokens[token]=time.monotonic()
    esc=lambda x:html.escape(str(x))
    hidden=f'<input type="hidden" name="token" value="{token}">'
    body='<meta charset="utf-8"><main dir="rtl"><h1>إدارة دليل الهاتف اليمني</h1><p>استورد البيانات المصرح بها فقط. السجلات الجديدة مخفية حتى مراجعتها.</p>'
    body+=f'<form action="/admin/import" method="post" enctype="multipart/form-data">{hidden}<input type="file" name="file" accept=".csv" required><button>استيراد</button></form>'
    for i,p,n,s,pub in rows:
        body+=f'<p>{esc(p)} | {esc(n)} | {esc(s)} | {pub}<form method="post" action="/admin/entry">{hidden}<input type="hidden" name="id" value="{i}"><button name="action" value="publish">نشر</button><button name="action" value="hide">إخفاء</button><button name="action" value="delete">حذف</button></form></p>'
    body+='<h2>بلاغات الخصوصية والتصحيح</h2>'+''.join(f'<p>{esc(p)}: {esc(r)}</p>' for p,r in reports)+'</main>'
    return body
tokens={}
def csrf(token):
    now=time.monotonic()
    for k,v in list(tokens.items()):
        if now-v>1800: tokens.pop(k,None)
    if token not in tokens: raise HTTPException(403,'Reload admin page')
@app.post('/admin/import',dependencies=[Depends(admin)])
async def upload(file:UploadFile=File(...),token:str=Form(...)):
    csrf(token)
    raw=await file.read(5_000_001)
    if len(raw)>5_000_000: raise HTTPException(413,'File too large')
    try:
        rows=csv.DictReader(io.StringIO(raw.decode('utf-8-sig')))
        with db() as c:
            for row in rows:
                p=normalize(row['phone']); n=row['name'].strip(); s=row['source'].strip()
                if not n or not s or len(n)>200 or len(s)>500: raise ValueError()
                c.execute('INSERT INTO entries(phone,name,source) VALUES(%s,%s,%s) ON CONFLICT DO NOTHING',(p,n,s))
    except (ValueError,KeyError,UnicodeError): raise HTTPException(400,'Invalid CSV')
    return RedirectResponse('/admin',303)
@app.post('/admin/entry',dependencies=[Depends(admin)])
def entry(id:int=Form(...),action:str=Form(...),token:str=Form(...)):
    csrf(token)
    with db() as c:
        if action=='delete': c.execute('DELETE FROM entries WHERE id=%s',(id,))
        elif action in ('publish','hide'): c.execute('UPDATE entries SET published=%s WHERE id=%s',(action=='publish',id))
        else: raise HTTPException(400,'Invalid action')
    return RedirectResponse('/admin',303)
