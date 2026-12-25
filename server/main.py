import itertools
import os, re, csv, io, secrets, html, time
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from pathlib import Path
import psycopg
from fastapi import FastAPI, HTTPException, Depends, UploadFile, File, Form, Request
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.responses import HTMLResponse, RedirectResponse
from pydantic import BaseModel, Field
security = HTTPBasic(auto_error=False)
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
def check_credentials(c: HTTPBasicCredentials):
    if not (secrets.compare_digest(c.username.encode(), b'admin') and secrets.compare_digest(c.password.encode(), os.environ['ADMIN_PASSWORD'].encode())):
        raise HTTPException(401, 'Unauthorized', headers={'WWW-Authenticate':'Basic'})
def throttle(request: Request):
    key=request.client.host
    now=time.monotonic()
    q=limits[key]
    while q and now-q[0]>60: q.popleft()
    if len(q)>=20: raise HTTPException(429,'Too many requests')
    q.append(now)

from threading import Lock
_session_lock=Lock()
_sessions={}
_cookie='__Host-directory_session'
def admin(request:Request,c:HTTPBasicCredentials=Depends(security)):
    if c is not None:
        check_credentials(c)
        return
    sid=request.cookies.get(_cookie,'')
    with _session_lock:
        if _sessions.get(sid,0)>time.monotonic():
            return
    raise HTTPException(401,'Unauthorized',headers={'WWW-Authenticate':'Basic'})

def form_origin(request:Request):
    if request.headers.get('origin')!='https://'+request.headers.get('host',''):
        raise HTTPException(403,'Open the sign-in page on this site')

_login_headers={'Cache-Control':'no-store','X-Frame-Options':'DENY','Referrer-Policy':'same-origin',
                'Content-Security-Policy':"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"}
def login_page(failed=False):
    return HTMLResponse("""<!doctype html><html lang="ar" dir="rtl"><meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1"><title>دخول إدارة دليل الهاتف اليمني</title>
    <style>body{font:17px/1.7 system-ui;background:#eef5f4;color:#143638;margin:0}main{background:white;border-radius:18px;margin:8vh auto;padding:24px;width:min(82%,400px)}h1{font-size:24px}input,button{box-sizing:border-box;width:100%;padding:12px;font:inherit;border:1px solid #91aeac;border-radius:9px;margin:6px 0 16px}button{background:#006354;color:white}small{color:#466}</style>
    <main><small>دليل الهاتف اليمني</small><h1>دخول الإدارة</h1>"""+
    ('<p role="alert">لم ينجح تسجيل الدخول. تحقّق من بيانات الإدارة.</p>' if failed else '')+
    """<form method="post" action="/admin-login"><label for="user">اسم المستخدم</label>
    <input dir="ltr" id="user" name="username" autocomplete="username" required maxlength="80">
    <label for="pass">كلمة المرور</label>
    <input dir="ltr" id="pass" name="password" type="password" autocomplete="current-password" required maxlength="512">
    <button type="submit">تسجيل الدخول</button></form><small>تنتهي الجلسة بعد ساعتين. سجّل الخروج عند الانتهاء.</small></main></html>""",
    headers=_login_headers)

@app.get('/admin-login',include_in_schema=False)
def login():
    return login_page()

@app.post('/admin-login',include_in_schema=False)
def enter(request:Request, username:str=Form(...),password:str=Form(...)):
    form_origin(request)
    throttle(request)
    try:
        check_credentials(HTTPBasicCredentials(username=username,password=password))
    except HTTPException as error:
        if error.status_code!=401: raise
        return login_page(True)
    now=time.monotonic()
    sid=secrets.token_urlsafe(32)
    with _session_lock:
        for k in list(_sessions):
            if _sessions[k]<=now:_sessions.pop(k,None)
        _sessions.pop(request.cookies.get(_cookie,''),None)
        _sessions[sid]=now+7200
    resp=RedirectResponse('/admin',303,headers={'Cache-Control':'no-store'})
    resp.set_cookie(_cookie,sid,max_age=7200,httponly=True,secure=True,samesite='strict',path='/')
    return resp

@app.post('/admin/logout',include_in_schema=False)
def logout(request:Request):
    form_origin(request)
    with _session_lock:
        _sessions.pop(request.cookies.get(_cookie,''),None)
    resp=RedirectResponse('/admin-login',303)
    resp.delete_cookie(_cookie,path='/',secure=True,httponly=True,samesite='strict')
    return resp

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

# Synthetic-only demo catalog. All values are constructed from counters.
# It intentionally contains no real phone number, original CSV row, or personal name.
DEMO_RECORDS = 4_166_729
DEMO_GROUP_SIZE = 12
DEMO_GROUPS, DEMO_EXTRA = divmod(DEMO_RECORDS, DEMO_GROUP_SIZE)
DEMO_SAMPLE = "DEMO-000001"

def demo_record(group, row):
    serial = (group - 1) * DEMO_GROUP_SIZE + min(group - 1, DEMO_EXTRA) + row
    return {
        "phone": f"DEMO-{group:06d}",
        "name": f"اسم تجريبي {serial:07d}",
        "is_demo": True,
        "source": "بيانات تجريبية غير حقيقية",
    }

def demo_search(q):
    """Return None for ordinary queries; an array for explicit demo queries."""
    q = q.strip().translate(str.maketrans("٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹", "01234567890123456789"))
    if q.casefold() == "demo" or q == "تجريبي" or q == "اسم تجريبي":
        q = DEMO_SAMPLE
    match = re.fullmatch(r"DEMO-(\d{6})", q, re.IGNORECASE | re.ASCII)
    if match:
        group = int(match.group(1))
        if not 1 <= group <= DEMO_GROUPS:
            return []
        size = DEMO_GROUP_SIZE + int(group <= DEMO_EXTRA)
        return [demo_record(group, row) for row in range(1, size + 1)]
    match = re.fullmatch(r"اسم تجريبي\s+(\d{7})", q, re.ASCII)
    if match:
        serial = int(match.group(1))
        if not 1 <= serial <= DEMO_RECORDS:
            return []
        extra_rows = DEMO_EXTRA * (DEMO_GROUP_SIZE + 1)
        if serial <= extra_rows:
            group, offset = divmod(serial - 1, DEMO_GROUP_SIZE + 1)
            group += 1
        else:
            group, offset = divmod(serial - extra_rows - 1, DEMO_GROUP_SIZE)
            group += DEMO_EXTRA + 1
        return [demo_record(group, offset + 1)]
    return None

@app.get('/demo-info', dependencies=[Depends(throttle)])
def demo_info():
    return {
        "is_demo": True,
        "label": "بيانات تجريبية غير حقيقية؛ المعرّفات غير قابلة للاتصال",
        "records": DEMO_RECORDS,
        "identifiers": DEMO_GROUPS,
        "names_per_identifier": "12–13",
        "example_query": DEMO_SAMPLE,
    }

@app.get('/search', dependencies=[Depends(throttle)])
def search(q: str):
    q=q.strip()
    sample = demo_search(q)
    if sample is not None:
        return sample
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
def panel(source: str = ''):
    with db() as c:
        rows=c.execute('SELECT id,phone,name,source,published FROM entries ORDER BY id DESC LIMIT 100').fetchall()
        reports=c.execute('SELECT phone,reason FROM reports ORDER BY id DESC LIMIT 100').fetchall()
        sources=c.execute('SELECT DISTINCT source FROM entries ORDER BY source').fetchall()
    token=secrets.token_urlsafe(32)
    tokens[token]=time.monotonic()
    esc=lambda x:html.escape(str(x))
    hidden=f'<input type="hidden" name="token" value="{token}">'
    body='<meta charset="utf-8"><main dir="rtl"><h1>إدارة دليل الهاتف اليمني</h1><p>استورد البيانات المصرح بها فقط. السجلات الجديدة مخفية حتى مراجعتها.</p>'
    body+='<form action="/admin/logout" method="post"><button>تسجيل الخروج</button></form>'
    body+='<section><h2>دليل تجريبي مستقل</h2><p>4,166,729 سجلًا افتراضيًا، 347,227 معرّفًا غير قابل للاتصال. لا يتضمن أسماء أو أرقامًا حقيقية ولا يغيّر سجلات المشتركين.</p><p><a href="/search?q=DEMO-000001">اختبار نتائج تجريبية</a> | <a href="/demo-info">إحصاءات الدليل التجريبي</a></p></section>'
    options=''.join('<option value="'+html.escape(str(row[0]),quote=True)+'"'+(' selected' if row[0]==source else '')+'>'+html.escape(str(row[0]))+'</option>' for row in sources if row[0])
    body+=CONSENT_UI.replace('<!--SOURCE_OPTIONS-->',options)+BULK_UI
    body+=f'<form action="/admin/import" method="post" enctype="multipart/form-data">{hidden}<input type="file" name="file" accept=".csv" required><button>استيراد</button></form>'
    for i,p,n,s,pub in rows:
        body+=f'<p>{esc(p)} | {esc(n)} | {esc(s)} | {pub}<form method="post" action="/admin/entry">{hidden}<input type="hidden" name="id" value="{i}"><button name="action" value="publish">نشر</button><button name="action" value="hide">إخفاء</button><button name="action" value="delete">حذف</button></form></p>'
    body+='<h2>طلبات الحذف والتصحيح</h2><p>البلاغ يمنع النشر الجماعي. تحقّق من صاحب الطلب قبل إخفاء النتائج. الإخفاء لا يحذف البيانات الأصلية.</p>'
    for p,r in reports:
        body+=f'<p>{esc(p)}: {esc(r)}</p><form method="post" action="/admin/hold">{hidden}<input type="hidden" name="phone" value="{esc(p)}"><button>إخفاء جميع نتائج الرقم</button></form>'
    body+='</main>'
    return HTMLResponse(body,headers={'Cache-Control':'no-store','X-Frame-Options':'DENY','Referrer-Policy':'same-origin'})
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
        elif action=='hide':
            c.execute("INSERT INTO reports(phone,reason) SELECT phone,'إيقاف النشر بقرار الإدارة' FROM entries WHERE id=%s",(id,))
            c.execute('UPDATE entries SET published=false WHERE id=%s',(id,))
        elif action=='publish':
            c.execute("LOCK TABLE reports IN SHARE MODE")
            if not c.execute("UPDATE entries e SET published=true WHERE id=%s AND NOT EXISTS(SELECT 1 FROM reports WHERE phone=e.phone)",(id,)).rowcount:
                raise HTTPException(409,'يوجد بلاغ على الرقم أو السجل غير موجود')
        else: raise HTTPException(400,'Invalid action')
    return RedirectResponse('/admin',303)

BULK_UI = r"""
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
main{max-width:860px;margin:auto;padding:12px;font:16px/1.6 system-ui;color:#172838;overflow-wrap:anywhere}
#batch{border:1px solid #b5d7d1;padding:16px;border-radius:15px;background:#f3faf8;margin:14px 0}
#batch h2{font-size:20px;margin:0}input,progress{max-width:100%}progress{width:100%;accent-color:#087664}
button{padding:7px 13px;margin:4px;border:1px solid #abb;border-radius:8px;background:white;color:#143644}
#start{background:#066757;color:white;font-weight:bold;padding:12px}button:disabled{opacity:.55}
</style>
<section id="batch">
<h2>استيراد جماعي</h2>
<p>اختر ملفات ZIP أو CSV معًا. لا حاجة لفك الضغط. اترك الصفحة مفتوحة حتى يكتمل الرفع. السجلات الجديدة مخفية، والتكرارات تُتجاهل.</p>
<input id="packs" type="file" multiple accept=".csv,.zip">
<p><button id="start" type="button">بدء الاستيراد أو استئنافه</button>
<button id="pause" type="button" disabled>توقف بعد الجزء الحالي</button></p>
<progress id="meter" value="0" max="1"></progress>
<div role="status" id="feedback">عند الانقطاع أعد اختيار نفس الملفات في هذا المتصفح. يُحفظ تقدم الأجزاء المكتملة فقط.</div>
</section>
<script>
(()=>{
const el=id=>document.getElementById(id), status=msg=>el('feedback').textContent=msg;
let stop=false;
el('pause').onclick=()=>{stop=true;el('pause').disabled=true};
async function parts(f){
 if(/\.csv$/i.test(f.name))return [{name:f.name,get:async()=>f}];
 const tail=new DataView(await f.slice(-65557).arrayBuffer());
 let e=tail.byteLength-22;
 while(e>=0&&tail.getUint32(e,true)!==0x06054b50)e--;
 if(e<0)throw Error('ملف ZIP غير صالح');
 const size=tail.getUint32(e+12,true),offset=tail.getUint32(e+16,true);
 if(size>2000000||offset+size>f.size)throw Error('الفهرس غير صالح');
 const d=new DataView(await f.slice(offset,offset+size).arrayBuffer()),out=[];
 for(let p=0;p<size;){
  if(d.getUint32(p,true)!==0x02014b50)throw Error('فهرس تالف');
  const n=d.getUint16(p+28,true),name=new TextDecoder().decode(new Uint8Array(d.buffer,p+46,n));
  const method=d.getUint16(p+10,true),len=d.getUint32(p+20,true),raw=d.getUint32(p+24,true),at=d.getUint32(p+42,true);
  p+=46+n+d.getUint16(p+30,true)+d.getUint16(p+32,true);
  if(!/\.csv$/i.test(name))continue;
  if(raw>5000000||len>5500000||![0,8].includes(method))throw Error('جزء غير مدعوم أو أكبر من خمسة ميغابايت');
  out.push({name,get:async()=>{
   const h=new DataView(await f.slice(at,at+30).arrayBuffer());
   const a=at+30+h.getUint16(26,true)+h.getUint16(28,true);
   let stream=f.slice(a,a+len).stream();
   if(method===8)stream=stream.pipeThrough(new DecompressionStream('deflate-raw'));
   const chunks=[];let count=0;
   for await(const b of stream){count+=b.length;if(count>raw)throw Error('حجم غير صالح');chunks.push(b)}
   if(count!==raw)throw Error('جزء ناقص');
   return new Blob(chunks);
  }});
 }
 if(!out.length)throw Error('لا توجد ملفات CSV داخل الأرشيف');
 return out;
}
el('start').onclick=async()=>{
 const files=Array.from(el('packs').files);
 if(!files.length)return status('اختر الملفين أولًا');
 el('packs').disabled=el('start').disabled=true;el('pause').disabled=false;stop=false;
 let done=0,added=0,skipped=0,last='';
 try{
  const jobs=(await Promise.all(files.map(parts))).flat();
  el('meter').max=jobs.length;el('meter').value=0;
  for(const item of jobs){
   if(stop)break;
   last=item.name;status('الجزء '+(done+1)+' من '+jobs.length+' — '+last+' | أضيف في هذه الجلسة '+added);
   const file=await item.get();
   if(!file.size||file.size>5000000)throw Error('حجم الملف غير مناسب');
   const key='bulk1:'+Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',await file.arrayBuffer()))).join('.');
   let complete=false;try{complete=localStorage.getItem(key)==='ok'}catch{}
   if(!complete){
    const data=new FormData();data.append('token',document.querySelector('input[name=token]').value);
    data.append('file',file,'batch.csv');
    const res=await fetch('/admin/batch',{method:'POST',body:data,credentials:'same-origin'});
    if(!res.ok)throw Error(res.status===403?'حدّث الصفحة وأعد اختيار الملفات':'تعذر الاستيراد، رمز '+res.status);
    const result=await res.json();
    if(!Number.isInteger(result.added))throw Error('لم يتأكد حفظ الجزء');
    added+=result.added;
    try{localStorage.setItem(key,'ok')}catch{}
   }else skipped++;
   el('meter').value=++done;
  }
  status((done===jobs.length?'اكتمل الاستيراد':'توقف مؤقتًا')+' — '+done+' من '+jobs.length+'، أجزاء سابقة '+skipped+'، أضيف في هذه الجلسة '+added+' سجلًا مخفيًا. حدّث الصفحة لعرض الأحدث.');
 }catch(e){status('توقف عند '+last+' بعد '+done+' أجزاء. '+e.message+' . يمكنك استئناف الاستيراد.')}
 finally{el('packs').disabled=el('start').disabled=false;el('pause').disabled=true}
};
})();
</script>
"""

@app.post('/admin/batch',dependencies=[Depends(admin)])
def batch(file:UploadFile=File(...), token:str=Form(...)):
    csrf(token)
    raw=file.file.read(5_000_001)
    if len(raw)>5_000_000:
        raise HTTPException(413,'File too large')
    try:
        reader=csv.DictReader(io.StringIO(raw.decode('utf-8-sig'),newline=''), strict=True)
        if reader.fieldnames!=['phone','name','source']:
            raise ValueError()
        total=added=0
        with db() as c:
            while True:
                phones,names,sources=[],[],[]
                for row in itertools.islice(reader,4000):
                    if None in row or None in row.values():
                        raise ValueError()
                    phone=normalize(row['phone'])
                    name,source=row['name'].strip(),row['source'].strip()
                    if not 0<len(name)<=200 or not 0<len(source)<=500 or '\x00' in name+source:
                        raise ValueError()
                    phones.append(phone);names.append(name);sources.append(source)
                if not phones:
                    break
                total+=len(phones)
                added+=c.execute('''INSERT INTO entries(phone,name,source,published)
                    SELECT p,n,s,false FROM unnest(%s::text[],%s::text[],%s::text[]) AS r(p,n,s)
                    ON CONFLICT (phone,name) DO NOTHING''',(phones,names,sources)).rowcount
            if not total:
                raise ValueError()
    except (ValueError,UnicodeError,csv.Error):
        raise HTTPException(400,'Invalid CSV')
    tokens[token]=time.monotonic()
    return {'added':added,'total':total}

import datetime as dt
import hashlib
from fastapi.responses import Response
FIELDS=['phone','name','consent_ref','consent_date','scope']
CONSENT_UI="""
<section style="background:#f3f6fa;padding:16px;border-radius:12px">
<h2>موافقات النشر</h2>
<p>استعمل فقط موافقات موثقة للبحث العام بالاسم والرقم. كل صف يخص اسمًا ورقمًا معًا. احتفظ بالإثبات خارج الملف، وأدخل مرجعه فقط. لا يتم التحقق من صحة الإثبات تلقائيًا.</p>
<a href="/admin/consent-template" download>تنزيل قالب CSV فارغ</a>
<p>التاريخ بصيغة YYYY-MM-DD والنطاق public_lookup. الحد ٥٠٠٠ صف لكل ملف. أي رقم لديه بلاغ أو منع يبقى خارج النشر الجماعي.</p>
<form id="approval"><label>المصدر: <select name="source" id="consentSource"><option value="">جميع المصادر</option><!--SOURCE_OPTIONS--></select></label><input name="file" type="file" accept=".csv" required><button>معاينة المطابقات</button></form>
<div role="status" id="summary"></div>
<button type="button" hidden id="confirmConsent">نشر المطابقات المؤهلة فقط</button>
<script>
(()=>{
const f=document.getElementById('approval'), b=document.getElementById('confirmConsent'), out=document.getElementById('summary');
let ticket='';
f.onchange=()=>{ticket='';out.textContent='';b.hidden=true};
async function run(apply){
 const data=new FormData(f);
 data.set('token',document.querySelector('input[name=token]').value);
 if(apply)data.set('ticket',ticket);
 b.hidden=true;out.textContent='جارٍ التحقق…';
 for(const e of f.elements)e.disabled=true;
 try{
  const r=await fetch('/admin/consents',{method:'POST',body:data});
  const j=await r.json();
  if(!r.ok)throw Error(typeof j.detail==='string'?j.detail:'تعذر التحقق');
  ticket=j.ticket||'';
  out.textContent=(apply?'نُشر الآن '+j.added:'مؤهل للنشر '+j.eligible)+' | منشور سابقًا '+j.visible+' | محظور '+j.blocked+' | غير مطابق '+j.missing+' | مكرر '+j.duplicates;
  b.hidden=!ticket;
 }catch(err){out.textContent='لم يتم تأكيد العملية. '+err.message+' — أعد المعاينة للتحقق.'}
 finally{for(const e of f.elements)e.disabled=false}
}
f.onsubmit=e=>{e.preventDefault();run(false)};
b.onclick=()=>{if(ticket&&confirm('هل تحققت من المراجع ومن إذن أصحاب السجلات بإظهار الاسم والرقم لمستخدمي التطبيق؟'))run(true)};
})();
</script></section>
"""

@app.get('/admin/consent-template',dependencies=[Depends(admin)])
def template():
    return Response(('\ufeff'+','.join(FIELDS)+'\r\n').encode(),media_type='text/csv',
                    headers={'Content-Disposition':'attachment; filename=consents.csv'})

def read_consent(raw):
    if len(raw)>2_000_000:raise HTTPException(413,'حجم الملف أكبر من ٢ ميغابايت')
    result={}
    total=0
    try:
        reader=csv.DictReader(io.StringIO(raw.decode('utf-8-sig'),newline=''),strict=True)
        if reader.fieldnames!=FIELDS:raise HTTPException(400,'استخدم عناوين القالب بالترتيب نفسه')
        today=dt.datetime.now(dt.timezone.utc).date()
        for row in reader:
            total+=1
            if total>5000:raise HTTPException(400,'الحد ٥٠٠٠ صف')
            if None in row or None in row.values():raise ValueError
            phone,name,ref,date,scope=[row[k].strip() for k in FIELDS]
            phone=normalize(phone)
            if not name or len(name)>200 or not re.fullmatch(r'[\w./:-]{1,120}',ref) or scope!='public_lookup':raise ValueError
            if not re.fullmatch(r'\d{4}-\d{2}-\d{2}',date) or dt.date.fromisoformat(date)>today:raise ValueError
            if any(ord(x)<32 for x in name):raise ValueError
            if (phone,name) in result and result[phone,name]!=(ref,date):raise ValueError
            result[phone,name]=(ref,date)
    except (UnicodeError,csv.Error,ValueError):
        raise HTTPException(400,'بيانات غير صالحة قرب السطر '+str(total+1))
    if not result:raise HTTPException(400,'القالب فارغ')
    return result,total-len(result)

MATCH_SQL="""SELECT i.p,i.n,e.id,e.published,EXISTS(SELECT 1 FROM reports r WHERE r.phone=i.p)
 FROM unnest(%s::text[],%s::text[]) AS i(p,n)
 LEFT JOIN LATERAL (SELECT id,published FROM entries
 WHERE phone=i.p AND name=i.n LIMIT 1) e ON true"""
def classify(rows):
    counts=dict(blocked=0,visible=0,missing=0)
    eligible={}
    for p,n,i,pub,blocked in rows:
        if blocked:counts['blocked']+=1
        elif i is None:counts['missing']+=1
        elif pub:counts['visible']+=1
        else:eligible[i]=(p,n)
    return counts,eligible

_previews={}
_preview_lock=Lock()
@app.post('/admin/consents',dependencies=[Depends(admin)])
def consents(file:UploadFile=File(...),token:str=Form(...),ticket:str=Form(''),source:str=Form('')):
    csrf(token)
    raw=file.file.read(2_000_001)
    items,dupes=read_consent(raw)
    signature=hashlib.sha256(raw+b'\x00'+source.encode()).digest()
    now=time.monotonic()
    with _preview_lock:
        for k in list(_previews):
            if _previews[k][0]<now:_previews.pop(k,None)
        saved=_previews.pop(ticket,None) if ticket else None
    if ticket and (not saved or saved[1:3]!=(token,signature)):
        raise HTTPException(409,'انتهت المعاينة أو تغير الملف')
    with db() as c:
        c.execute("SET LOCAL lock_timeout = '3s'")
        if ticket:c.execute("LOCK TABLE reports IN SHARE MODE")
        sql= MATCH_SQL.replace('AND name=i.n LIMIT 1','AND name=i.n AND source=%s LIMIT 1') if source else MATCH_SQL
        params=([p for p,n in items],[n for p,n in items])
        rows=c.execute(sql,params+(source,) if source else params).fetchall()
        counts,selected=classify(rows)
        counts.update(duplicates=dupes,eligible=len(selected),added=0)
        if not ticket:
            if selected:
                key=secrets.token_urlsafe(32)
                with _preview_lock:
                    if len(_previews)>=32: _previews.pop(next(iter(_previews)))
                    _previews[key]=(now+600,token,signature,selected)
                counts['ticket']=key
            return counts
        if saved[3]!=selected:raise HTTPException(409,'تغيرت المطابقات. أعد المعاينة')
        c.execute("""CREATE TABLE IF NOT EXISTS directory_consent_audit(
        entry_id bigint NOT NULL, evidence_ref text NOT NULL, granted_on date NOT NULL,
        scope text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now())""")
        ids=list(selected)
        result=c.execute("""UPDATE entries SET published=true WHERE id=ANY(%s::bigint[])
                          AND NOT published RETURNING id,phone,name""",(ids,)).fetchall()
        if {i:(p,n) for i,p,n in result}!=selected:raise HTTPException(409,'تغيرت النتائج، أعد المعاينة')
        c.execute("""INSERT INTO directory_consent_audit(entry_id,evidence_ref,granted_on,scope)
        SELECT i,r,d::date,'public_lookup' FROM unnest(%s::bigint[],%s::text[],%s::text[]) AS a(i,r,d)""",
        (ids,[items[selected[i]][0] for i in ids],[items[selected[i]][1] for i in ids]))
        counts['added']=len(result)
    return counts

@app.post('/admin/hold',dependencies=[Depends(admin)])
def hold(request:Request,token:str=Form(...),phone:str=Form(...)):
    csrf(token)
    form_origin(request)
    p=normalize(phone)
    with db() as c:
        if not c.execute('SELECT 1 FROM reports WHERE phone=%s LIMIT 1',(p,)).fetchone():raise HTTPException(404,'لا يوجد بلاغ')
        c.execute('UPDATE entries SET published=false WHERE phone=%s AND published',(p,))
    return RedirectResponse('/admin',303)

CONSENT_UI += """
<p><a href="/admin/sources">إدارة قواعد البيانات</a></p>
"""

@app.get('/admin/sources', dependencies=[Depends(admin)])
def manage_sources():
    with db() as c:
        rows = c.execute("""
            SELECT source, COUNT(*),
            COUNT(*) FILTER (WHERE published)
            FROM entries
            GROUP BY source
            ORDER BY source
        """).fetchall()

    token = secrets.token_urlsafe(32)
    tokens[token] = time.monotonic()
    body = '<meta charset="utf-8"><main dir="rtl">'
    body += '<h1>إدارة قواعد البيانات</h1>'
    body += '<a href="/admin">العودة للإدارة وموافقات النشر</a>'

    for source, total, visible in rows:
        from urllib.parse import quote
        source_url = html.escape(quote(str(source), safe=""), quote=True)
        s = html.escape(str(source), quote=True)
        body += f"""
        <hr><h2>{s}</h2>
        <p><a href="/admin?source={source_url}#approval">معاينة ونشر السجلات ذات الموافقات</a></p>
        <p>الإجمالي: {total}</p>
        <p>المنشور: {visible}</p>
        <p>المخفي: {total-visible}</p>
        <form method="post" action="/admin/source-hide">
        <input type="hidden" name="source" value="{s}">
        <input type="hidden" name="token" value="{token}">
        <button>إخفاء جميع سجلات المصدر</button>
        </form>
        """

    return HTMLResponse(body + '</main>',
        headers={'Cache-Control':'no-store'})

@app.post('/admin/source-hide', dependencies=[Depends(admin)])
def source_hide(request: Request,
                source: str = Form(...),
                token: str = Form(...)):
    csrf(token)
    form_origin(request)
    with db() as c:
        c.execute("""
            UPDATE entries SET published=false
            WHERE source=%s
        """, (source,))
    return RedirectResponse('/admin/sources', 303)


@app.get('/admin/consent-sources', dependencies=[Depends(admin)])
def consent_sources():
    with db() as c:
        rows=c.execute('SELECT DISTINCT source FROM entries ORDER BY source').fetchall()
    return {'sources':[row[0] for row in rows]}
