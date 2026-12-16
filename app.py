#!/usr/bin/env python3
"""Student portal — Class-focused edition.
Run: python3 app.py [port]   (Python 3.9+; Windows: pip install tzdata)"""
import os, re, sys, math, csv, io, json, base64, time, hmac, uuid, html, sqlite3, secrets, hashlib, zipfile
from datetime import datetime, timezone, timedelta
from zoneinfo import ZoneInfo
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from http.cookies import SimpleCookie
from email.parser import BytesParser
from email import policy
from urllib.parse import parse_qs, urlparse, quote

HERE = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = (os.environ.get("PORTAL_DATA") or "").strip() or HERE
os.makedirs(DATA_DIR, exist_ok=True)
DB = os.path.join(DATA_DIR, "portal.db")
UP = os.path.join(DATA_DIR, "uploads")
MAX_MB = 25
MAX_COMMENT = 4000
ALLOWED = {"pdf", "doc", "docx", "ppt", "pptx", "xls", "xlsx", "jpg", "jpeg", "png", "txt", "mp4"}
KINDS = {
    "lesson": "មេរៀន",
    "homework": "កិច្ចការផ្ទះ",
    "exam": "ប្រឡង (Upload)",
    "quiz": "ប្រឡងអនឡាញ (Quiz)",
}
INLINE_EXTS = {"pdf", "jpg", "jpeg", "png", "txt", "mp4"}
MIME_TYPES = {
    "pdf": "application/pdf",
    "jpg": "image/jpeg",
    "jpeg": "image/jpeg",
    "png": "image/png",
    "txt": "text/plain; charset=utf-8",
    "mp4": "video/mp4",
}
os.makedirs(UP, exist_ok=True)
FAILED_LOGINS = {}
HTTPS_MODE = os.environ.get("PORTAL_HTTPS") == "1"
WEEKDAYS_KM = ["ច័ន្ទ", "អង្គារ", "ពុធ", "ព្រហស្បតិ៍", "សុក្រ", "សៅរ៍", "អាទិត្យ"]
JOIN_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


def get_tz():
    try:
        return ZoneInfo("Asia/Phnom_Penh")
    except Exception:
        return timezone(timedelta(hours=7))


TZ = get_tz()
E = lambda s: html.escape("" if s is None else str(s))
now = lambda: datetime.now(TZ).strftime("%Y-%m-%dT%H:%M")
nice = lambda t: E(t.replace("T", " ")) if t else ""
file_ext = lambda fn: fn.rsplit(".", 1)[-1].lower() if fn and "." in fn else ""
is_staff = lambda u: bool(u and u.get("role") in ("teacher", "admin"))
is_admin = lambda u: bool(u and u.get("role") == "admin")
today_iso = lambda: datetime.now(TZ).strftime("%Y-%m-%d")
today_wd = lambda: datetime.now(TZ).weekday()


def to_int(val, default=None):
    try:
        s = ("" if val is None else str(val)).strip()
        if not s:
            return default
        return int(s)
    except (ValueError, TypeError):
        return default


def to_float(val, default=0.0):
    try:
        s = ("" if val is None else str(val)).strip()
        if not s:
            return default
        x = float(s)
        return x if math.isfinite(x) else default
    except (ValueError, TypeError):
        return default


def tok_hash(tok):
    return hashlib.sha256(tok.encode()).hexdigest()


def csv_safe(v):
    s = "" if v is None else str(v)
    return "'" + s if s and s[0] in "=+-@\t\r" else s


def valid_dt(s):
    return bool(re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}", s or ""))


def valid_date(s):
    return bool(re.fullmatch(r"\d{4}-\d{2}-\d{2}", s or ""))


def valid_time(s):
    return bool(re.fullmatch(r"\d{2}:\d{2}", s or ""))


def parse_dt(s):
    try:
        return datetime.strptime(s, "%Y-%m-%dT%H:%M").replace(tzinfo=TZ)
    except Exception:
        return None


def safe_external_url(u):
    s = (u or "").strip()
    if not s:
        return ""
    low = s.lower()
    if low.startswith("https://"):
        return s
    if low.startswith("http://"):
        return "" if HTTPS_MODE else s
    return ""


def youtube_embed_url(u):
    s = safe_external_url(u)
    if not s:
        return ""
    m1 = re.search(r"(?:youtube\.com/watch\?v=|youtube\.com/shorts/)([A-Za-z0-9_-]{6,})", s)
    if m1:
        return f"https://www.youtube.com/embed/{m1[1]}"
    m2 = re.search(r"youtu\.be/([A-Za-z0-9_-]{6,})", s)
    if m2:
        return f"https://www.youtube.com/embed/{m2[1]}"
    return ""


def fmt_size(fn):
    if not fn:
        return ""
    p = os.path.join(UP, fn)
    try:
        sz = os.path.getsize(p)
    except OSError:
        return ""
    if sz < 1024:
        return f"{sz} B"
    if sz < 1024 * 1024:
        return f"{sz / 1024:.1f} KB"
    return f"{sz / (1024 * 1024):.1f} MB"


def db():
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    c.execute("pragma journal_mode=WAL")
    c.execute("pragma synchronous=NORMAL")
    c.execute("pragma busy_timeout=5000")
    return c


def hp(p, salt=None, iters=600000):
    salt = salt or secrets.token_hex(16)
    h = hashlib.pbkdf2_hmac("sha256", p.encode(), salt.encode(), iters).hex()
    return f"{iters}${salt}${h}"


def chk(p, h):
    if not h:
        return False
    parts = h.split("$")
    if len(parts) == 3:
        try:
            iters = int(parts[0])
        except ValueError:
            return False
        salt = parts[1]
        return hmac.compare_digest(hp(p, salt, iters), h)
    elif len(parts) == 2:
        salt = parts[0]
        return hmac.compare_digest(
            salt + "$" + hashlib.pbkdf2_hmac("sha256", p.encode(), salt.encode(), 100000).hex(), h)
    return False


def ensure_col(c, table, col, col_def):
    cols = [r["name"] for r in c.execute(f"pragma table_info({table})").fetchall()]
    if col not in cols:
        c.execute(f"alter table {table} add column {col} {col_def}")


def get_setting(c, key, default=""):
    try:
        r = c.execute("select val from settings where key=?", (key,)).fetchone()
        return r["val"] if r else default
    except Exception:
        return default


def set_setting(c, key, val):
    c.execute("insert or replace into settings(key,val) values(?,?)", (key, val))


def log_act(c, user_id, action, detail=""):
    try:
        c.execute("insert into activity_log(user_id,action,detail,at) values(?,?,?,?)",
                  (user_id, action, detail[:300], now()))
    except Exception:
        pass


def gen_join_code(c):
    for _ in range(20):
        code = "".join(secrets.choice(JOIN_ALPHABET) for _ in range(6))
        if not c.execute("select 1 from classes where join_code=?", (code,)).fetchone():
            return code
    return secrets.token_hex(4).upper()


def init():
    c = db()
    c.executescript("""
create table if not exists settings(key text primary key, val text);
create table if not exists users(id integer primary key,name text,role text,username text unique,pw text);
create table if not exists classes(id integer primary key,name text,teacher_id int default 0,join_code text default '',w_homework real default 0,w_quiz real default 0,w_exam real default 0,pass_pct real default 50);
create table if not exists class_teachers(class_id int,teacher_id int,primary key(class_id,teacher_id));
create table if not exists enroll(student_id int,class_id int,primary key(student_id,class_id));
create table if not exists items(id integer primary key,class_id int,kind text,title text,info text,file text,fname text,opens text,due text,max_score text,allow_resubmit int default 0,submissions_open int default 1,link_url text default '',duration_min int default 30,pinned int default 0);
create table if not exists subs(id integer primary key,item_id int,student_id int,file text,fname text,at text,late int,score text,feedback text,unique(item_id,student_id));
create table if not exists sessions(tok text primary key,user_id int,csrf text,last_used text default '');
create table if not exists item_views(item_id int,student_id int,viewed_at text,primary key(item_id,student_id));
create table if not exists comments(id integer primary key,item_id int,user_id int,body text,at text);
create table if not exists activity_log(id integer primary key,user_id int,action text,detail text,at text);
create table if not exists announcements(id integer primary key,class_id int,title text,body text,author_id int,at text);
create table if not exists attendance(id integer primary key,class_id int,student_id int,date text,status text,note text,unique(class_id,student_id,date));
create table if not exists quiz_questions(id integer primary key,item_id int,q text,opt_a text,opt_b text,opt_c text,opt_d text,correct_idx int,points real default 1);
create table if not exists quiz_attempts(id integer primary key,item_id int,student_id int,answers_json text,score real,max_score real,started_at text,submitted_at text,unique(item_id,student_id));
create table if not exists class_timetable(id integer primary key,class_id int,day_idx int,start_time text,end_time text,subject text,room text);
create table if not exists class_posts(id integer primary key,class_id int,user_id int,body text,at text,pinned int default 0,locked int default 0);
create table if not exists class_post_replies(id integer primary key,post_id int,user_id int,body text,at text);
create table if not exists report_notes(class_id int,student_id int,body text,at text,primary key(class_id,student_id));
""")
    for col, defn in [("allow_resubmit", "int default 0"), ("submissions_open", "int default 1"),
                      ("link_url", "text default ''"), ("duration_min", "int default 30"),
                      ("pinned", "int default 0")]:
        ensure_col(c, "items", col, defn)
    for col, defn in [("csrf", "text default ''"), ("last_used", "text default ''")]:
        ensure_col(c, "sessions", col, defn)
    for col, defn in [("teacher_id", "int default 0"), ("join_code", "text default ''"),
                      ("w_homework", "real default 0"), ("w_quiz", "real default 0"),
                      ("w_exam", "real default 0"), ("pass_pct", "real default 50")]:
        ensure_col(c, "classes", col, defn)
    if not c.execute("select 1 from users where role='admin'").fetchone():
        c.execute("update users set role='admin' where role='teacher'")
    for k, v in [("school_name", "ប្រព័ន្ធគ្រប់គ្រងថ្នាក់រៀន"), ("school_logo", ""),
                 ("session_days", "30"), ("max_mb", str(MAX_MB))]:
        if not c.execute("select 1 from settings where key=?", (k,)).fetchone():
            set_setting(c, k, v)
    # generate join codes for legacy classes
    for cl in c.execute("select id from classes where join_code='' or join_code is null").fetchall():
        c.execute("update classes set join_code=? where id=?", (gen_join_code(c), cl["id"]))
    try:
        days = to_int(get_setting(c, "session_days", "30"), 30)
        cutoff = (datetime.now(TZ) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M")
        c.execute("delete from sessions where last_used<>'' and last_used<?", (cutoff,))
    except Exception:
        pass
    if not c.execute("select 1 from users").fetchone():
        pw = (os.environ.get("TEACHER_INIT_PW") or "").strip()
        if not pw:
            pw = secrets.token_urlsafe(10)
            print("\n" + "=" * 70, file=sys.stderr, flush=True)
            print("FIRST RUN: Admin account created.", file=sys.stderr, flush=True)
            print("  Username: teacher", file=sys.stderr, flush=True)
            print(f"  Password: {pw}", file=sys.stderr, flush=True)
            print("=" * 70 + "\n", file=sys.stderr, flush=True)
        c.execute("insert into users(name,role,username,pw) values('អ្នកគ្រប់គ្រង','admin','teacher',?)", (hp(pw),))
    c.commit()
    c.close()


def save(fn, data):
    ext = fn.rsplit(".", 1)[-1].lower() if "." in fn else ""
    if ext not in ALLOWED or len(data) > MAX_MB * 1024 * 1024:
        return None
    name = uuid.uuid4().hex + "." + ext
    with open(os.path.join(UP, name), "wb") as fh:
        fh.write(data)
    return name


def copy_stored_file(fn):
    if not fn:
        return ""
    src = os.path.join(UP, fn)
    if not os.path.isfile(src):
        return ""
    ext = file_ext(fn)
    new_name = uuid.uuid4().hex + ("." + ext if ext else "")
    try:
        with open(src, "rb") as rf, open(os.path.join(UP, new_name), "wb") as wf:
            wf.write(rf.read())
        return new_name
    except OSError:
        return ""


def rm_file(fn):
    if fn:
        try:
            os.remove(os.path.join(UP, fn))
        except OSError:
            pass


def delete_item_data(c, iid):
    cur = c.execute("select * from items where id=?", (iid,)).fetchone()
    if not cur:
        return None
    for sr in c.execute("select file from subs where item_id=?", (iid,)).fetchall():
        rm_file(sr["file"])
    rm_file(cur["file"])
    c.execute("delete from subs where item_id=?", (iid,))
    c.execute("delete from item_views where item_id=?", (iid,))
    c.execute("delete from comments where item_id=?", (iid,))
    c.execute("delete from quiz_questions where item_id=?", (iid,))
    c.execute("delete from quiz_attempts where item_id=?", (iid,))
    c.execute("delete from items where id=?", (iid,))
    return cur


def web_viewer_html(url, fname):
    ext = file_ext(fname)
    if ext not in INLINE_EXTS:
        return ""
    safe_url = E(url)
    safe_name = E(fname)
    if ext == "pdf":
        media = (f'<iframe id="pv-frame" src="{safe_url}" title="{safe_name}" '
                 f'style="width:100%;height:560px;border:1px solid var(--ln);border-radius:8px;background:#fff"></iframe>')
    elif ext in {"jpg", "jpeg", "png"}:
        media = (f'<img id="pv-img" src="{safe_url}" alt="{safe_name}" '
                 f'style="max-width:100%;height:auto;border-radius:8px;display:block;margin:0 auto">')
    elif ext == "mp4":
        media = (f'<video id="pv-vid" controls playsinline webkit-playsinline preload="metadata" src="{safe_url}" '
                 f'style="width:100%;max-height:520px;border-radius:8px;background:#000"></video>')
    elif ext == "txt":
        media = (f'<iframe id="pv-frame" src="{safe_url}" title="{safe_name}" '
                 f'style="width:100%;height:320px;border:1px solid var(--ln);border-radius:8px;background:var(--bg)"></iframe>')
    else:
        return ""
    size_btns = (
        '<button type="button" class="secondary sm" onclick="setViewerSize(\'sm\')">តូច</button>'
        '<button type="button" class="secondary sm" onclick="setViewerSize(\'md\')">មធ្យម</button>'
        '<button type="button" class="secondary sm" onclick="setViewerSize(\'lg\')">ធំ</button>'
        '<button type="button" class="secondary sm" onclick="toggleFullscreen()">ពេញអេក្រង់</button>'
    )
    return (f'<div class="box"><div class="row" style="justify-content:space-between;margin-bottom:10px">'
            f'<b>មើលលើគេហទំព័រ</b><div class="row">{size_btns}</div></div><div id="pv-wrap">{media}</div></div>')


CSS = """
:root{--bg:#f3f6f8;--s:#fff;--ink:#14212b;--mu:#5b6b78;--ln:#d5dde3;--a:#1f6fb2;--ok:#1f8a70;--bad:#b5446e;--warn:#b36b00}
html[data-theme="dark"]{--bg:#0f1820;--s:#17232d;--ink:#e8eff4;--mu:#93a4b1;--ln:#2b3b48;--a:#6fa3d8;--ok:#4cbfa3;--bad:#e57aa0;--warn:#e5a94c}
@media(prefers-color-scheme:dark){html:not([data-theme="light"]){--bg:#0f1820;--s:#17232d;--ink:#e8eff4;--mu:#93a4b1;--ln:#2b3b48;--a:#6fa3d8;--ok:#4cbfa3;--bad:#e57aa0;--warn:#e5a94c}}
*{box-sizing:border-box}html{scroll-behavior:smooth}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.65 "Khmer OS Battambang","Battambang",Arial,sans-serif}
header{display:flex;justify-content:space-between;align-items:center;gap:16px;padding:10px 24px;background:var(--s);border-bottom:1px solid var(--ln);flex-wrap:wrap;position:sticky;top:0;z-index:20;box-shadow:0 1px 4px rgba(0,0,0,.04)}
header a,main a{color:var(--a)}
.brand{font-weight:700;text-decoration:none;font-size:1.1rem;color:var(--ink)!important;display:inline-flex;align-items:center;gap:8px;white-space:nowrap}
.nav-links{display:flex;gap:6px;align-items:center;flex-wrap:wrap;font-size:.92rem}
.nav-links > a,.nav-links > button,.nav-user{display:inline-flex;align-items:center;padding:6px 12px;border-radius:8px;line-height:1.35;margin:0;border:1px solid transparent;background:transparent;color:var(--ink);text-decoration:none;font-size:.92rem;cursor:pointer;transition:background .15s,border-color .15s,color .15s}
.nav-links > a:hover,.nav-links > button:hover{background:var(--bg);border-color:var(--ln);color:var(--a)}
.nav-user{color:var(--mu);font-weight:600;cursor:default;pointer-events:none}
.nav-divider{width:1px;height:20px;background:var(--ln);margin:0 4px}
.nav-links > .nav-theme{border:1px solid var(--ln);color:var(--a);background:transparent}
.nav-form{display:inline;margin:0}.nav-form button{margin:0;background:transparent;color:var(--bad);border:1px solid transparent;padding:6px 12px;border-radius:8px;font-size:.92rem}.nav-form button:hover{background:rgba(181,68,110,.08);border-color:rgba(181,68,110,.3)}
main{max-width:1100px;margin:0 auto;padding:24px 16px 84px}
h1{margin:0 0 12px;font-size:1.65rem}h2{font-size:1.2rem;margin:28px 0 10px}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px;margin-bottom:16px}
.stat-card{background:var(--s);border:1px solid var(--ln);border-radius:10px;padding:12px 14px}
.stat-num{font-size:1.45rem;font-weight:700;color:var(--a)}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(250px,1fr));gap:12px;margin-bottom:16px}
.card{display:flex;flex-direction:column;justify-content:space-between;gap:8px;background:var(--s);border:1px solid var(--ln);border-radius:10px;padding:16px;color:var(--ink)!important}
.card span,.mu{color:var(--mu);font-size:.9rem}
form.box,.box{background:var(--s);border:1px solid var(--ln);border-radius:10px;padding:16px;margin:12px 0}
.banner{background:var(--s);border-left:4px solid var(--ok);border-top:1px solid var(--ln);border-right:1px solid var(--ln);border-bottom:1px solid var(--ln);border-radius:8px;padding:10px 14px;margin-bottom:16px;color:var(--ok);font-weight:600}
label{display:block;margin:8px 0 3px;font-size:.92rem;color:var(--mu)}
input,select,textarea,button{font:inherit;color:var(--ink);background:var(--bg);border:1px solid var(--ln);border-radius:6px;padding:8px 10px;max-width:100%}
input[type=text],input[type=password],input[type=url],input[type=number],input[type=date],textarea,select{width:100%}textarea{min-height:84px}
input[type=checkbox],input[type=radio]{width:auto;accent-color:var(--a)}
button{background:var(--a);color:#fff;border:0;cursor:pointer;padding:8px 16px;margin-top:10px;border-radius:6px}
button:hover{opacity:.92}button:disabled{opacity:.55;cursor:not-allowed}
button.danger{background:var(--bad)}button.warn{background:var(--warn);color:#fff}
button.secondary{background:transparent;color:var(--a);border:1px solid var(--ln)}
button.sm{padding:5px 10px;margin-top:0;font-size:.84rem}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}.row input[type=text]{flex:1;min-width:150px}.row button{margin:0}
table{width:100%;border-collapse:collapse;background:var(--s);border:1px solid var(--ln);border-radius:10px;overflow:hidden}
td,th{padding:9px 12px;border-top:1px solid var(--ln);text-align:left;vertical-align:top;font-size:.92rem}
th{color:var(--mu);font-weight:600;border-top:0;background:rgba(127,127,127,.06);white-space:nowrap}
.tbl{overflow-x:auto}
.tag{display:inline-block;font-size:.78rem;border:1px solid var(--ln);border-radius:999px;padding:1px 9px;color:var(--mu);background:var(--bg)}
.badge-new{display:inline-block;font-size:.76rem;padding:1px 8px;border-radius:999px;background:var(--a);color:#fff;margin-left:6px}
.ok{color:var(--ok)}.bad{color:var(--bad)}.warn-txt{color:var(--warn)}
td input[type=text]{width:auto;min-width:75px}
.comment-item{padding:10px 0;border-top:1px solid var(--ln)}.comment-item:first-child{border-top:0;padding-top:0}
.top-btn{position:fixed;right:18px;bottom:18px;z-index:25;border-radius:999px;padding:8px 14px;margin:0;box-shadow:0 4px 12px rgba(0,0,0,.15)}
:focus-visible{outline:3px solid var(--a);outline-offset:2px}
.gb-tot{background:rgba(31,111,178,.08);font-weight:700}
.timer-box{background:var(--warn);color:#fff;padding:8px 14px;border-radius:8px;font-weight:700;display:inline-block}
.tabs{display:flex;gap:4px;border-bottom:1px solid var(--ln);margin-bottom:16px;flex-wrap:wrap;overflow-x:auto}
.tab{padding:8px 14px;border-radius:8px 8px 0 0;text-decoration:none;color:var(--mu);border:1px solid transparent;border-bottom:none;font-size:.9rem;white-space:nowrap}
.tab:hover{background:var(--bg)}
.tab.active{background:var(--s);color:var(--a);border-color:var(--ln);font-weight:600}
.att-row-actions{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px}
.badge-pin{background:var(--warn);color:#fff;font-size:.72rem;padding:1px 7px;border-radius:999px;margin-left:6px}
.post-item{padding:14px 0;border-top:1px solid var(--ln)}
.post-item:first-child{border-top:0;padding-top:0}
.post-reply{padding:8px 0 8px 20px;border-top:1px dashed var(--ln);margin-top:8px}
.print-only{display:none}
@media print{
  header,.nav-links,.tabs,.top-btn,button,.no-print,form{display:none!important}
  body{background:#fff}
  main{max-width:100%;padding:0}
  .print-only{display:block}
  .card,.box,table{border:1px solid #999;box-shadow:none}
}
"""

THEME_BOOTSTRAP = ("<script>try{const t=localStorage.getItem('portal_theme');"
                   "if(t==='dark'||t==='light')document.documentElement.setAttribute('data-theme',t)}"
                   "catch(e){}</script>")

UI_JS = """
(function(){
  window.toggleTheme = function(){
    const cur = document.documentElement.getAttribute('data-theme');
    const isDarkSystem = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
    const next = (cur === 'dark' || (!cur && isDarkSystem)) ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', next);
    try { localStorage.setItem('portal_theme', next); } catch(e) {}
  };
  window.filterTable = function(inputId, tableId){
    const q = (document.getElementById(inputId)?.value || '').toLowerCase().trim();
    const tbl = document.getElementById(tableId);
    if (!tbl) return;
    tbl.querySelectorAll('tbody tr').forEach(tr => {
      tr.style.display = tr.textContent.toLowerCase().includes(q) ? '' : 'none';
    });
  };
  window.setViewerSize = function(sz){
    const el = document.getElementById('pv-frame') || document.getElementById('pv-vid') || document.getElementById('pv-img');
    if (!el) return;
    const heights = {sm: '320px', md: '560px', lg: '820px'};
    if (el.tagName === 'IMG') {
      el.style.maxHeight = heights[sz] || '560px';
      el.style.width = 'auto';
    } else {
      el.style.height = heights[sz] || '560px';
      el.style.maxHeight = heights[sz] || '560px';
    }
  };
  window.toggleFullscreen = function(){
    const el = document.getElementById('pv-frame') || document.getElementById('pv-img') || document.getElementById('pv-vid');
    if (!el) return;
    const target = el.requestFullscreen ? el : document.getElementById('pv-wrap');
    if (document.fullscreenElement) {
      document.exitFullscreen().catch(()=>{});
    } else if (target && target.requestFullscreen) {
      target.requestFullscreen().catch(()=>{});
    }
  };
  window.setAllAttendance = function(val){
    document.querySelectorAll('select[name^="st_"]').forEach(s => { s.value = val; });
  };
  document.addEventListener('submit', function(ev){
    const form = ev.target;
    if (!form || form.dataset.noLock === '1') return;
    const btn = form.querySelector('button[type="submit"], button:not([type])');
    if (btn && !btn.dataset.locked) {
      btn.dataset.locked = '1';
      setTimeout(() => { btn.disabled = true; }, 10);
    }
  });
})();
"""


def csrf_field(u):
    tok = u["_csrf"] if u and u.get("_csrf") else ""
    return f'<input type="hidden" name="_csrf" value="{E(tok)}">'


def notice_banner(qs):
    msg = (qs.get("msg", [""])[0] or "").strip()
    if not msg:
        return ""
    return f'<div class="banner">{E(msg)}</div>'


def page(title, body, u=None, qs=None, c=None):
    close_c = False
    if c is None:
        c = db()
        close_c = True
    school_name = get_setting(c, "school_name", "ប្រព័ន្ធគ្រប់គ្រងថ្នាក់រៀន")
    if close_c:
        c.close()
    if u:
        extra_nav = ""
        if is_staff(u):
            t_link = '<a href="/teachers">គ្រូបង្រៀន</a>' if is_admin(u) else ''
            s_link = '<a href="/settings">ការកំណត់</a>' if is_admin(u) else ''
            b_link = '<a href="/backup">បម្រុងទុក</a>' if is_admin(u) else ''
            extra_nav = (
                '<a href="/students">សិស្ស</a>'
                f'{t_link}'
                '<a href="/announcements">ជូនដំណឹង</a>'
                f'{b_link}'
                '<a href="/logs">កំណត់ហេតុ</a>'
                f'{s_link}'
            )
        else:
            extra_nav = (
                '<a href="/todo">កិច្ចការត្រូវធ្វើ</a>'
                '<a href="/announcements">ជូនដំណឹង</a>'
                '<a href="/join">ចូលថ្នាក់ដោយកូដ</a>'
            )
        who = (
            '<div class="nav-links">'
            f'<span class="nav-user">{E(u["name"])}</span>'
            '<span class="nav-divider"></span>'
            f'{extra_nav}'
            '<a href="/password">ប្តូរពាក្យសម្ងាត់</a>'
            '<button type="button" class="nav-theme" onclick="toggleTheme()">ពន្លឺ / ងងឹត</button>'
            f'<form method="post" action="/logout" class="nav-form">{csrf_field(u)}<button type="submit">ចាកចេញ</button></form>'
            '</div>'
        )
    else:
        who = (
            '<div class="nav-links">'
            '<button type="button" class="nav-theme" onclick="toggleTheme()">ពន្លឺ / ងងឹត</button>'
            '</div>'
        )
    bn = notice_banner(qs or {})
    top_btn = '<button type="button" class="secondary top-btn" onclick="window.scrollTo({top:0,behavior:\'smooth\'})">&uarr; ទៅលើ</button>' if u else ""
    return (f'<!doctype html><html lang="km"><head><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width,initial-scale=1"><title>{E(title)} - {E(school_name)}</title>'
            f'<link rel="stylesheet" href="/static/app.css?v=6">{THEME_BOOTSTRAP}</head><body>'
            f'<header><a class="brand" href="/">{E(school_name)}</a>{who}</header>'
            f'<main>{bn}{body}</main>{top_btn}'
            f'<script src="/static/app.js?v=6"></script></body></html>')


def login_page(msg=""):
    m = f'<p class="bad">{E(msg)}</p>' if msg else ""
    return page("ចូលប្រើប្រាស់", f'<h1>ចូលប្រើប្រាស់</h1>{m}<form class="box" method="post" action="/login" style="max-width:380px">'
                '<label>ឈ្មោះអ្នកប្រើ (Username)</label><input type="text" name="username" autocomplete="username" required autofocus>'
                '<label>ពាក្យសម្ងាត់ (Password)</label><input type="password" name="password" autocomplete="current-password" required>'
                '<button>ចូលប្រើ</button></form>')


def member(c, u, cid):
    cl = c.execute("select * from classes where id=?", (cid,)).fetchone()
    if not cl:
        return False
    if is_admin(u):
        return True
    if u["role"] == "teacher":
        if not cl["teacher_id"] or cl["teacher_id"] == u["id"]:
            return True
        return bool(c.execute("select 1 from class_teachers where class_id=? and teacher_id=?", (cid, u["id"])).fetchone())
    return bool(c.execute("select 1 from enroll where student_id=? and class_id=?", (u["id"], cid)).fetchone())


def can_manage_class(c, u, cid):
    return is_staff(u) and member(c, u, cid)


def fmt_score(score, max_score):
    sc = (score or "").strip()
    mx = (max_score or "").strip()
    if sc and mx:
        return f"{E(sc)} / {E(mx)}"
    if sc:
        return E(sc)
    return ""


def clean_score(val, mx=""):
    v = (val or "").strip()
    if not v:
        return ""
    try:
        x = float(v)
    except ValueError:
        return None
    if not math.isfinite(x) or x < 0:
        return None
    m = to_float(mx, 0)
    if m and x > m:
        return None
    return f"{x:g}"


def status(s, max_score=""):
    sid = None if not s else (s["sid"] if "sid" in s.keys() else s["id"])
    if not sid:
        return '<span class="mu">មិនទាន់ផ្ញើ</span>'
    t = '<span class="bad">ផ្ញើយឺតកំណត់</span>' if s["late"] else '<span class="ok">បានផ្ញើរួច</span>'
    sc = fmt_score(s["score"], max_score)
    if sc:
        t += f' &middot; ពិន្ទុ៖ <b>{sc}</b>'
    return t


def class_tabs(cid, active, T):
    tabs = [("all", f"/class/{cid}", "ទាំងអស់")]
    for k, lbl in [("lesson", "មេរៀន"), ("homework", "កិច្ចការផ្ទះ"), ("exam", "ប្រឡង"), ("quiz", "Quiz")]:
        tabs.append((k, f"/class/{cid}?tab={k}", lbl))
    if T:
        tabs += [
            ("gradebook", f"/class/{cid}/gradebook", "📊 ពិន្ទុ"),
            ("attendance", f"/class/{cid}/attendance", "✅ វត្តមាន"),
            ("calendar", f"/class/{cid}/calendar", "📅 ប្រតិទិន"),
            ("discussion", f"/class/{cid}/discussion", "💬 ពិភាក្សា"),
            ("students", f"/class/{cid}/students", "👥 សិស្ស"),
            ("analytics", f"/class/{cid}/analytics", "📈 វិភាគ"),
            ("reports", f"/class/{cid}/report", "📄 ព្រឹត្តិបត្រ"),
            ("settings", f"/class/{cid}/settings", "⚙️ កំណត់"),
        ]
    else:
        tabs += [
            ("attendance", f"/class/{cid}/attendance", "✅ វត្តមាន"),
            ("calendar", f"/class/{cid}/calendar", "📅 ប្រតិទិន"),
            ("discussion", f"/class/{cid}/discussion", "💬 ពិភាក្សា"),
        ]
    html_t = '<div class="tabs">' + "".join(
        f'<a class="tab{" active" if k == active else ""}" href="{url}">{lbl}</a>'
        for k, url, lbl in tabs) + '</div>'
    return html_t


def class_grades(c, cid):
    """Return (cl, items, students, rows) - rows sorted by rank."""
    cl = c.execute("select * from classes where id=?", (cid,)).fetchone()
    items = c.execute(
        "select * from items where class_id=? and kind in ('homework','exam','quiz') order by id asc",
        (cid,)).fetchall()
    students = c.execute(
        "select u.id,u.name from users u join enroll e on e.student_id=u.id where e.class_id=? order by u.name",
        (cid,)).fetchall()
    subs = {}
    for s in c.execute(
        "select s.student_id,s.item_id,s.score from subs s join items i on i.id=s.item_id "
        "where i.class_id=? and i.kind in ('homework','exam','quiz')", (cid,)).fetchall():
        subs[(s["student_id"], s["item_id"])] = (s["score"] or "").strip()
    w_hw = to_float(cl["w_homework"], 0)
    w_qz = to_float(cl["w_quiz"], 0)
    w_ex = to_float(cl["w_exam"], 0)
    use_w = (w_hw + w_qz + w_ex) > 0
    weights = {"homework": w_hw, "quiz": w_qz, "exam": w_ex}
    pass_pct = to_float(cl["pass_pct"], 50)
    out = []
    for st in students:
        by_kind = {"homework": [], "quiz": [], "exam": []}
        sc_map = {}
        for it in items:
            sc = subs.get((st["id"], it["id"]), "")
            sc_map[it["id"]] = sc
            mx = to_float(it["max_score"], 0)
            if sc and mx > 0:
                try:
                    by_kind[it["kind"]].append(float(sc) / mx)
                except ValueError:
                    pass
        if use_w:
            num = den = 0.0
            for k, w in weights.items():
                if w > 0 and by_kind[k]:
                    num += (sum(by_kind[k]) / len(by_kind[k])) * w
                    den += w
            avg = (num / den * 100) if den > 0 else None
        else:
            ratios = [r for vals in by_kind.values() for r in vals]
            avg = (sum(ratios) / len(ratios) * 100) if ratios else None
        if avg is None:
            letter = ""
        elif avg >= 90:
            letter = "A"
        elif avg >= 80:
            letter = "B"
        elif avg >= 70:
            letter = "C"
        elif avg >= 60:
            letter = "D"
        elif avg >= pass_pct:
            letter = "E"
        else:
            letter = "F"
        out.append({"id": st["id"], "name": st["name"], "scores": sc_map,
                    "avg": avg, "letter": letter})
    out.sort(key=lambda r: (r["avg"] is None, -(r["avg"] or 0), r["name"]))
    for i, r in enumerate(out, 1):
        r["rank"] = i if r["avg"] is not None else None
    return cl, items, students, out


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 30

    def log_message(self, *a):
        pass

    def user(self):
        ck = SimpleCookie(self.headers.get("Cookie", ""))
        if "t" not in ck:
            return None
        tok = ck["t"].value
        th = tok_hash(tok)
        c = db()
        r = c.execute("select u.*,s.csrf,s.last_used from sessions s join users u on u.id=s.user_id where s.tok=?", (th,)).fetchone()
        if not r:
            c.close()
            return None
        cur_hour = now()[:13]
        if (r["last_used"] or "")[:13] != cur_hour:
            c.execute("update sessions set last_used=? where tok=?", (now(), th))
            c.commit()
        if not r["csrf"]:
            new_csrf = secrets.token_urlsafe(16)
            c.execute("update sessions set csrf=? where tok=?", (new_csrf, th))
            c.commit()
            r = c.execute("select u.*,s.csrf from sessions s join users u on u.id=s.user_id where s.tok=?", (th,)).fetchone()
        c.close()
        d = dict(r)
        d["_tok"] = th
        d["_csrf"] = r["csrf"] or ""
        return d

    def valid_csrf(self, u, f):
        sent = f.get("_csrf", "")
        return bool(u and u.get("_csrf") and sent and hmac.compare_digest(sent, u["_csrf"]))

    def send(self, code, body, ctype="text/html; charset=utf-8", extra=()):
        b = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        if ctype.startswith("text/html"):
            self.send_header("Content-Security-Policy",
                "default-src 'self'; "
                "script-src 'self' 'unsafe-inline'; "
                "style-src 'self' 'unsafe-inline'; "
                "img-src 'self' data:; media-src 'self'; "
                "frame-src 'self' https://www.youtube.com; "
                "frame-ancestors 'self'; base-uri 'self'; form-action 'self'")
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(b)

    def go(self, url, extra=(), msg=""):
        if msg:
            sep = "&" if "?" in url else "?"
            url = f"{url}{sep}msg={quote(msg)}"
        self.send(303, "", extra=[("Location", url)] + list(extra))

    def err(self, u, msg, code=400):
        self.send(code, page("មានបញ្ហា", f'<h1>មិនអាចដំណើរការបានទេ</h1><p>{E(msg)}</p>'
                                        '<p><a href="javascript:history.back()">ត្រឡប់ក្រោយ</a></p>', u))

    def form(self):
        n = to_int(self.headers.get("Content-Length", 0), 0)
        if n > MAX_MB * 1024 * 1024 + 200000:
            return None
        raw = self.rfile.read(max(0, n))
        ct = self.headers.get("Content-Type", "")
        f, files = {}, {}
        if ct.startswith("multipart/"):
            msg = BytesParser(policy=policy.HTTP).parsebytes(
                b"Content-Type: " + ct.encode() + b"\r\nMIME-Version: 1.0\r\n\r\n" + raw)
            for p in msg.iter_parts():
                name = p.get_param("name", header="content-disposition")
                if not name:
                    continue
                fn = p.get_filename()
                data = p.get_payload(decode=True) or b""
                if fn is not None:
                    if fn and data:
                        files[name] = (os.path.basename(fn.replace("\\", "/")), data)
                else:
                    f[name] = data.decode("utf-8", "replace")
        else:
            f = {k: v[0] for k, v in parse_qs(raw.decode("utf-8", "replace"), keep_blank_values=True).items()}
        return f, files

    def _guard(self, fn):
        try:
            fn()
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            self.close_connection = True
        except Exception:
            import traceback
            traceback.print_exc()
            self.close_connection = True
            try:
                self.send(500, page("កំហុស", "<h1>មានបញ្ហាក្នុងប្រព័ន្ធ</h1><p>សូមព្យាយាមម្តងទៀត។</p>"))
            except Exception:
                pass

    def do_GET(self):
        self._guard(self._do_GET)

    def do_POST(self):
        self._guard(self._do_POST)

    # ---------- GET ----------
    def _do_GET(self):
        parsed = urlparse(self.path)
        p = parsed.path
        qs = parse_qs(parsed.query)
        if p == "/static/app.css":
            return self.send(200, CSS, "text/css; charset=utf-8", [("Cache-Control", "public, max-age=86400")])
        if p == "/static/app.js":
            return self.send(200, UI_JS, "application/javascript; charset=utf-8", [("Cache-Control", "public, max-age=86400")])
        if p == "/login":
            return self.send(200, login_page())
        if p == "/logout":
            return self.go("/")
        u = self.user()
        if not u:
            return self.go("/login")
        if p == "/":
            return self.home(u, qs)
        if p == "/password":
            return self.password_page(u, qs=qs)
        if p == "/todo":
            return self.todo_page(u, qs)
        if p == "/announcements":
            return self.announcements_page(u, qs)
        if p == "/students" and is_staff(u):
            return self.students(u, qs)
        if p == "/students/export.csv" and is_staff(u):
            return self.export_students_csv(u)
        if p == "/teachers" and is_admin(u):
            return self.teachers_page(u, qs)
        if p == "/settings" and is_admin(u):
            return self.settings_page(u, qs)
        if p == "/backup" and is_admin(u):
            return self.backup_page(u, qs)
        if p == "/backup/download.zip" and is_admin(u):
            return self.download_backup_zip(u)
        if p == "/logs" and is_staff(u):
            return self.logs_page(u, qs)
        if p == "/join":
            return self.join_page(u, qs)
        m = re.fullmatch(r"/class/(\d+)", p)
        if m:
            return self.classpage(u, int(m[1]), qs)
        m = re.fullmatch(r"/class/(\d+)/edit", p)
        if m and is_staff(u):
            return self.edit_class_page(u, int(m[1]))
        m = re.fullmatch(r"/class/(\d+)/gradebook", p)
        if m and is_staff(u):
            return self.gradebook_page(u, int(m[1]), qs)
        m = re.fullmatch(r"/class/(\d+)/gradebook.csv", p)
        if m and is_staff(u):
            return self.export_gradebook_csv(u, int(m[1]))
        m = re.fullmatch(r"/class/(\d+)/attendance", p)
        if m:
            return self.attendance_page(u, int(m[1]), qs)
        m = re.fullmatch(r"/class/(\d+)/attendance\.csv", p)
        if m and is_staff(u):
            return self.attendance_csv(u, int(m[1]))
        m = re.fullmatch(r"/class/(\d+)/students", p)
        if m and is_staff(u):
            return self.class_students(u, int(m[1]), qs)
        m = re.fullmatch(r"/class/(\d+)/calendar", p)
        if m:
            return self.class_calendar(u, int(m[1]), qs)
        m = re.fullmatch(r"/class/(\d+)/discussion", p)
        if m:
            return self.class_discussion(u, int(m[1]), qs)
        m = re.fullmatch(r"/class/(\d+)/analytics", p)
        if m and is_staff(u):
            return self.class_analytics(u, int(m[1]), qs)
        m = re.fullmatch(r"/class/(\d+)/report", p)
        if m and is_staff(u):
            return self.class_reports(u, int(m[1]), qs)
        m = re.fullmatch(r"/class/(\d+)/report/(\d+)", p)
        if m:
            return self.class_report(u, int(m[1]), int(m[2]), qs)
        m = re.fullmatch(r"/class/(\d+)/settings", p)
        if m and is_staff(u):
            return self.class_settings(u, int(m[1]), qs)
        m = re.fullmatch(r"/item/(\d+)", p)
        if m:
            return self.itempage(u, int(m[1]), qs)
        m = re.fullmatch(r"/item/(\d+)/edit", p)
        if m and is_staff(u):
            return self.editpage(u, int(m[1]))
        m = re.fullmatch(r"/item/(\d+)/quiz_edit", p)
        if m and is_staff(u):
            return self.quiz_edit_page(u, int(m[1]), qs)
        m = re.fullmatch(r"/item/(\d+)/export\.csv", p)
        if m and is_staff(u):
            return self.export_csv(u, int(m[1]))
        m = re.fullmatch(r"/file/(item|sub)/(\d+)", p)
        if m:
            inline = qs.get("view", ["0"])[0] == "1"
            return self.sendfile(u, m[1], int(m[2]), inline=inline)
        self.err(u, "រកមិនឃើញទំព័រនេះទេ។", 404)

    def password_page(self, u, msg="", ok=False, qs=None):
        m = f'<p class="{"ok" if ok else "bad"}">{E(msg)}</p>' if msg else ""
        body = (f'<h1>ប្តូរពាក្យសម្ងាត់</h1>{m}'
                f'<form class="box" method="post" action="/password" style="max-width:420px">'
                f'{csrf_field(u)}'
                f'<label>ពាក្យសម្ងាត់បច្ចុប្បន្ន</label><input type="password" name="current_pw" required>'
                f'<label>ពាក្យសម្ងាត់ថ្មី (យ៉ាងតិច ៨ តួអក្សរ)</label><input type="password" name="new_pw" required>'
                f'<label>បញ្ជាក់ពាក្យសម្ងាត់ថ្មី</label><input type="password" name="confirm_pw" required>'
                f'<button>រក្សាទុកពាក្យសម្ងាត់ថ្មី</button></form>')
        self.send(200, page("ប្តូរពាក្យសម្ងាត់", body, u, qs))

    def home(self, u, qs):
        c = db()
        if is_staff(u):
            n_cls = c.execute("select count(*) from classes").fetchone()[0]
            n_stu = c.execute("select count(*) from users where role='student'").fetchone()[0]
            n_tch = c.execute("select count(*) from users where role in ('teacher','admin')").fetchone()[0]
            n_itm = c.execute("select count(*) from items").fetchone()[0]
            n_ungraded = c.execute(
                "select count(*) from subs s join items i on i.id=s.item_id "
                "where (s.score is null or trim(s.score)='')").fetchone()[0]
            stats_html = (
                f'<div class="stats">'
                f'<div class="stat-card"><div class="mu">ថ្នាក់រៀន</div><div class="stat-num">{n_cls}</div></div>'
                f'<div class="stat-card"><div class="mu">សិស្ស</div><div class="stat-num">{n_stu}</div></div>'
                f'<div class="stat-card"><div class="mu">គ្រូបង្រៀន</div><div class="stat-num">{n_tch}</div></div>'
                f'<div class="stat-card"><div class="mu">ធាតុសរុប</div><div class="stat-num">{n_itm}</div></div>'
                f'<div class="stat-card"><div class="mu">រង់ចាំដាក់ពិន្ទុ</div><div class="stat-num">{n_ungraded}</div></div>'
                f'</div>'
            )
            rows = c.execute("select c.*,(select count(*) from enroll e where e.class_id=c.id) n,"
                             "(select count(*) from items i where i.class_id=c.id) k from classes c order by name").fetchall()
            cards = ""
            for r in rows:
                if not member(c, u, r["id"]):
                    continue
                mgr = (f'<div class="row" style="margin-top:8px">'
                       f'<a href="/class/{r["id"]}/gradebook">📊 ពិន្ទុ</a>'
                       f'<a href="/class/{r["id"]}/attendance">✅ វត្តមាន</a>'
                       f'<a href="/class/{r["id"]}/students">👥 សិស្ស</a>'
                       f'<a href="/class/{r["id"]}/edit">កែ</a>'
                       f'<form method="post" action="/class/{r["id"]}/delete" style="display:inline" '
                       f'onsubmit="return confirm(\'លុបថ្នាក់នេះ? ធាតុ {r["k"]} និងសិស្ស {r["n"]} នឹងបាត់!\');">'
                       f'{csrf_field(u)}<button class="danger sm">លុប</button></form></div>')
                cards += (f'<div class="card"><a href="/class/{r["id"]}" style="text-decoration:none;color:inherit">'
                          f'<b>{E(r["name"])}</b><br><span>សិស្ស {r["n"]} នាក់ · ធាតុ {r["k"]}</span></a>{mgr}</div>')
            body = ('<h1>ផ្ទាំងសង្ខេប</h1>' + stats_html +
                    (f'<div class="grid">{cards}</div>' if cards else '<p>មិនទាន់មានថ្នាក់រៀនទេ។</p>') +
                    f'<form class="box row" method="post" action="/class/new">{csrf_field(u)}'
                    '<input type="text" name="name" placeholder="ឈ្មោះថ្នាក់ថ្មី ឧ. ថ្នាក់ទី ៧ក" required>'
                    '<button>បន្ថែមថ្នាក់</button></form>')
        else:
            rows = c.execute(
                "select c.*,(select count(*) from items i where i.class_id=c.id and i.kind!='lesson' and (i.due='' or i.due>=?) "
                "and not exists(select 1 from subs s where s.item_id=i.id and s.student_id=?)) todo "
                "from classes c join enroll e on e.class_id=c.id where e.student_id=? order by c.name", (now(), u["id"], u["id"])).fetchall()
            cards = "".join(
                f'<div class="card"><a href="/class/{r["id"]}" style="text-decoration:none;color:inherit">'
                f'<b>{E(r["name"])}</b><span>កិច្ចការត្រូវធ្វើ៖ {r["todo"]}</span></a>'
                f'<div class="row"><a href="/class/{r["id"]}/attendance">វត្តមានរបស់ខ្ញុំ</a>'
                f'<a href="/class/{r["id"]}/discussion">ពិភាក្សា</a></div></div>' for r in rows)
            anns = c.execute(
                "select a.*,cl.name cname from announcements a left join classes cl on cl.id=a.class_id "
                "where a.class_id=0 or a.class_id in (select class_id from enroll where student_id=?) "
                "order by a.id desc limit 5", (u["id"],)).fetchall()
            ann_html = "".join(
                f'<div class="box"><b>{E(a["title"])}</b> <span class="tag">{E(a["cname"] or "ទូទៅ")}</span> '
                f'<span class="mu">({nice(a["at"])})</span><div style="margin-top:6px">{E(a["body"]).replace(chr(10), "<br>")}</div></div>'
                for a in anns)
            body = ('<h1>ថ្នាក់រៀនរបស់ខ្ញុំ</h1>' + (f'<div class="grid">{cards}</div>' if cards else '<p>អ្នកមិនទាន់មានថ្នាក់រៀនទេ។</p>'))
            body += (f'<div class="box"><b>មានកូដថ្នាក់ពីគ្រូ?</b> <a href="/join">ចូលថ្នាក់ដោយប្រើកូដ</a></div>')
            if ann_html:
                body += f'<h2>សេចក្តីជូនដំណឹងថ្មីៗ</h2>{ann_html}'
        c.close()
        self.send(200, page("ទំព័រដើម", body, u, qs))

    def todo_page(self, u, qs):
        c = db()
        rows = c.execute(
            "select i.*,cl.name cname,s.id sid,s.at sat,s.score,s.late,"
            "a.id aid,a.score qscore,a.max_score qmax,a.submitted_at qsub "
            "from items i join classes cl on cl.id=i.class_id "
            "join enroll e on e.class_id=cl.id and e.student_id=? "
            "left join subs s on s.item_id=i.id and s.student_id=? "
            "left join quiz_attempts a on a.item_id=i.id and a.student_id=? "
            "where i.kind!='lesson' order by (i.due=''), i.due asc, i.id desc",
            (u["id"], u["id"], u["id"])).fetchall()
        c.close()
        now_s = now()
        pending, done = [], []
        for r in rows:
            submitted = bool(r["qsub"]) if r["kind"] == "quiz" else bool(r["sat"])
            (done if submitted else pending).append(r)
        def row_html(r):
            due = r["due"] or ""
            overdue = bool(due and now_s > due)
            due_txt = nice(due) if due else '<span class="mu">គ្មានកំណត់</span>'
            if overdue:
                due_txt += ' <span class="bad">(ហួសកំណត់)</span>'
            return (f'<tr><td><span class="tag">{KINDS[r["kind"]]}</span></td>'
                    f'<td><a href="/class/{r["class_id"]}">{E(r["cname"])}</a></td>'
                    f'<td><a href="/item/{r["id"]}">{E(r["title"])}</a></td>'
                    f'<td class="{"bad" if overdue else ""}">{due_txt}</td></tr>')
        p_trs = "".join(row_html(r) for r in pending)
        d_trs = "".join(row_html(r) for r in done)
        body = (f'<h1>កិច្ចការ និងប្រតិទិនរបស់ខ្ញុំ</h1>'
                f'<h2>ត្រូវធ្វើ / មិនទាន់ផ្ញើ ({len(pending)})</h2>'
                + (f'<div class="tbl"><table><thead><tr><th>ប្រភេទ</th><th>ថ្នាក់</th><th>ចំណងជើង</th><th>កំណត់</th></tr></thead><tbody>{p_trs}</tbody></table></div>'
                   if p_trs else '<p class="ok">អស់ចិត្ត! គ្មានកិច្ចការត្រូវធ្វើទេ។</p>') +
                f'<h2>បានផ្ញើរួច ({len(done)})</h2>'
                + (f'<div class="tbl"><table><thead><tr><th>ប្រភេទ</th><th>ថ្នាក់</th><th>ចំណងជើង</th><th>កំណត់</th></tr></thead><tbody>{d_trs}</tbody></table></div>'
                   if d_trs else '<p class="mu">មិនទាន់មានទេ។</p>'))
        self.send(200, page("កិច្ចការត្រូវធ្វើ", body, u, qs))

    def announcements_page(self, u, qs):
        c = db()
        if is_staff(u):
            cls = c.execute("select * from classes order by name").fetchall()
            cls_opts = ('<option value="0">គ្រប់ថ្នាក់ / ទូទៅ</option>' if is_admin(u) else '') + "".join(
                f'<option value="{k["id"]}">{E(k["name"])}</option>' for k in cls if member(c, u, k["id"]))
            form = (f'<form class="box" method="post" action="/announcements">{csrf_field(u)}'
                    '<b>បង្កើតសេចក្តីជូនដំណឹងថ្មី</b>'
                    f'<label>ថ្នាក់គោលដៅ</label><select name="class_id">{cls_opts}</select>'
                    '<label>ចំណងជើង</label><input type="text" name="title" required>'
                    '<label>ខ្លឹមសារ</label><textarea name="body" required></textarea>'
                    '<button>ផ្សព្វផ្សាយ</button></form>')
            rows = c.execute("select a.*,cl.name cname,us.name aname from announcements a "
                             "left join classes cl on cl.id=a.class_id left join users us on us.id=a.author_id "
                             "order by a.id desc limit 50").fetchall()
        else:
            form = ""
            rows = c.execute("select a.*,cl.name cname,us.name aname from announcements a "
                             "left join classes cl on cl.id=a.class_id left join users us on us.id=a.author_id "
                             "where a.class_id=0 or a.class_id in (select class_id from enroll where student_id=?) "
                             "order by a.id desc limit 50", (u["id"],)).fetchall()
        c.close()
        items_html = ""
        for a in rows:
            del_btn = ""
            if is_staff(u):
                del_btn = (f'<form method="post" action="/announcements/{a["id"]}/delete" style="display:inline">'
                           f'{csrf_field(u)}<button class="danger sm">លុប</button></form>')
            items_html += (f'<div class="box"><div class="row" style="justify-content:space-between">'
                           f'<div><b>{E(a["title"])}</b> <span class="tag">{E(a["cname"] or "ទូទៅ")}</span></div>'
                           f'{del_btn}</div>'
                           f'<div class="mu" style="font-size:.85rem">ដោយ {E(a["aname"] or "ប្រព័ន្ធ")} · {nice(a["at"])}</div>'
                           f'<div style="margin-top:8px">{E(a["body"]).replace(chr(10), "<br>")}</div></div>')
        body = f'<h1>សេចក្តីជូនដំណឹង</h1>{form}{items_html or "<p class=mu>មិនទាន់មានសេចក្តីជូនដំណឹងទេ។</p>"}'
        self.send(200, page("សេចក្តីជូនដំណឹង", body, u, qs))

    def teachers_page(self, u, qs):
        c = db()
        cls = c.execute("select * from classes order by name").fetchall()
        rows = c.execute("select * from users where role in ('teacher','admin') order by id").fetchall()
        boxes = "".join(f'<label style="display:inline-block;margin-right:12px"><input type="checkbox" name="c{k["id"]}"> {E(k["name"])}</label>' for k in cls)
        trs = ""
        for r in rows:
            assigned = [k["name"] for k in cls if c.execute(
                "select 1 from class_teachers where class_id=? and teacher_id=?", (k["id"], r["id"])).fetchone()
                or k["teacher_id"] == r["id"]]
            role_lbl = "Admin" if r["role"] == "admin" else "គ្រូ"
            del_btn = ""
            if r["id"] != u["id"]:
                del_btn = (f'<form method="post" action="/teachers/{r["id"]}/delete" style="display:inline" '
                           f'onsubmit="return confirm(\'លុបគណនីគ្រូនេះ?\');">'
                           f'{csrf_field(u)}<button class="danger sm">លុប</button></form>')
            trs += (f'<tr><td>{E(r["name"])}</td><td>{E(r["username"])}</td><td><span class="tag">{role_lbl}</span></td>'
                    f'<td>{E(", ".join(assigned) or "គ្រប់ថ្នាក់")}</td><td>{del_btn}</td></tr>')
        body = ('<h1>គ្រប់គ្រងគ្រូបង្រៀន និង Admin</h1>'
                f'<form class="box" method="post" action="/teachers">{csrf_field(u)}'
                '<b>បន្ថែមគ្រូបង្រៀនថ្មី</b>'
                '<label>ឈ្មោះពេញ</label><input type="text" name="name" required>'
                '<label>ឈ្មោះអ្នកប្រើ</label><input type="text" name="username" required>'
                '<label>ពាក្យសម្ងាត់ (យ៉ាងតិច ៨ តួ)</label><input type="text" name="password" required>'
                '<label>តួនាទី</label><select name="role"><option value="teacher">គ្រូបង្រៀន</option><option value="admin">Admin</option></select>'
                f'<label>ចាត់ថ្នាក់ (ស្រេចចិត្ត)</label>{boxes}<br>'
                '<button>បន្ថែមគ្រូ</button></form>'
                f'<div class="tbl"><table><thead><tr><th>ឈ្មោះ</th><th>Username</th><th>តួនាទី</th><th>ថ្នាក់ដែលទទួលបន្ទុក</th><th>សកម្មភាព</th></tr></thead><tbody>{trs}</tbody></table></div>')
        c.close()
        self.send(200, page("គ្រូបង្រៀន", body, u, qs))

    def settings_page(self, u, qs):
        c = db()
        vals = {r["key"]: r["val"] for r in c.execute("select * from settings").fetchall()}
        c.close()
        body = (f'<h1>ការកំណត់ប្រព័ន្ធ</h1>'
                f'<form class="box" method="post" action="/settings" style="max-width:520px">{csrf_field(u)}'
                f'<label>ឈ្មោះសាលា / ប្រព័ន្ធ</label><input type="text" name="school_name" value="{E(vals.get("school_name",""))}" required>'
                f'<label>តំណ Logo</label><input type="url" name="school_logo" value="{E(vals.get("school_logo",""))}">'
                f'<label>រយៈពេល Session (ថ្ងៃ)</label><input type="number" name="session_days" value="{E(vals.get("session_days","30"))}" min="1" max="365">'
                f'<label>ទំហំឯកសារអតិបរមា (MB)</label><input type="number" name="max_mb" value="{E(vals.get("max_mb","25"))}" min="1" max="200">'
                f'<button>រក្សាទុកការកំណត់</button></form>')
        self.send(200, page("ការកំណត់", body, u, qs))

    def edit_class_page(self, u, cid):
        c = db()
        cl = c.execute("select * from classes where id=?", (cid,)).fetchone()
        if not cl or not member(c, u, cid):
            c.close(); return self.err(u, "រកមិនឃើញថ្នាក់រៀននេះទេ។", 404)
        teachers = c.execute("select id,name from users where role in ('teacher','admin') order by name").fetchall()
        opts = '<option value="0">គ្មានគ្រូបន្ទុកជាក់លាក់</option>' + "".join(
            f'<option value="{t["id"]}"{" selected" if cl["teacher_id"] == t["id"] else ""}>{E(t["name"])}</option>' for t in teachers)
        c.close()
        body = (f'<p><a href="/">&larr; ត្រឡប់ទៅថ្នាក់ទាំងអស់</a></p><h1>កែឈ្មោះថ្នាក់រៀន</h1>'
                f'<form class="box" method="post" action="/class/{cid}/edit" style="max-width:440px">{csrf_field(u)}'
                f'<label>ឈ្មោះថ្នាក់</label><input type="text" name="name" value="{E(cl["name"])}" required>'
                f'<label>គ្រូបន្ទុកថ្នាក់</label><select name="teacher_id">{opts}</select>'
                f'<button>រក្សាទុក</button></form>')
        self.send(200, page("កែឈ្មោះថ្នាក់", body, u))

    def students(self, u, qs):
        c = db()
        cls = c.execute("select * from classes order by name").fetchall()
        rows = c.execute(
            "select u.id,u.name,u.username,group_concat(c.id || ':' || c.name, '|||') cl "
            "from users u left join enroll e on e.student_id=u.id left join classes c on c.id=e.class_id "
            "where u.role='student' group by u.id order by u.name").fetchall()
        c.close()
        boxes = "".join(f'<label style="display:inline-block;margin-right:14px"><input type="checkbox" name="c{k["id"]}"> {E(k["name"])}</label>' for k in cls)
        trs = ""
        for r in rows:
            unenroll_html = ""
            if r["cl"]:
                parts = []
                for pair in r["cl"].split("|||"):
                    if ":" in pair:
                        cid_s, cname = pair.split(":", 1)
                        parts.append(
                            f'<span class="tag" style="display:inline-flex;align-items:center;gap:4px;margin:2px">'
                            f'{E(cname)}'
                            f'<form method="post" action="/students/unenroll" style="display:inline;margin:0">'
                            f'{csrf_field(u)}<input type="hidden" name="student_id" value="{r["id"]}">'
                            f'<input type="hidden" name="class_id" value="{E(cid_s)}">'
                            f'<button type="submit" aria-label="ដកចេញ" style="background:none;color:var(--bad);padding:0 2px;margin:0;font-size:.85rem">&times;</button>'
                            f'</form></span>'
                        )
                unenroll_html = "".join(parts)
            del_btn = (f'<form method="post" action="/students/{r["id"]}/delete" style="display:inline" '
                       f'onsubmit="return confirm(\'លុបគណនីសិស្សនេះចេញ?\');">'
                       f'{csrf_field(u)}<button class="danger sm">លុប</button></form>')
            trs += f'<tr><td>{E(r["name"])}</td><td>{E(r["username"])}</td><td>{unenroll_html}</td><td>{del_btn}</td></tr>'
        body = ('<h1>គ្រប់គ្រងសិស្ស</h1>'
                f'<form class="box" method="post" action="/students">{csrf_field(u)}'
                '<b>បន្ថែមសិស្ស / កែ / Reset ពាក្យសម្ងាត់ / បញ្ចូលថ្នាក់</b>'
                '<label>ឈ្មោះពេញ</label><input type="text" name="name">'
                '<label>ឈ្មោះអ្នកប្រើ</label><input type="text" name="username" required>'
                '<label>ពាក្យសម្ងាត់ (យ៉ាងតិច ៨ តួ)</label><input type="text" name="password">'
                f'<label>ថ្នាក់រៀន</label>{boxes}<br>'
                '<button>រក្សាទុកសិស្ស</button></form>'
                f'<form class="box" method="post" action="/students/bulk">{csrf_field(u)}'
                '<b>បន្ថែមសិស្សជាក្រុម (ឈ្មោះ, username, password)</b>'
                '<textarea name="bulk_lines" placeholder="សុខ ចាន់ណា, chantha01, Pass1234\nលី សានា, sana02, Pass1234"></textarea>'
                f'<label>បញ្ចូលទៅថ្នាក់</label>{boxes}<br>'
                '<button>បញ្ចូលសិស្សជាក្រុម</button></form>'
                '<div class="row" style="justify-content:space-between;margin:18px 0 8px">'
                '<input type="text" id="stu-search" placeholder="ស្វែងរក..." oninput="filterTable(\'stu-search\',\'stu-table\')">'
                '<a href="/students/export.csv">ទាញយកបញ្ជីសិស្ស (CSV)</a></div>'
                f'<div class="tbl"><table id="stu-table"><thead><tr><th>ឈ្មោះ</th><th>Username</th><th>ថ្នាក់</th><th>សកម្មភាព</th></tr></thead><tbody>{trs}</tbody></table></div>')
        self.send(200, page("គ្រប់គ្រងសិស្ស", body, u, qs))

    def classpage(self, u, cid, qs):
        c = db()
        if not member(c, u, cid):
            c.close(); return self.err(u, "រកមិនឃើញថ្នាក់រៀននេះទេ។", 404)
        cl = c.execute("select * from classes where id=?", (cid,)).fetchone()
        T = can_manage_class(c, u, cid)
        tab = (qs.get("tab", [""])[0] or "").strip()
        if tab and tab not in ("lesson", "homework", "exam", "quiz"):
            tab = ""
        all_classes = [k for k in c.execute("select * from classes order by name").fetchall() if member(c, u, k["id"])]
        item_sql = ("select i.*,s.id sid,s.late,s.score,"
                    "(select count(*) from subs where item_id=i.id) nsub,"
                    "(select count(*) from quiz_attempts where item_id=i.id and submitted_at<>'') nquiz,"
                    "(select count(*) from item_views where item_id=i.id) nview,"
                    "(select 1 from item_views v where v.item_id=i.id and v.student_id=?) viewed "
                    "from items i left join subs s on s.item_id=i.id and s.student_id=? "
                    "where i.class_id=?")
        params = [u["id"], u["id"], cid]
        if tab:
            item_sql += " and i.kind=?"
            params.append(tab)
        item_sql += " order by i.pinned desc, i.id desc"
        items = c.execute(item_sql, params).fetchall()
        n = c.execute("select count(*) from enroll where class_id=?", (cid,)).fetchone()[0]
        trs = ""
        for i in items:
            dl = ("កំណត់៖ " if i["kind"] in ("homework", "quiz") else "បិទ៖ ") + nice(i["due"]) if i["due"] else ""
            lock_note = ' <span class="warn-txt">(បិទ)</span>' if not i["submissions_open"] and i["kind"] != "lesson" else ""
            if i["kind"] == "lesson":
                if T:
                    last = f'អាន {i["nview"]} / {n} នាក់'
                else:
                    last = '<span class="ok">បានអាន</span>' if i["viewed"] else '<span class="mu">មិនទាន់អាន</span>'
            elif i["kind"] == "quiz":
                last = (f'ធ្វើ {i["nquiz"]} / {n} នាក់{lock_note}' if T
                        else (status(i, i["max_score"]) + lock_note))
            else:
                last = (f'ផ្ញើ {i["nsub"]} / {n} នាក់{lock_note}' if T
                        else (status(i, i["max_score"]) + lock_note))
            new_badge = '<span class="badge-new">ថ្មី</span>' if (not T and not i["viewed"] and i["kind"] == "lesson") else ""
            pin_badge = ' <span class="badge-pin">📌</span>' if i["pinned"] else ""
            actions = ""
            if T:
                toggle_lbl = "បិទផ្ញើ" if i["submissions_open"] else "បើកផ្ញើ"
                toggle_form = ""
                if i["kind"] != "lesson":
                    toggle_form = (f'<form method="post" action="/item/{i["id"]}/toggle_open" style="display:inline">'
                                   f'{csrf_field(u)}<button class="secondary sm">{toggle_lbl}</button></form>')
                quiz_btn = f'<a href="/item/{i["id"]}/quiz_edit">សំណួរ</a>' if i["kind"] == "quiz" else ""
                pin_lbl = "ដោះ Pin" if i["pinned"] else "Pin"
                actions = (f'<td><div class="row"><a href="/item/{i["id"]}/edit">កែ</a>{quiz_btn}'
                           f'<form method="post" action="/item/{i["id"]}/pin" style="display:inline">'
                           f'{csrf_field(u)}<button class="secondary sm">{pin_lbl}</button></form>'
                           f'{toggle_form}'
                           f'<form method="post" action="/item/{i["id"]}/delete" style="display:inline" '
                           f'onsubmit="return confirm(\'លុបធាតុនេះ?\');">'
                           f'{csrf_field(u)}<button class="danger sm">លុប</button></form></div></td>')
            trs += (f'<tr><td><span class="tag">{KINDS[i["kind"]]}</span></td>'
                    f'<td><a href="/item/{i["id"]}">{E(i["title"])}</a>{pin_badge}{new_badge}</td>'
                    f'<td>{dl}</td><td>{last}</td>{actions}</tr>')
        hdr_act = "<th>សកម្មភាព</th>" if T else ""
        body = (f'<p><a href="/">&larr; ថ្នាក់ទាំងអស់</a></p>'
                f'<h1>{E(cl["name"])}</h1>'
                f'{class_tabs(cid, tab or "all", T)}')
        # Today info
        twd = today_wd()
        tiso = today_iso()
        today_slots = c.execute(
            "select * from class_timetable where class_id=? and day_idx=? order by start_time", (cid, twd)).fetchall()
        today_due = c.execute(
            "select id,title,kind,due from items where class_id=? and due like ? order by due", (cid, tiso + "%")).fetchall()
        if today_slots or today_due:
            t_html = '<div class="box" style="border-left:4px solid var(--a)">'
            t_html += f'<b>ថ្ងៃនេះ ({E(tiso)} · {WEEKDAYS_KM[twd]})</b>'
            if today_slots:
                t_html += '<div style="margin-top:6px"><b>ម៉ោងរៀន៖</b> '
                t_html += " · ".join(f'{E(s["start_time"])}-{E(s["end_time"])} {E(s["subject"])}' for s in today_slots)
                t_html += '</div>'
            if today_due:
                t_html += '<div style="margin-top:6px"><b>កំណត់ថ្ងៃនេះ៖</b> '
                t_html += " · ".join(f'<a href="/item/{d["id"]}">{E(d["title"])}</a>' for d in today_due)
                t_html += '</div>'
            t_html += '</div>'
            body += t_html
        body += ('<div class="row" style="margin-bottom:10px">'
                 '<input type="text" id="item-search" placeholder="ស្វែងរក..." oninput="filterTable(\'item-search\',\'item-table\')"></div>')
        body += (f'<div class="tbl"><table id="item-table"><thead><tr><th>ប្រភេទ</th><th>ចំណងជើង</th><th>កាលបរិច្ឆេទ</th><th>ស្ថានភាព</th>{hdr_act}</tr></thead><tbody>{trs}</tbody></table></div>'
                 if trs else '<p>មិនទាន់មានការបង្ហោះអ្វីនៅឡើយទេ។</p>')
        if T:
            other_cls = "".join(
                f'<label style="display:inline-block;margin-right:12px"><input type="checkbox" name="extra_c{k["id"]}"'
                f'{" checked" if k["id"] == cid else ""}> {E(k["name"])}</label>' for k in all_classes)
            body += ('<h2>បង្ហោះធាតុថ្មី</h2>'
                     f'<form class="box" method="post" enctype="multipart/form-data" action="/class/{cid}/item">{csrf_field(u)}'
                     '<label>ប្រភេទ</label><select name="kind">'
                     + "".join(f'<option value="{k}">{v}</option>' for k, v in KINDS.items()) +
                     '</select>'
                     '<label>ចំណងជើង</label><input type="text" name="title" required>'
                     '<label>សេចក្តីណែនាំ</label><textarea name="info"></textarea>'
                     '<label>តំណភ្ជាប់ (https://...)</label><input type="url" name="link_url">'
                     f'<label>ឯកសារភ្ជាប់ (ធំបំផុត {MAX_MB} MB)</label><input type="file" name="file">'
                     '<label>ម៉ោងបើក</label><input type="datetime-local" name="opens">'
                     '<label>កាលបរិច្ឆេទកំណត់</label><input type="datetime-local" name="due">'
                     '<label>ពិន្ទុអតិបរមា</label><input type="text" name="max_score" style="width:140px">'
                     '<label>រយៈពេលប្រឡង Quiz (នាទី)</label><input type="number" name="duration_min" value="30" min="1" max="300" style="width:140px">'
                     f'<label>ថ្នាក់ដែលត្រូវបង្ហោះ</label>{other_cls}'
                     '<label style="display:flex;align-items:center;gap:8px;margin-top:10px">'
                     '<input type="checkbox" name="allow_resubmit" value="1"> អនុញ្ញាតផ្ញើឡើងវិញ</label>'
                     '<label style="display:flex;align-items:center;gap:8px;margin-top:8px">'
                     '<input type="checkbox" name="pinned" value="1"> 📌 Pin ធាតុនេះ</label>'
                     '<br><button>បង្ហោះ</button></form>')
            body += (f'<h2>បង្ហោះសេចក្តីជូនដំណឹងថ្នាក់នេះ</h2>'
                     f'<form class="box" method="post" action="/announcements">{csrf_field(u)}'
                     f'<input type="hidden" name="class_id" value="{cid}">'
                     '<label>ចំណងជើង</label><input type="text" name="title" required>'
                     '<label>ខ្លឹមសារ</label><textarea name="body" required></textarea>'
                     '<button>ផ្សព្វផ្សាយ</button></form>')
        c.close()
        self.send(200, page(cl["name"], body, u, qs))

    def class_students(self, u, cid, qs):
        c = db()
        if not can_manage_class(c, u, cid):
            c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
        cl = c.execute("select * from classes where id=?", (cid,)).fetchone()
        enrolled = c.execute(
            "select u.id,u.name,u.username from users u join enroll e on e.student_id=u.id "
            "where e.class_id=? order by u.name", (cid,)).fetchall()
        enrolled_ids = {r["id"] for r in enrolled}
        all_students = c.execute("select id,name,username from users where role='student' order by name").fetchall()
        not_in = [s for s in all_students if s["id"] not in enrolled_ids]
        c.close()
        enr_trs = ""
        for r in enrolled:
            enr_trs += (f'<tr><td>{E(r["name"])}</td><td>{E(r["username"])}</td><td>'
                        f'<form method="post" action="/class/{cid}/students/remove" style="display:inline" '
                        f'onsubmit="return confirm(\'ដកសិស្សនេះចេញពីថ្នាក់?\');">{csrf_field(u)}'
                        f'<input type="hidden" name="student_id" value="{r["id"]}">'
                        f'<button class="danger sm">ដកចេញ</button></form></td></tr>')
        add_opts = "".join(
            f'<label style="display:inline-block;margin-right:14px">'
            f'<input type="checkbox" name="student_id" value="{s["id"]}"> {E(s["name"])} ({E(s["username"])})</label>'
            for s in not_in)
        add_form = (f'<form class="box" method="post" action="/class/{cid}/students/add">{csrf_field(u)}'
                    f'<b>បន្ថែមសិស្សដែលមានស្រាប់</b>'
                    f'<div style="margin:10px 0">{add_opts or "<span class=mu>គ្រប់សិស្សបានចូលរួមហើយ។</span>"}</div>'
                    f'<button>បន្ថែមសិស្សដែលបានជ្រើស</button></form>')
        new_form = (f'<form class="box" method="post" action="/class/{cid}/students/new">{csrf_field(u)}'
                    f'<b>បង្កើតសិស្សថ្មី + ចូលថ្នាក់នេះភ្លាម</b>'
                    f'<label>ឈ្មោះពេញ</label><input type="text" name="name" required>'
                    f'<label>ឈ្មោះអ្នកប្រើ</label><input type="text" name="username" required>'
                    f'<label>ពាក្យសម្ងាត់ (យ៉ាងតិច ៨ តួ)</label><input type="text" name="password" required>'
                    f'<button>បង្កើត និងចូលថ្នាក់</button></form>')
        import_form = (f'<form class="box" method="post" action="/class/{cid}/students/import">{csrf_field(u)}'
                       f'<b>នាំចូលសិស្សជាក្រុម (ឈ្មោះ, username, password)</b>'
                       f'<textarea name="bulk_lines" placeholder="សុខ ចាន់ណា, chantha01, Pass1234\nលី សានា, sana02, Pass1234"></textarea>'
                       f'<button>នាំចូលសិស្ស</button></form>')
        body = (f'<p><a href="/class/{cid}">&larr; ត្រឡប់ទៅថ្នាក់រៀន</a></p>'
                f'<h1>សិស្សក្នុងថ្នាក់ — {E(cl["name"])}</h1>'
                f'{class_tabs(cid, "students", True)}'
                f'<h2>បញ្ជីសិស្ស ({len(enrolled)} នាក់)</h2>'
                f'<div class="tbl"><table><thead><tr><th>ឈ្មោះ</th><th>Username</th><th>សកម្មភាព</th></tr></thead>'
                f'<tbody>{enr_trs or "<tr><td colspan=3 class=mu>មិនទាន់មានសិស្ស</td></tr>"}</tbody></table></div>'
                f'{add_form}{new_form}{import_form}')
        self.send(200, page("សិស្សក្នុងថ្នាក់", body, u, qs))

    def gradebook_page(self, u, cid, qs):
        c = db()
        if not can_manage_class(c, u, cid):
            c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
        cl, items, students, rows = class_grades(c, cid)
        # Fetch sub ids for inline edit
        sub_ids = {}
        for s in c.execute(
            "select s.id,s.student_id,s.item_id from subs s join items i on i.id=s.item_id where i.class_id=?", (cid,)).fetchall():
            sub_ids[(s["student_id"], s["item_id"])] = s["id"]
        c.close()
        use_w = (to_float(cl["w_homework"]) + to_float(cl["w_quiz"]) + to_float(cl["w_exam"])) > 0
        w_info = ""
        if use_w:
            w_info = (f'<div class="box" style="border-left:4px solid var(--a)">'
                      f'<b>ទម្ងន់ពិន្ទុ៖</b> កិច្ចការផ្ទះ {cl["w_homework"]:g} · Quiz {cl["w_quiz"]:g} · ប្រឡង {cl["w_exam"]:g} '
                      f'<span class="mu">(សរុប {to_float(cl["w_homework"])+to_float(cl["w_quiz"])+to_float(cl["w_exam"]):g})</span></div>')
        ths = ""
        for i in items:
            q = ' <span class="tag">Quiz</span>' if i["kind"] == "quiz" else ""
            ths += f'<th>{E(i["title"])}{q}<br><span class="mu" style="font-weight:400">({E(i["max_score"] or "-")})</span></th>'
        trs = ""
        for st in rows:
            tds = ""
            for i in items:
                sc = (st["scores"].get(i["id"]) or "").strip()
                sid_sub = sub_ids.get((st["id"], i["id"]))
                if i["kind"] == "quiz":
                    tds += f'<td>{E(sc) if sc else "-"}</td>'
                elif sid_sub:
                    tds += (f'<td><input type="text" name="sc_{sid_sub}" value="{E(sc)}" '
                            f'style="width:60px" placeholder="-"></td>')
                else:
                    tds += f'<td class="mu">-</td>'
            avg_txt = f"{st['avg']:.1f}%" if st["avg"] is not None else "-"
            letter = st["letter"]
            rank_txt = f"#{st['rank']}" if st["rank"] else "-"
            trs += (f'<tr><td><b>{E(st["name"])}</b></td>{tds}'
                    f'<td class="gb-tot">{E(avg_txt)}</td><td class="gb-tot">{E(letter) or "-"}</td>'
                    f'<td class="gb-tot">{E(rank_txt)}</td></tr>')
        body = (f'<p><a href="/class/{cid}">&larr; ត្រឡប់ទៅថ្នាក់រៀន</a></p>'
                f'<div class="row" style="justify-content:space-between">'
                f'<h1>តារាងពិន្ទុរួម — {E(cl["name"])}</h1>'
                f'<a href="/class/{cid}/gradebook.csv">ទាញយក CSV</a></div>'
                f'{class_tabs(cid, "gradebook", True)}'
                f'{w_info}'
                f'<form method="post" action="/class/{cid}/gradebook/save">{csrf_field(u)}'
                f'<div class="tbl"><table><thead><tr><th>សិស្ស</th>{ths}<th>មធ្យម</th><th>និទ្ទេស</th><th>ចំណាត់ថ្នាក់</th></tr></thead>'
                f'<tbody>{trs or "<tr><td colspan=99 class=mu>គ្មានទិន្នន័យ</td></tr>"}</tbody></table></div>'
                f'<button>រក្សាទុកពិន្ទុទាំងអស់</button></form>'
                f'<p class="mu">ចំណាំ៖ Quiz ដាក់ពិន្ទុស្វ័យប្រវត្តិ (កែមិនបានទេ)។ '
                f'ប្រអប់ទទេ = មិនទាន់ដាក់ពិន្ទុ។</p>')
        self.send(200, page("តារាងពិន្ទុរួម", body, u, qs))

    def export_gradebook_csv(self, u, cid):
        c = db()
        if not can_manage_class(c, u, cid):
            c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
        cl, items, students, rows = class_grades(c, cid)
        c.close()
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["Student"] + [f'{i["title"]} ({i["max_score"] or ""})' for i in items] + ["Avg(%)", "Letter", "Rank"])
        for st in rows:
            row = [csv_safe(st["name"])] + [csv_safe((st["scores"].get(i["id"]) or "")) for i in items]
            row += [f"{st['avg']:.1f}" if st["avg"] is not None else "",
                    st["letter"], st["rank"] or ""]
            w.writerow(row)
        self.send(200, "\ufeff" + buf.getvalue(), "text/csv; charset=utf-8",
                  [("Content-Disposition", f'attachment; filename="gradebook_class_{cid}.csv"')])

    def attendance_page(self, u, cid, qs):
        c = db()
        if not member(c, u, cid):
            c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
        cl = c.execute("select * from classes where id=?", (cid,)).fetchone()
        T = can_manage_class(c, u, cid)
        date_q = (qs.get("date", [today_iso()])[0] or today_iso())
        if not valid_date(date_q):
            date_q = today_iso()
        if T:
            students = c.execute(
                "select u.id,u.name from users u join enroll e on e.student_id=u.id "
                "where e.class_id=? order by u.name", (cid,)).fetchall()
            att = {r["student_id"]: r for r in c.execute(
                "select * from attendance where class_id=? and date=?", (cid, date_q)).fetchall()}
            trs = ""
            for st in students:
                cur = att.get(st["id"])
                cur_st = cur["status"] if cur else "present"
                note = cur["note"] if cur else ""
                opts = "".join(
                    f'<option value="{k}"{" selected" if cur_st == k else ""}>{v}</option>'
                    for k, v in [("present", "មានវត្តមាន"), ("absent", "អវត្តមាន"), ("late", "មកយឺត"), ("excused", "សុំច្បាប់")])
                trs += (f'<tr><td>{E(st["name"])}</td><td><select name="st_{st["id"]}" style="width:auto">{opts}</select></td>'
                        f'<td><input type="text" name="note_{st["id"]}" value="{E(note)}" placeholder="កំណត់សម្គាល់"></td></tr>')
            # Summary
            summary_rows = c.execute(
                "select u.id,u.name,"
                "sum(case when a.status='present' then 1 else 0 end) p,"
                "sum(case when a.status='late' then 1 else 0 end) l,"
                "sum(case when a.status='excused' then 1 else 0 end) e,"
                "sum(case when a.status='absent' then 1 else 0 end) ab,"
                "count(a.id) total "
                "from users u join enroll en on en.student_id=u.id "
                "left join attendance a on a.student_id=u.id and a.class_id=? "
                "where en.class_id=? group by u.id order by u.name", (cid, cid)).fetchall()
            sum_trs = ""
            for r in summary_rows:
                total = r["total"] or 0
                attended = (r["p"] or 0) + (r["l"] or 0)
                pct = (attended / total * 100) if total > 0 else None
                pct_cls = "bad" if (pct is not None and pct < 80) else "ok"
                pct_txt = f'<span class="{pct_cls}">{pct:.1f}%</span>' if pct is not None else "-"
                sum_trs += (f'<tr><td>{E(r["name"])}</td><td>{r["p"] or 0}</td><td>{r["l"] or 0}</td>'
                            f'<td>{r["e"] or 0}</td><td>{r["ab"] or 0}</td><td>{total}</td><td>{pct_txt}</td></tr>')
            body = (f'<p><a href="/class/{cid}">&larr; ត្រឡប់ទៅថ្នាក់រៀន</a></p>'
                    f'<h1>វត្តមាន — {E(cl["name"])}</h1>'
                    f'{class_tabs(cid, "attendance", True)}'
                    f'<div class="row" style="justify-content:space-between;margin-bottom:12px">'
                    f'<form class="row" method="get" action="/class/{cid}/attendance" style="margin:0">'
                    f'<label style="margin:0">ថ្ងៃទី៖</label><input type="date" name="date" value="{E(date_q)}" style="width:auto">'
                    f'<button class="secondary sm">បង្ហាញ</button></form>'
                    f'<a href="/class/{cid}/attendance.csv">ទាញយក CSV</a></div>'
                    f'<form method="post" action="/class/{cid}/attendance">{csrf_field(u)}'
                    f'<input type="hidden" name="date" value="{E(date_q)}">'
                    f'<div class="att-row-actions">'
                    f'<button type="button" class="secondary sm" onclick="setAllAttendance(\'present\')">មានវត្តមានទាំងអស់</button>'
                    f'<button type="button" class="secondary sm" onclick="setAllAttendance(\'absent\')">អវត្តមានទាំងអស់</button>'
                    f'</div>'
                    f'<div class="tbl"><table><thead><tr><th>សិស្ស</th><th>ស្ថានភាព</th><th>កំណត់សម្គាល់</th></tr></thead><tbody>{trs}</tbody></table></div>'
                    f'<button>រក្សាទុកវត្តមាន</button></form>'
                    f'<h2>របាយការណ៍សង្ខេបវត្តមានសរុប</h2>'
                    f'<div class="tbl"><table><thead><tr><th>សិស្ស</th><th>មាន</th><th>យឺត</th><th>សុំច្បាប់</th><th>អវត្តមាន</th><th>សរុប</th><th>%</th></tr></thead>'
                    f'<tbody>{sum_trs or "<tr><td colspan=7 class=mu>មិនទាន់មានទិន្នន័យ</td></tr>"}</tbody></table></div>')
        else:
            rows = c.execute(
                "select date,status,note from attendance where class_id=? and student_id=? order by date desc limit 60",
                (cid, u["id"])).fetchall()
            trs = "".join(f'<tr><td>{nice(r["date"])}</td><td>{E(r["status"])}</td><td>{E(r["note"])}</td></tr>' for r in rows)
            body = (f'<p><a href="/class/{cid}">&larr; ត្រឡប់ទៅថ្នាក់រៀន</a></p>'
                    f'<h1>វត្តមានរបស់ខ្ញុំ — {E(cl["name"])}</h1>'
                    f'{class_tabs(cid, "attendance", False)}'
                    f'<div class="tbl"><table><thead><tr><th>ថ្ងៃ</th><th>ស្ថានភាព</th><th>កំណត់សម្គាល់</th></tr></thead>'
                    f'<tbody>{trs or "<tr><td colspan=3 class=mu>គ្មានទិន្នន័យ</td></tr>"}</tbody></table></div>')
        c.close()
        self.send(200, page("វត្តមាន", body, u, qs))

    def attendance_csv(self, u, cid):
        c = db()
        if not can_manage_class(c, u, cid):
            c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
        rows = c.execute(
            "select u.name, a.date, a.status, a.note from attendance a "
            "join users u on u.id=a.student_id where a.class_id=? order by u.name, a.date", (cid,)).fetchall()
        c.close()
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["Student", "Date", "Status", "Note"])
        for r in rows:
            w.writerow([csv_safe(r["name"]), r["date"], r["status"], csv_safe(r["note"])])
        self.send(200, "\ufeff" + buf.getvalue(), "text/csv; charset=utf-8",
                  [("Content-Disposition", f'attachment; filename="attendance_class_{cid}.csv"')])

    def class_calendar(self, u, cid, qs):
        c = db()
        if not member(c, u, cid):
            c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
        cl = c.execute("select * from classes where id=?", (cid,)).fetchone()
        T = can_manage_class(c, u, cid)
        slots = c.execute(
            "select * from class_timetable where class_id=? order by day_idx, start_time", (cid,)).fetchall()
        by_day = {i: [] for i in range(7)}
        for s in slots:
            by_day[s["day_idx"]].append(s)
        # Upcoming items (due within 14 days or no due)
        cutoff = (datetime.now(TZ) + timedelta(days=14)).strftime("%Y-%m-%dT%H:%M")
        upcoming = c.execute(
            "select id,title,kind,due,opens from items where class_id=? and kind!='lesson' "
            "and due<>'' and due>=? and due<=? order by due", (cid, now(), cutoff)).fetchall()
        upcoming_html = ""
        for it in upcoming:
            kind_lbl = KINDS[it["kind"]]
            upcoming_html += (f'<tr><td>{nice(it["due"])}</td><td><span class="tag">{kind_lbl}</span></td>'
                              f'<td><a href="/item/{it["id"]}">{E(it["title"])}</a></td></tr>')
        tt_html = ""
        for d in range(7):
            if by_day[d]:
                tt_rows = "".join(
                    f'<tr><td>{E(s["start_time"])} - {E(s["end_time"])}</td><td>{E(s["subject"])}</td>'
                    f'<td>{E(s["room"])}</td><td>'
                    + (f'<form method="post" action="/class/{cid}/timetable/{s["id"]}/delete" style="display:inline">{csrf_field(u)}<button class="danger sm">លុប</button></form>' if T else '')
                    + '</td></tr>' for s in by_day[d])
                tt_html += (f'<h3 style="margin:16px 0 6px">{WEEKDAYS_KM[d]}</h3>'
                            f'<div class="tbl"><table><thead><tr><th>ម៉ោង</th><th>មុខវិជ្ជា</th><th>បន្ទប់</th><th></th></tr></thead>'
                            f'<tbody>{tt_rows}</tbody></table></div>')
        add_form = ""
        if T:
            day_opts = "".join(f'<option value="{i}">{WEEKDAYS_KM[i]}</option>' for i in range(7))
            add_form = (f'<form class="box" method="post" action="/class/{cid}/timetable/add">{csrf_field(u)}'
                        f'<b>បន្ថែមម៉ោងរៀន</b>'
                        f'<label>ថ្ងៃ</label><select name="day_idx">{day_opts}</select>'
                        f'<label>ម៉ោងចាប់ផ្តើម (HH:MM)</label><input type="text" name="start_time" placeholder="08:00" required>'
                        f'<label>ម៉ោងបញ្ចប់</label><input type="text" name="end_time" placeholder="09:30" required>'
                        f'<label>មុខវិជ្ជា</label><input type="text" name="subject" required>'
                        f'<label>បន្ទប់ (ជម្រើស)</label><input type="text" name="room">'
                        f'<button>បន្ថែម</button></form>')
        body = (f'<p><a href="/class/{cid}">&larr; ត្រឡប់ទៅថ្នាក់រៀន</a></p>'
                f'<h1>ប្រតិទិន និងកាលវិភាគ — {E(cl["name"])}</h1>'
                f'{class_tabs(cid, "calendar", T)}'
                f'<h2>កំណត់ជិតដល់ (14 ថ្ងៃ)</h2>'
                + (f'<div class="tbl"><table><thead><tr><th>កំណត់</th><th>ប្រភេទ</th><th>ចំណងជើង</th></tr></thead>'
                   f'<tbody>{upcoming_html}</tbody></table></div>'
                   if upcoming_html else '<p class="mu">គ្មានកំណត់ក្នុង 14 ថ្ងៃខាងមុខទេ។</p>')
                + f'<h2>កាលវិភាគប្រចាំសប្តាហ៍</h2>'
                + (tt_html or '<p class="mu">មិនទាន់មានកាលវិភាគទេ។</p>')
                + add_form)
        c.close()
        self.send(200, page("ប្រតិទិន", body, u, qs))

    def class_discussion(self, u, cid, qs):
        c = db()
        if not member(c, u, cid):
            c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
        cl = c.execute("select * from classes where id=?", (cid,)).fetchone()
        T = can_manage_class(c, u, cid)
        posts = c.execute(
            "select p.*,us.name uname from class_posts p join users us on us.id=p.user_id "
            "where p.class_id=? order by p.pinned desc, p.id desc", (cid,)).fetchall()
        html_posts = ""
        for p in posts:
            replies = c.execute(
                "select r.*,us.name uname from class_post_replies r join users us on us.id=r.user_id "
                "where r.post_id=? order by r.id asc", (p["id"],)).fetchall()
            replies_html = "".join(
                f'<div class="post-reply"><b>{E(r["uname"])}</b> <span class="mu">({nice(r["at"])})</span>'
                f'<div>{E(r["body"]).replace(chr(10), "<br>")}</div></div>' for r in replies)
            pin_lbl = "ដោះ Pin" if p["pinned"] else "Pin"
            lock_lbl = "ដោះ Lock" if p["locked"] else "Lock"
            controls = ""
            if T or p["user_id"] == u["id"]:
                controls += (f'<form method="post" action="/class/{cid}/discussion/{p["id"]}/delete" style="display:inline" '
                             f'onsubmit="return confirm(\'លុបប្រកាសនេះ?\');">{csrf_field(u)}'
                             f'<button class="danger sm">លុប</button></form>')
            if T:
                controls += (f'<form method="post" action="/class/{cid}/discussion/{p["id"]}/pin" style="display:inline">'
                             f'{csrf_field(u)}<button class="secondary sm">{pin_lbl}</button></form>'
                             f'<form method="post" action="/class/{cid}/discussion/{p["id"]}/lock" style="display:inline">'
                             f'{csrf_field(u)}<button class="secondary sm">{lock_lbl}</button></form>')
            reply_form = ""
            if not p["locked"]:
                reply_form = (f'<form method="post" action="/class/{cid}/discussion/{p["id"]}/reply" style="margin-top:8px">{csrf_field(u)}'
                              f'<textarea name="body" placeholder="ឆ្លើយតប..." required style="min-height:50px"></textarea>'
                              f'<button class="secondary sm">ឆ្លើយតប</button></form>')
            pin_badge = ' 📌' if p["pinned"] else ''
            lock_badge = ' 🔒' if p["locked"] else ''
            html_posts += (f'<div class="post-item">'
                           f'<div class="row" style="justify-content:space-between">'
                           f'<div><b>{E(p["uname"])}</b> <span class="mu">({nice(p["at"])})</span>{pin_badge}{lock_badge}</div>'
                           f'<div class="row">{controls}</div></div>'
                           f'<div style="margin-top:6px">{E(p["body"]).replace(chr(10), "<br>")}</div>'
                           f'{replies_html}{reply_form}</div>')
        new_form = (f'<form class="box" method="post" action="/class/{cid}/discussion/new">{csrf_field(u)}'
                    f'<b>សរសេរប្រកាសថ្មី</b>'
                    f'<textarea name="body" required placeholder="សរសេរសំណួរ ឬមតិយោបល់..."></textarea>'
                    f'<button>ផ្សាយ</button></form>')
        body = (f'<p><a href="/class/{cid}">&larr; ត្រឡប់ទៅថ្នាក់រៀន</a></p>'
                f'<h1>ពិភាក្សាថ្នាក់ — {E(cl["name"])}</h1>'
                f'{class_tabs(cid, "discussion", T)}'
                f'{new_form}'
                f'<div class="box">{html_posts or "<p class=mu>មិនទាន់មានប្រកាសទេ។</p>"}</div>')
        c.close()
        self.send(200, page("ពិភាក្សា", body, u, qs))

           def class_reports(self, u, cid, qs):
        c = db()
        if not can_manage_class(c, u, cid):
            c.close()
            return self.err(u, "គ្មានសិទ្ធិ។", 403)
        cl, items, students, rows = class_grades(c, cid)
        c.close()
        trs_list = []
        for st in rows:
            avg_txt = f"{st['avg']:.1f}%" if st["avg"] is not None else "-"
            trs_list.append(
                f'<tr><td><a href="/class/{cid}/report/{st["id"]}">{E(st["name"])}</a></td>'
                f'<td>{avg_txt}</td>'
                f'<td>{E(st["letter"]) or "-"}</td><td>{st["rank"] or "-"}</td></tr>'
            )
        trs = "".join(trs_list)
        body = (
            f'<p><a href="/class/{cid}">&larr; ត្រឡប់ទៅថ្នាក់រៀន</a></p>'
            f'<h1>ព្រឹត្តិបត្រពិន្ទុ — {E(cl["name"])}</h1>'
            f'{class_tabs(cid, "reports", True)}'
            f'<div class="tbl"><table><thead><tr><th>សិស្ស</th><th>មធ្យម</th><th>និទ្ទេស</th><th>ចំណាត់ថ្នាក់</th></tr></thead>'
            f'<tbody>{trs or "<tr><td colspan=4 class=mu>មិនមានសិស្ស</td></tr>"}</tbody></table></div>'
        )
        self.send(200, page("ព្រឹត្តិបត្រ", body, u, qs))

    def class_report(self, u, cid, sid, qs):
        c = db()
        if not member(c, u, cid):
            c.close()
            return self.err(u, "គ្មានសិទ្ធិ។", 403)
        T = can_manage_class(c, u, cid)
        if not T and u["id"] != sid:
            c.close()
            return self.err(u, "គ្មានសិទ្ធិ។", 403)
        cl, items, students, rows = class_grades(c, cid)
        st = next((r for r in rows if r["id"] == sid), None)
        if not st:
            c.close()
            return self.err(u, "រកមិនឃើញសិស្ស។", 404)
        att_rows = c.execute(
            "select status,count(*) cnt from attendance where class_id=? and student_id=? group by status",
            (cid, sid),
        ).fetchall()
        att_counts = {r["status"]: r["cnt"] for r in att_rows}
        att_total = sum(att_counts.values())
        att_pct = ((att_counts.get("present", 0) + att_counts.get("late", 0)) / att_total * 100) if att_total else None
        note_row = c.execute(
            "select * from report_notes where class_id=? and student_id=?", (cid, sid)
        ).fetchone()
        note = note_row["body"] if note_row else ""
        c.close()
        item_rows = ""
        for it in items:
            sc = (st["scores"].get(it["id"]) or "").strip()
            mx = it["max_score"] or ""
            pct = ""
            if sc and to_float(mx, 0) > 0:
                pct = f"{to_float(sc, 0) / to_float(mx, 0) * 100:.1f}%"
            item_rows += (
                f'<tr><td>{E(it["title"])}</td><td><span class="tag">{KINDS[it["kind"]]}</span></td>'
                f'<td>{E(sc) or "-"}</td><td>{E(mx) or "-"}</td><td>{E(pct) or "-"}</td></tr>'
            )
        avg_txt = f"{st['avg']:.1f}%" if st["avg"] is not None else "-"
        att_pct_txt = f"· <b>{att_pct:.1f}%</b>" if att_pct is not None else ""
        body = (
            f'<div class="no-print"><p><a href="/class/{cid}/report">&larr; ត្រឡប់</a> · '
            f'<button type="button" class="secondary sm" onclick="window.print()">🖨️ បោះពុម្ព</button></p></div>'
            f'<div class="box"><h1>ព្រឹត្តិបត្រពិន្ទុ</h1>'
            f'<p><b>សិស្ស៖</b> {E(st["name"])}</p>'
            f'<p><b>ថ្នាក់៖</b> {E(cl["name"])} · <b>កាលបរិច្ឆេទ៖</b> {E(today_iso())}</p></div>'
            f'<div class="tbl"><table><thead><tr><th>ធាតុ</th><th>ប្រភេទ</th><th>ពិន្ទុ</th><th>អតិបរមា</th><th>%</th></tr></thead>'
            f'<tbody>{item_rows or "<tr><td colspan=5 class=mu>គ្មានធាតុ</td></tr>"}</tbody></table></div>'
            f'<div class="box"><b>មធ្យមភាគទម្ងន់៖</b> {E(avg_txt)} · '
            f'<b>និទ្ទេស៖</b> {E(st["letter"]) or "-"} · '
            f'<b>ចំណាត់ថ្នាក់៖</b> #{st["rank"] or "-"} / {len(rows)}</div>'
            f'<div class="box"><b>វត្តមាន៖</b> មាន {att_counts.get("present", 0)} · យឺត {att_counts.get("late", 0)} · '
            f'សុំច្បាប់ {att_counts.get("excused", 0)} · អវត្តមាន {att_counts.get("absent", 0)} '
            f'{att_pct_txt}</div>'
            + (f'<div class="box"><b>មតិយោបល់គ្រូ៖</b><br>{E(note).replace(chr(10), "<br>")}</div>' if note else "")
        )
        if T:
            body += (
                f'<form class="box no-print" method="post" action="/class/{cid}/report/{sid}/note">{csrf_field(u)}'
                f'<b>កែមតិយោបល់គ្រូ</b>'
                f'<textarea name="body" placeholder="សរសេរមតិយោបល់គ្រូ...">{E(note)}</textarea>'
                f'<button>រក្សាទុកមតិ</button></form>'
            )
        self.send(200, page("ព្រឹត្តិបត្រពិន្ទុ", body, u, qs))

    def class_analytics(self, u, cid, qs):
        c = db()
        if not can_manage_class(c, u, cid):
            c.close()
            return self.err(u, "គ្មានសិទ្ធិ។", 403)
        cl = c.execute("select * from classes where id=?", (cid,)).fetchone()
        n_stu = c.execute("select count(*) from enroll where class_id=?", (cid,)).fetchone()[0]
        items = c.execute(
            "select * from items where class_id=? and kind in ('homework','exam','quiz') order by id",
            (cid,),
        ).fetchall()
        item_stats = []
        for it in items:
            if it["kind"] == "quiz":
                n_sub = c.execute(
                    "select count(*) from quiz_attempts where item_id=? and submitted_at<>''",
                    (it["id"],),
                ).fetchone()[0]
                avg_sc = c.execute(
                    "select avg(score) from quiz_attempts where item_id=? and submitted_at<>''",
                    (it["id"],),
                ).fetchone()[0]
            else:
                n_sub = c.execute("select count(*) from subs where item_id=?", (it["id"],)).fetchone()[0]
                avg_sc = c.execute(
                    "select avg(cast(score as real)) from subs where item_id=? and score<>'' and score is not null",
                    (it["id"],),
                ).fetchone()[0]
            rate = (n_sub / n_stu * 100) if n_stu else 0
            item_stats.append({
                "title": it["title"],
                "kind": it["kind"],
                "n_sub": n_sub or 0,
                "n_stu": n_stu,
                "avg": avg_sc,
                "max": to_float(it["max_score"], 0),
                "rate": rate,
            })
        students = c.execute(
            "select u.id,u.name from users u join enroll e on e.student_id=u.id where e.class_id=? order by u.name",
            (cid,),
        ).fetchall()
        att_stats = []
        for st in students:
            r = c.execute(
                "select status,count(*) cnt from attendance where class_id=? and student_id=? group by status",
                (cid, st["id"]),
            ).fetchall()
            counts = {x["status"]: x["cnt"] for x in r}
            total = sum(counts.values())
            pct = ((counts.get("present", 0) + counts.get("late", 0)) / total * 100) if total else None
            att_stats.append({"name": st["name"], "total": total, "counts": counts, "pct": pct})
        att_stats.sort(key=lambda x: (x["pct"] is None, x["pct"] or 0))
        miss_stats = []
        for st in students:
            miss = 0
            for it in items:
                if it["kind"] == "quiz":
                    ex = c.execute(
                        "select 1 from quiz_attempts where item_id=? and student_id=? and submitted_at<>''",
                        (it["id"], st["id"]),
                    ).fetchone()
                else:
                    ex = c.execute(
                        "select 1 from subs where item_id=? and student_id=?", (it["id"], st["id"])
                    ).fetchone()
                if not ex:
                    miss += 1
            miss_stats.append({"name": st["name"], "miss": miss, "total": len(items)})
        miss_stats.sort(key=lambda x: -x["miss"])
        c.close()

        item_trs_list = []
        for it in item_stats:
            avg_txt = f"{it['avg']:.1f}" if it["avg"] is not None else "-"
            max_txt = f"{it['max']:g}" if it["max"] else "-"
            item_trs_list.append(
                f'<tr><td>{E(it["title"])}</td><td><span class="tag">{KINDS[it["kind"]]}</span></td>'
                f'<td>{it["n_sub"]} / {it["n_stu"]} ({it["rate"]:.0f}%)</td>'
                f'<td>{avg_txt}</td><td>{max_txt}</td></tr>'
            )
        item_trs = "".join(item_trs_list)

        att_trs_list = []
        for a in att_stats[:10]:
            pct_txt = f"{a['pct']:.1f}%" if a["pct"] is not None else "-"
            att_trs_list.append(
                f'<tr><td>{E(a["name"])}</td><td>{a["total"]}</td><td>{pct_txt}</td></tr>'
            )
        att_trs = "".join(att_trs_list)

        miss_trs_list = []
        for m in miss_stats[:10]:
            cls_bad = "bad" if m["miss"] > 0 else ""
            miss_trs_list.append(
                f'<tr><td>{E(m["name"])}</td><td class="{cls_bad}">{m["miss"]} / {m["total"]}</td></tr>'
            )
        miss_trs = "".join(miss_trs_list)

        body = (
            f'<p><a href="/class/{cid}">&larr; ត្រឡប់ទៅថ្នាក់រៀន</a></p>'
            f'<h1>វិភាគថ្នាក់ — {E(cl["name"])}</h1>'
            f'{class_tabs(cid, "analytics", True)}'
            f'<h2>អត្រាការផ្ញើ និងពិន្ទុមធ្យមតាមធាតុ</h2>'
            f'<div class="tbl"><table><thead><tr><th>ធាតុ</th><th>ប្រភេទ</th><th>បានផ្ញើ</th><th>មធ្យម</th><th>អតិបរមា</th></tr></thead>'
            f'<tbody>{item_trs or "<tr><td colspan=5 class=mu>គ្មានទិន្នន័យ</td></tr>"}</tbody></table></div>'
            f'<h2>សិស្សវត្តមានទាបបំផុត (10 នាក់)</h2>'
            f'<div class="tbl"><table><thead><tr><th>សិស្ស</th><th>សរុប</th><th>%</th></tr></thead>'
            f'<tbody>{att_trs or "<tr><td colspan=3 class=mu>គ្មានទិន្នន័យ</td></tr>"}</tbody></table></div>'
            f'<h2>សិស្សមិនទាន់ផ្ញើច្រើនបំផុត (10 នាក់)</h2>'
            f'<div class="tbl"><table><thead><tr><th>សិស្ស</th><th>មិនទាន់ផ្ញើ</th></tr></thead>'
            f'<tbody>{miss_trs or "<tr><td colspan=2 class=mu>គ្មានទិន្នន័យ</td></tr>"}</tbody></table></div>'
        )
        self.send(200, page("វិភាគថ្នាក់", body, u, qs))

    def class_settings(self, u, cid, qs):
        c = db()
        if not can_manage_class(c, u, cid):
            c.close()
            return self.err(u, "គ្មានសិទ្ធិ។", 403)
        cl = c.execute("select * from classes where id=?", (cid,)).fetchone()
        c.close()
        scheme = "https" if HTTPS_MODE else "http"
        host = self.headers.get("Host", "")
        join_url = f"{scheme}://{host}/join"
        body = (
            f'<p><a href="/class/{cid}">&larr; ត្រឡប់ទៅថ្នាក់រៀន</a></p>'
            f'<h1>ការកំណត់ថ្នាក់ — {E(cl["name"])}</h1>'
            f'{class_tabs(cid, "settings", True)}'
            f'<form class="box" method="post" action="/class/{cid}/settings" style="max-width:600px">{csrf_field(u)}'
            f'<b>ទម្ងន់ពិន្ទុ</b> (ទុក 0 ទាំងអស់ = គិតមធ្យមធម្មតា)'
            f'<label>កិច្ចការផ្ទះ (Homework)</label>'
            f'<input type="number" name="w_homework" value="{E(cl["w_homework"])}" min="0" max="100" step="1">'
            f'<label>Quiz</label>'
            f'<input type="number" name="w_quiz" value="{E(cl["w_quiz"])}" min="0" max="100" step="1">'
            f'<label>ប្រឡង (Exam)</label>'
            f'<input type="number" name="w_exam" value="{E(cl["w_exam"])}" min="0" max="100" step="1">'
            f'<label>ពិន្ទុជាប់ (%) — ក្រោមនេះ = F</label>'
            f'<input type="number" name="pass_pct" value="{E(cl["pass_pct"])}" min="0" max="100" step="1">'
            f'<button>រក្សាទុក</button></form>'
            f'<div class="box"><b>🔗 កូដចូលថ្នាក់៖</b> <code style="font-size:1.3em;font-weight:700;letter-spacing:2px">{E(cl["join_code"])}</code>'
            f' <span class="mu">(សិស្សចូល {E(join_url)} ហើយវាយកូដនេះ)</span>'
            f'<form method="post" action="/class/{cid}/join_code/regen" style="display:inline;margin-left:10px" '
            f'onsubmit="return confirm(\'បង្កើតកូដថ្មី? កូដចាស់នឹងមិនដំណើរការ!\');">'
            f'{csrf_field(u)}<button class="secondary sm">បង្កើតកូដថ្មី</button></form></div>'
            f'<div class="box"><b>📋 ចម្លងថ្នាក់រៀននេះ</b>'
            f'<form method="post" action="/class/{cid}/clone" onsubmit="return confirm(\'ចម្លងថ្នាក់នេះ?\');" style="margin-top:8px">'
            f'{csrf_field(u)}'
            f'<label>ឈ្មោះថ្នាក់ថ្មី</label><input type="text" name="new_name" value="{E(cl["name"])} (Copy)" required>'
            f'<label style="display:flex;align-items:center;gap:8px;margin-top:8px">'
            f'<input type="checkbox" name="copy_students" value="1"> ចម្លងសិស្សផង</label>'
            f'<label style="display:flex;align-items:center;gap:8px;margin-top:6px">'
            f'<input type="checkbox" name="copy_items" value="1" checked> ចម្លងធាតុ (មេរៀន/កិច្ចការ/ប្រឡង)</label>'
            f'<label style="display:flex;align-items:center;gap:8px;margin-top:6px">'
            f'<input type="checkbox" name="copy_timetable" value="1" checked> ចម្លងកាលវិភាគ</label>'
            f'<br><button class="warn">ចម្លងថ្នាក់</button></form></div>'
        )
        self.send(200, page("ការកំណត់ថ្នាក់", body, u, qs))

    def join_page(self, u, qs):
        if is_staff(u):
            return self.go("/")
        c = db()
        my_classes = c.execute(
            "select c.id,c.name from classes c join enroll e on e.class_id=c.id where e.student_id=?",
            (u["id"],),
        ).fetchall()
        c.close()
        cards = "".join(
            f'<div class="card" style="margin-bottom:6px"><a href="/class/{mc["id"]}">{E(mc["name"])}</a></div>'
            for mc in my_classes
        )
        body = (
            f'<h1>ចូលថ្នាក់ដោយប្រើកូដ</h1>'
            f'<form class="box" method="post" action="/join" style="max-width:420px">{csrf_field(u)}'
            f'<label>បញ្ចូលកូដថ្នាក់ (ឧ. ABCD12)</label>'
            f'<input type="text" name="code" required maxlength="10" style="text-transform:uppercase;letter-spacing:2px" autofocus>'
            f'<button>ចូលថ្នាក់</button></form>'
            f'<h2>ថ្នាក់របស់ខ្ញុំ</h2>'
            + (cards if my_classes else '<p class="mu">មិនទាន់ចូលថ្នាក់ណាមួយទេ។</p>')
        )
        self.send(200, page("ចូលថ្នាក់", body, u, qs))

    def editpage(self, u, iid):
        c = db()
        i = c.execute("select * from items where id=?", (iid,)).fetchone()
        ok = bool(i) and can_manage_class(c, u, i["class_id"])
        c.close()
        if not ok:
            return self.err(u, "រកមិនឃើញទិន្នន័យនេះទេ។", 404)
        opts = "".join(
            f'<option value="{k}"{" selected" if i["kind"] == k else ""}>{v}</option>'
            for k, v in KINDS.items()
        )
        resub_chk = " checked" if i["allow_resubmit"] else ""
        open_sub_chk = " checked" if i["submissions_open"] else ""
        pin_chk = " checked" if i["pinned"] else ""
        body = (
            f'<p><a href="/class/{i["class_id"]}">&larr; ត្រឡប់ទៅថ្នាក់រៀន</a></p><h1>កែប្រែធាតុ</h1>'
            f'<form class="box" method="post" enctype="multipart/form-data" action="/item/{iid}/edit">{csrf_field(u)}'
            f'<label>ប្រភេទ</label><select name="kind">{opts}</select>'
            f'<label>ចំណងជើង</label><input type="text" name="title" value="{E(i["title"])}" required>'
            f'<label>សេចក្តីណែនាំ</label><textarea name="info">{E(i["info"])}</textarea>'
            f'<label>តំណភ្ជាប់</label><input type="url" name="link_url" value="{E(i["link_url"])}">'
            f'<label>ជំនួសឯកសារថ្មី</label><input type="file" name="file">'
            f'<label>ម៉ោងបើក</label><input type="datetime-local" name="opens" value="{E(i["opens"])}">'
            f'<label>កាលបរិច្ឆេទកំណត់</label><input type="datetime-local" name="due" value="{E(i["due"])}">'
            f'<label>ពិន្ទុអតិបរមា</label><input type="text" name="max_score" value="{E(i["max_score"])}" style="width:140px">'
            f'<label>រយៈពេល Quiz (នាទី)</label><input type="number" name="duration_min" value="{E(i["duration_min"])}" min="1" max="300" style="width:140px">'
            f'<label style="display:flex;align-items:center;gap:8px;margin-top:10px">'
            f'<input type="checkbox" name="submissions_open" value="1"{open_sub_chk}> បើកទទួលការផ្ញើ</label>'
            f'<label style="display:flex;align-items:center;gap:8px;margin-top:8px">'
            f'<input type="checkbox" name="allow_resubmit" value="1"{resub_chk}> អនុញ្ញាតផ្ញើឡើងវិញ</label>'
            f'<label style="display:flex;align-items:center;gap:8px;margin-top:8px">'
            f'<input type="checkbox" name="pinned" value="1"{pin_chk}> 📌 Pin ធាតុ</label>'
            f'<br><button>រក្សាទុកការកែប្រែ</button></form>'
        )
        self.send(200, page("កែប្រែធាតុ", body, u))

    def quiz_edit_page(self, u, iid, qs):
        c = db()
        i = c.execute("select * from items where id=?", (iid,)).fetchone()
        if not i or not can_manage_class(c, u, i["class_id"]):
            c.close()
            return self.err(u, "រកមិនឃើញទិន្នន័យនេះទេ។", 404)
        qs_list = c.execute("select * from quiz_questions where item_id=? order by id", (iid,)).fetchall()
        c.close()
        q_html = ""
        for idx, q in enumerate(qs_list, 1):
            opts = [q["opt_a"], q["opt_b"], q["opt_c"], q["opt_d"]]
            corr = opts[q["correct_idx"]] if 0 <= q["correct_idx"] < 4 else ""
            del_btn = (
                f'<form method="post" action="/item/{iid}/quiz_q_del" style="display:inline">'
                f'{csrf_field(u)}<input type="hidden" name="qid" value="{q["id"]}">'
                f'<button class="danger sm">លុបសំណួរ</button></form>'
            )
            q_html += (
                f'<div class="box"><b>សំណួរទី {idx} ({q["points"]} ពិន្ទុ)</b> {del_btn}'
                f'<p>{E(q["q"])}</p><div class="mu">ក. {E(q["opt_a"])} | ខ. {E(q["opt_b"])} | គ. {E(q["opt_c"])} | ឃ. {E(q["opt_d"])}<br>'
                f'ចម្លើយត្រឹមត្រូវ៖ <b class="ok">{E(corr)}</b></div></div>'
            )
        body = (
            f'<p><a href="/item/{iid}">&larr; ត្រឡប់ទៅការប្រឡង</a></p>'
            f'<h1>គ្រប់គ្រងសំណួរ Quiz — {E(i["title"])}</h1>'
            f'{q_html or "<p class=mu>មិនទាន់មានសំណួរទេ។</p>"}'
            f'<form class="box" method="post" action="/item/{iid}/quiz_q_add">{csrf_field(u)}'
            '<b>បន្ថែមសំណួរថ្មី</b>'
            '<label>សំណួរ</label><textarea name="q" required></textarea>'
            '<label>ជម្រើស ក</label><input type="text" name="opt_a" required>'
            '<label>ជម្រើស ខ</label><input type="text" name="opt_b" required>'
            '<label>ជម្រើស គ</label><input type="text" name="opt_c" required>'
            '<label>ជម្រើស ឃ</label><input type="text" name="opt_d" required>'
            '<label>ចម្លើយត្រឹមត្រូវ</label><select name="correct_idx">'
            '<option value="0">ក</option><option value="1">ខ</option><option value="2">គ</option><option value="3">ឃ</option></select>'
            '<label>ពិន្ទុ</label><input type="number" name="points" value="1" step="0.5" min="0.5" style="width:120px">'
            '<br><button>បន្ថែមសំណួរ</button></form>'
        )
        self.send(200, page("គ្រប់គ្រង Quiz", body, u, qs))

    def itempage(self, u, iid, qs):
        c = db()
        i = c.execute("select * from items where id=?", (iid,)).fetchone()
        if not i or not member(c, u, i["class_id"]):
            c.close()
            return self.err(u, "រកមិនឃើញទិន្នន័យនេះទេ។", 404)
        T = can_manage_class(c, u, i["class_id"])
        is_locked_by_time = (not T and i["opens"] and now() < i["opens"])
        if not T and not is_locked_by_time:
            c.execute(
                "insert or ignore into item_views(item_id,student_id,viewed_at) values(?,?,?)",
                (iid, u["id"], now()),
            )
            c.commit()
        other_classes = [
            oc for oc in c.execute(
                "select id,name from classes where id<>? order by name", (i["class_id"],)
            ).fetchall()
            if member(c, u, oc["id"])
        ]
        body = (
            f'<p><a href="/class/{i["class_id"]}">&larr; ត្រឡប់ទៅថ្នាក់រៀន</a></p>'
            f'<h1>{E(i["title"])}</h1><p><span class="tag">{KINDS[i["kind"]]}</span></p>'
        )
        if T:
            toggle_lbl = "បិទការផ្ញើ" if i["submissions_open"] else "បើកការផ្ញើ"
            toggle_html = ""
            if i["kind"] != "lesson":
                toggle_html = (
                    f'<form method="post" action="/item/{iid}/toggle_open" style="display:inline">'
                    f'{csrf_field(u)}<button class="secondary sm">{toggle_lbl}</button></form>'
                )
            quiz_btn = f'<a href="/item/{iid}/quiz_edit">គ្រប់គ្រងសំណួរ Quiz</a>' if i["kind"] == "quiz" else ""
            copy_opts = "".join(
                f'<option value="{oc["id"]}">{E(oc["name"])}</option>' for oc in other_classes
            )
            copy_form = (
                f'<form method="post" action="/item/{iid}/copy" class="row" style="display:inline-flex">'
                f'{csrf_field(u)}<select name="target_cid" style="width:auto">{copy_opts}</select>'
                f'<button class="secondary sm">ចម្លង</button></form>'
                if copy_opts else ""
            )
            body += (
                f'<div class="row" style="margin-bottom:12px"><a href="/item/{iid}/edit">កែប្រែ</a>'
                f'{quiz_btn}{toggle_html}{copy_form}'
                f'<form method="post" action="/item/{iid}/delete" style="display:inline" '
                f'onsubmit="return confirm(\'លុបធាតុនេះ?\');">'
                f'{csrf_field(u)}<button class="danger sm">លុបធាតុ</button></form></div>'
            )
        if is_locked_by_time:
            c.close()
            return self.send(
                200,
                page(i["title"], body + f'<p>មាតិកានេះនឹងបើកនៅ {nice(i["opens"])}។</p>', u, qs),
            )
        if i["info"]:
            body += f'<div class="box">{E(i["info"]).replace(chr(10), "<br>")}</div>'
        safe_lk = safe_external_url(i["link_url"])
        if safe_lk:
            body += f'<p><a href="{E(safe_lk)}" target="_blank" rel="noopener noreferrer">តំណភ្ជាប់ខាងក្រៅ</a></p>'
        if i["file"]:
            ext = file_ext(i["fname"])
            dl_url = f"/file/item/{iid}"
            vw_url = f"/file/item/{iid}?view=1"
            if ext in INLINE_EXTS:
                body += (
                    f'<p><a href="{vw_url}" target="_blank">មើល</a> &middot; '
                    f'<a href="{dl_url}">ទាញយក៖ {E(i["fname"])}</a></p>'
                )
                body += web_viewer_html(vw_url, i["fname"])
            else:
                body += f'<p><a href="{dl_url}">ទាញយក៖ {E(i["fname"])}</a></p>'
        if i["due"]:
            body += f'<p class="mu">កំណត់៖ {nice(i["due"])}</p>'
        if i["max_score"]:
            body += f'<p class="mu">ពិន្ទុអតិបរមា៖ {E(i["max_score"])}</p>'

        if i["kind"] == "quiz":
            qs_list = c.execute(
                "select * from quiz_questions where item_id=? order by id", (iid,)
            ).fetchall()
            tot_pts = sum(to_float(q["points"], 1) for q in qs_list)
            if T:
                trs = ""
                for q in qs_list:
                    opts = [q["opt_a"], q["opt_b"], q["opt_c"], q["opt_d"]]
                    corr = opts[q["correct_idx"]] if 0 <= q["correct_idx"] < 4 else ""
                    trs += (
                        f'<tr><td>{E(q["q"])}</td><td>ក. {E(q["opt_a"])}<br>ខ. {E(q["opt_b"])}<br>'
                        f'គ. {E(q["opt_c"])}<br>ឃ. {E(q["opt_d"])}</td>'
                        f'<td class="ok">{E(corr)}</td><td>{q["points"]}</td></tr>'
                    )
                body += (
                    f'<h2>សំណួរ Quiz ({len(qs_list)} សំណួរ, {tot_pts:g} ពិន្ទុ)</h2>'
                    f'<div class="tbl"><table><thead><tr><th>សំណួរ</th><th>ជម្រើស</th><th>ចម្លើយ</th><th>ពិន្ទុ</th></tr></thead>'
                    f'<tbody>{trs}</tbody></table></div>'
                )
            else:
                att = c.execute(
                    "select * from quiz_attempts where item_id=? and student_id=?", (iid, u["id"])
                ).fetchone()
                if att and att["submitted_at"]:
                    body += (
                        f'<div class="box"><b class="ok">បានបញ្ចប់ការប្រឡងរួចរាល់</b><br>'
                        f'ពិន្ទុ៖ <b>{att["score"]:g} / {att["max_score"]:g}</b><br>'
                        f'ម៉ោងបញ្ជូន៖ {nice(att["submitted_at"])}</div>'
                    )
                else:
                    closed = (not i["submissions_open"]) or bool(i["due"] and now() > i["due"])
                    if closed:
                        body += '<p class="bad">ការប្រឡងនេះត្រូវបានបិទហើយ។</p>'
                    elif not qs_list:
                        body += '<p class="mu">មិនទាន់មានសំណួរទេ។</p>'
                    else:
                        if not att:
                            c.execute(
                                "insert or ignore into quiz_attempts(item_id,student_id,answers_json,score,max_score,started_at,submitted_at) values(?,?,?,?,?,?,?)",
                                (iid, u["id"], "", 0, 0, now(), ""),
                            )
                            c.commit()
                            att = c.execute(
                                "select * from quiz_attempts where item_id=? and student_id=?",
                                (iid, u["id"]),
                            ).fetchone()
                        start_ts = att["started_at"] if att else None
                        remain_sec = 0
                        if start_ts:
                            st_dt = parse_dt(start_ts)
                            dur = to_int(i["duration_min"], 30) * 60
                            if st_dt:
                                elapsed = (datetime.now(TZ) - st_dt).total_seconds()
                                remain_sec = max(0, int(dur - elapsed))
                        else:
                            remain_sec = to_int(i["duration_min"], 30) * 60
                        q_forms = ""
                        for idx, q in enumerate(qs_list, 1):
                            opts_html = ""
                            for k, lbl in enumerate(["ក", "ខ", "គ", "ឃ"]):
                                val = [q["opt_a"], q["opt_b"], q["opt_c"], q["opt_d"]][k]
                                opts_html += (
                                    f'<label style="display:block;margin:4px 0">'
                                    f'<input type="radio" name="q_{q["id"]}" value="{k}" required> {lbl}. {E(val)}</label>'
                                )
                            q_forms += (
                                f'<div class="box"><b>សំណួរទី {idx} ({q["points"]} ពិន្ទុ)</b>'
                                f'<p>{E(q["q"])}</p>{opts_html}</div>'
                            )
                        timer_js = (
                            f'<div class="row" style="justify-content:space-between;margin-bottom:10px">'
                            f'<span class="timer-box" id="quiz-timer">ពេលវេលានៅសល់៖ <span id="t-sec">{remain_sec}</span> វិនាទី</span></div>'
                            f'<script>(function(){{let s={remain_sec};const el=document.getElementById("t-sec");'
                            f'const f=document.getElementById("quiz-form");'
                            f'const iv=setInterval(function(){{s--;if(el)el.textContent=Math.max(0,s);'
                            f'if(s<=0){{clearInterval(iv);if(f)f.submit();}}}},1000);}})();</script>'
                        )
                        body += (
                            f'{timer_js}'
                            f'<form id="quiz-form" method="post" action="/item/{iid}/quiz_submit">{csrf_field(u)}'
                            f'{q_forms}<button>បញ្ជូនចម្លើយ</button></form>'
                        )

        elif i["kind"] != "lesson":
            if T:
                rows = c.execute(
                    "select u.name,s.id sid,s.file sfile,s.fname,s.at,s.late,s.score,s.feedback "
                    "from users u join enroll e on e.student_id=u.id "
                    "left join subs s on s.item_id=? and s.student_id=u.id "
                    "where e.class_id=? order by u.name",
                    (iid, i["class_id"]),
                ).fetchall()
                trs = ""
                for r in rows:
                    if r["sid"]:
                        g = (
                            f'<form method="post" action="/grade/{r["sid"]}" class="row">{csrf_field(u)}'
                            f'<input type="text" name="score" value="{E(r["score"])}" placeholder="ពិន្ទុ" style="width:80px">'
                            f'<input type="text" name="feedback" value="{E(r["feedback"])}" placeholder="មតិយោបល់">'
                            f'<button class="sm">រក្សាទុក</button></form>'
                        )
                        tx = f'<a href="/file/sub/{r["sid"]}">{E(r["fname"])}</a><br><span class="mu">{nice(r["at"])}</span>'
                    else:
                        g, tx = "", '<span class="mu">មិនទាន់ផ្ញើ</span>'
                    trs += f'<tr><td>{E(r["name"])}</td><td>{tx}</td><td>{g}</td></tr>'
                body += (
                    f'<h2>ការផ្ញើរបស់សិស្ស</h2>'
                    f'<div class="tbl"><table><thead><tr><th>សិស្ស</th><th>ឯកសារ</th><th>ពិន្ទុ</th></tr></thead>'
                    f'<tbody>{trs}</tbody></table></div>'
                )
            else:
                s = c.execute(
                    "select * from subs where item_id=? and student_id=?", (iid, u["id"])
                ).fetchone()
                if s:
                    body += (
                        f'<div class="box">{status(s, i["max_score"])}<br>ឯកសារ៖ '
                        f'<a href="/file/sub/{s["id"]}">{E(s["fname"])}</a> <span class="mu">({nice(s["at"])})</span></div>'
                    )
                closed = (
                    (not i["submissions_open"])
                    or bool(i["due"] and i["kind"] == "exam" and now() > i["due"])
                    or bool(s and (i["kind"] == "exam" or not i["allow_resubmit"]))
                )
                if closed:
                    body += '<p class="bad">បានបិទការទទួល។</p>'
                else:
                    body += (
                        f'<form class="box" method="post" enctype="multipart/form-data" action="/item/{iid}/submit">{csrf_field(u)}'
                        f'<label>ជ្រើសរើសឯកសារ</label><input type="file" name="file" required><br><button>ផ្ញើឯកសារ</button></form>'
                    )

        cmt_rows = c.execute(
            "select cm.body,cm.at,us.name,us.role from comments cm join users us on us.id=cm.user_id "
            "where cm.item_id=? order by cm.id asc",
            (iid,),
        ).fetchall()
        cmt_html = "".join(
            f'<div class="comment-item"><b>{E(cm["name"])}</b> <span class="mu">({nice(cm["at"])})</span>'
            f'<div>{E(cm["body"]).replace(chr(10), "<br>")}</div></div>'
            for cm in cmt_rows
        )
        body += (
            f'<h2>មតិយោបល់</h2><div class="box">{cmt_html or "<p class=mu>គ្មានមតិទេ។</p>"}'
            f'<form method="post" action="/item/{iid}/comment" style="margin-top:10px">{csrf_field(u)}'
            f'<textarea name="body" placeholder="សរសេរមតិ..." required></textarea>'
            f'<button>ផ្ញើ</button></form></div>'
        )
        c.close()
        self.send(200, page(i["title"], body, u, qs))

    def backup_page(self, u, qs):
        body = (
            '<h1>Backup និង Restore</h1>'
            '<div class="box"><a href="/backup/download.zip">ទាញយក portal_backup.zip</a></div>'
            f'<form class="box" method="post" enctype="multipart/form-data" action="/backup/restore">{csrf_field(u)}'
            '<input type="file" name="backup_file" accept=".zip,.json" required><br>'
            '<button class="warn">Restore</button></form>'
        )
        self.send(200, page("Backup", body, u, qs))

    def download_backup_zip(self, u):
        c = db()
        tables = {}
        for t in (
            "settings", "users", "classes", "class_teachers", "enroll", "items", "subs",
            "comments", "activity_log", "announcements", "attendance", "quiz_questions", "quiz_attempts",
            "class_timetable", "class_posts", "class_post_replies", "report_notes",
        ):
            tables[t] = [dict(r) for r in c.execute(f"select * from {t}").fetchall()]
        c.close()
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("data.json", json.dumps({"exported_at": now(), "tables": tables}, ensure_ascii=False))
            if os.path.isdir(UP):
                for fn in os.listdir(UP):
                    fp = os.path.join(UP, fn)
                    if os.path.isfile(fp):
                        zf.write(fp, f"uploads/{fn}")
        ts = now().replace(":", "").replace("-", "")
        self.send(
            200,
            buf.getvalue(),
            "application/zip",
            [("Content-Disposition", f'attachment; filename="portal_backup_{ts}.zip"')],
        )

    def logs_page(self, u, qs):
        c = db()
        rows = c.execute(
            "select a.action,a.detail,a.at,us.name from activity_log a "
            "left join users us on us.id=a.user_id order by a.id desc limit 100"
        ).fetchall()
        c.close()
        trs = "".join(
            f'<tr><td>{nice(r["at"])}</td><td>{E(r["name"] or "ប្រព័ន្ធ")}</td>'
            f'<td><b>{E(r["action"])}</b></td><td>{E(r["detail"])}</td></tr>'
            for r in rows
        )
        body = (
            f'<h1>កំណត់ហេតុ</h1><div class="tbl"><table><thead><tr><th>ម៉ោង</th><th>អ្នកប្រើ</th>'
            f'<th>សកម្មភាព</th><th>លម្អិត</th></tr></thead><tbody>{trs}</tbody></table></div>'
        )
        self.send(200, page("កំណត់ហេតុ", body, u, qs))

    def export_students_csv(self, u):
        c = db()
        rows = c.execute(
            "select u.name,u.username,group_concat(c.name, ', ') cl from users u "
            "left join enroll e on e.student_id=u.id left join classes c on c.id=e.class_id "
            "where u.role='student' group by u.id order by u.name"
        ).fetchall()
        c.close()
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["Student Name", "Username", "Enrolled Classes"])
        for r in rows:
            w.writerow([csv_safe(r["name"]), csv_safe(r["username"]), csv_safe(r["cl"] or "")])
        self.send(
            200,
            "\ufeff" + buf.getvalue(),
            "text/csv; charset=utf-8",
            [("Content-Disposition", 'attachment; filename="students.csv"')],
        )

    def export_csv(self, u, iid):
        c = db()
        i = c.execute("select * from items where id=?", (iid,)).fetchone()
        if not i or not can_manage_class(c, u, i["class_id"]):
            c.close()
            return self.err(u, "រកមិនឃើញទិន្នន័យនេះទេ។", 404)
        rows = c.execute(
            "select u.name,u.username,s.fname,s.at,s.late,s.score,s.feedback "
            "from users u join enroll e on e.student_id=u.id "
            "left join subs s on s.item_id=? and s.student_id=u.id "
            "where e.class_id=? order by u.name",
            (iid, i["class_id"]),
        ).fetchall()
        c.close()
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["Student Name", "Username", "Status", "Submitted At", "Late", "Score", "Max Score", "Feedback", "File"])
        for r in rows:
            st = "Submitted" if r["at"] else "Not submitted"
            w.writerow([
                csv_safe(r["name"]), csv_safe(r["username"]), st, r["at"] or "",
                "Yes" if r["late"] else "No",
                csv_safe(r["score"] or ""), csv_safe(i["max_score"] or ""),
                csv_safe(r["feedback"] or ""), csv_safe(r["fname"] or ""),
            ])
        safe_fn = re.sub(r"[^A-Za-z0-9._-]+", "_", i["title"] or f"item_{iid}") + ".csv"
        self.send(
            200,
            "\ufeff" + buf.getvalue(),
            "text/csv; charset=utf-8",
            [("Content-Disposition", f'attachment; filename="{safe_fn}"')],
        )

    def sendfile(self, u, kind, rid, inline=False):
        c = db()
        if kind == "item":
            r = c.execute("select * from items where id=?", (rid,)).fetchone()
            ok = (
                r
                and member(c, u, r["class_id"])
                and (is_staff(u) or not r["opens"] or now() >= r["opens"])
            )
        else:
            r = c.execute(
                "select s.*,i.class_id from subs s join items i on i.id=s.item_id where s.id=?",
                (rid,),
            ).fetchone()
            ok = r and ((is_staff(u) and member(c, u, r["class_id"])) or r["student_id"] == u["id"])
        c.close()
        if not ok or not r["file"]:
            return self.err(u, "រកមិនឃើញឯកសារទេ។", 404)
        fp = os.path.join(UP, r["file"])
        if not os.path.isfile(fp):
            return self.err(u, "រកមិនឃើញឯកសារទេ។", 404)
        ext = file_ext(r["fname"])
        ctype = MIME_TYPES.get(ext, "application/octet-stream") if inline and ext in INLINE_EXTS else "application/octet-stream"
        disp = "inline" if inline and ext in INLINE_EXTS else "attachment"
        with open(fp, "rb") as fh:
            data = fh.read()
        extra = [("Content-Disposition", f"{disp}; filename*=UTF-8''" + quote(r["fname"]))]
        if inline and ext == "pdf":
            extra.append(("Content-Security-Policy", "sandbox"))
        self.send(200, data, ctype, extra)

    # ---------- POST ----------
    def _do_POST(self):
        p = urlparse(self.path).path
        if p == "/login" and to_int(self.headers.get("Content-Length", 0), 0) > 20000:
            self.close_connection = True
            return self.send(413, "Too large", "text/plain")
        if p != "/login" and not self.user():
            self.close_connection = True
            return self.go("/login")
        r = self.form()
        if r is None:
            self.close_connection = True
            return self.err(self.user(), f"ឯកសារធំជាង {MAX_MB} MB។", 413)
        f, files = r
        if p == "/login":
            un_key = f.get("username", "").strip().lower()
            ip = self.client_address[0] if self.client_address else "?"
            key = f"{ip}|{un_key}"
            now_ts = time.time()
            rec = FAILED_LOGINS.get(key)
            if rec and rec[0] >= 5 and now_ts < rec[1]:
                wait_s = int(rec[1] - now_ts) + 1
                return self.send(200, login_page(f"ព្យាយាមខុសច្រើនដង។ សូមរង់ចាំ {wait_s} វិនាទី។"))
            c = db()
            row = c.execute("select * from users where username=?", (un_key,)).fetchone()
            if row and chk(f.get("password", ""), row["pw"]):
                FAILED_LOGINS.pop(key, None)
                if row["pw"].count("$") == 1 or to_int(row["pw"].split("$")[0], 0) < 600000:
                    c.execute("update users set pw=? where id=?", (hp(f.get("password", "")), row["id"]))
                tok = secrets.token_urlsafe(24)
                tok_h = tok_hash(tok)
                csrf_tok = secrets.token_urlsafe(16)
                c.execute(
                    "insert into sessions(tok,user_id,csrf,last_used) values(?,?,?,?)",
                    (tok_h, row["id"], csrf_tok, now()),
                )
                log_act(c, row["id"], "ចូលប្រើប្រាស់", f"username={un_key}")
                c.commit()
                c.close()
                secure = "; Secure" if HTTPS_MODE else ""
                return self.go(
                    "/",
                    [("Set-Cookie", f"t={tok}; HttpOnly; SameSite=Lax; Path=/; Max-Age=2592000{secure}")],
                )
            cnt = (rec[0] + 1) if rec else 1
            lock_until = now_ts + 30 if cnt >= 5 else 0
            FAILED_LOGINS[key] = (cnt, lock_until)
            c.close()
            time.sleep(0.1)
            return self.send(200, login_page("ឈ្មោះអ្នកប្រើ ឬពាក្យសម្ងាត់មិនត្រឹមត្រូវ។"))
        u = self.user()
        if not u:
            return self.go("/login")
        if not self.valid_csrf(u, f):
            return self.err(u, "CSRF token មិនត្រឹមត្រូវ។", 403)
        if p == "/logout":
            c = db()
            c.execute("delete from sessions where tok=?", (u["_tok"],))
            c.commit()
            c.close()
            return self.go("/login", [("Set-Cookie", "t=; Max-Age=0; Path=/")])
        T = is_staff(u)
        c = db()
        try:
            if p == "/password":
                cur_pw, new_pw, cfm_pw = f.get("current_pw", ""), f.get("new_pw", ""), f.get("confirm_pw", "")
                row = c.execute("select pw from users where id=?", (u["id"],)).fetchone()
                if not row or not chk(cur_pw, row["pw"]):
                    return self.password_page(u, "ពាក្យសម្ងាត់បច្ចុប្បន្នមិនត្រឹមត្រូវ។")
                if len(new_pw) < 8:
                    return self.password_page(u, "ពាក្យសម្ងាត់ថ្មីត្រូវមានយ៉ាងតិច ៨ តួ។")
                if new_pw != cfm_pw:
                    return self.password_page(u, "បញ្ជាក់ពាក្យសម្ងាត់មិនដូចគ្នា។")
                c.execute("update users set pw=? where id=?", (hp(new_pw), u["id"]))
                c.execute("delete from sessions where user_id=? and tok<>?", (u["id"], u["_tok"]))
                log_act(c, u["id"], "ប្តូរពាក្យសម្ងាត់", u["username"])
                c.commit()
                return self.password_page(u, "បានប្តូរពាក្យសម្ងាត់ដោយជោគជ័យ។", ok=True)

            if p == "/join" and not T:
                code = (f.get("code", "") or "").strip().upper()
                if not code:
                    return self.go("/join", msg="សូមបញ្ចូលកូដ។")
                cl = c.execute("select * from classes where join_code=?", (code,)).fetchone()
                if not cl:
                    return self.go("/join", msg="រកមិនឃើញកូដថ្នាក់នេះទេ។")
                c.execute("insert or ignore into enroll(student_id,class_id) values(?,?)", (u["id"], cl["id"]))
                log_act(c, u["id"], "ចូលថ្នាក់ដោយកូដ", f"class={cl['id']}")
                c.commit()
                return self.go(f"/class/{cl['id']}", msg=f"បានចូលថ្នាក់ {cl['name']}។")

            if p == "/settings" and is_admin(u):
                if f.get("school_name", "").strip():
                    set_setting(c, "school_name", f["school_name"].strip()[:120])
                set_setting(c, "school_logo", safe_external_url(f.get("school_logo", "")))
                set_setting(c, "session_days", str(max(1, min(365, to_int(f.get("session_days"), 30)))))
                set_setting(c, "max_mb", str(max(1, min(200, to_int(f.get("max_mb"), 25)))))
                log_act(c, u["id"], "កែការកំណត់ប្រព័ន្ធ", "")
                c.commit()
                return self.go("/settings", msg="បានរក្សាទុកការកំណត់។")

            if p == "/teachers" and is_admin(u):
                nm = f.get("name", "").strip()
                un = f.get("username", "").strip().lower()
                pw = f.get("password", "")
                role = f.get("role", "teacher")
                if role not in ("teacher", "admin"):
                    role = "teacher"
                if not nm or not re.fullmatch(r"[a-z0-9_.]{2,30}", un) or len(pw) < 8:
                    return self.err(u, "ព័ត៌មានគ្រូមិនត្រឹមត្រូវ។")
                if c.execute("select 1 from users where username=?", (un,)).fetchone():
                    return self.err(u, "Username នេះមានរួចហើយ។")
                c.execute("insert into users(name,role,username,pw) values(?,?,?,?)", (nm, role, un, hp(pw)))
                tid = c.execute("select id from users where username=?", (un,)).fetchone()[0]
                for k in f:
                    mc = re.fullmatch(r"c(\d+)", k)
                    if mc:
                        c.execute(
                            "insert or ignore into class_teachers(class_id,teacher_id) values(?,?)",
                            (int(mc[1]), tid),
                        )
                log_act(c, u["id"], "បន្ថែមគ្រូ", f"{nm} ({un})")
                c.commit()
                return self.go("/teachers", msg="បានបន្ថែមគ្រូដោយជោគជ័យ។")

            m = re.fullmatch(r"/teachers/(\d+)/delete", p)
            if m and is_admin(u):
                tid = int(m[1])
                if tid != u["id"]:
                    c.execute("delete from class_teachers where teacher_id=?", (tid,))
                    c.execute("delete from sessions where user_id=?", (tid,))
                    c.execute("delete from users where id=? and role in ('teacher','admin')", (tid,))
                    c.commit()
                return self.go("/teachers", msg="បានលុបគណនីគ្រូ។")

            if p == "/announcements" and T:
                cid = to_int(f.get("class_id"), 0)
                title = f.get("title", "").strip()
                body_txt = f.get("body", "").strip()
                if title and body_txt:
                    if (not cid and not is_admin(u)) or (cid and not member(c, u, cid)):
                        return self.err(u, "គ្មានសិទ្ធិក្នុងថ្នាក់នេះទេ។", 403)
                    c.execute(
                        "insert into announcements(class_id,title,body,author_id,at) values(?,?,?,?,?)",
                        (cid, title[:200], body_txt[:4000], u["id"], now()),
                    )
                    log_act(c, u["id"], "ផ្សព្វផ្សាយជូនដំណឹង", title)
                    c.commit()
                return self.go("/announcements", msg="បានផ្សព្វផ្សាយ។")

            m = re.fullmatch(r"/announcements/(\d+)/delete", p)
            if m and T:
                a0 = c.execute("select * from announcements where id=?", (int(m[1]),)).fetchone()
                if a0 and (
                    is_admin(u)
                    or a0["author_id"] == u["id"]
                    or (a0["class_id"] and member(c, u, a0["class_id"]))
                ):
                    c.execute("delete from announcements where id=?", (a0["id"],))
                    c.commit()
                return self.go("/announcements", msg="បានលុប។")

            m = re.fullmatch(r"/class/(\d+)/attendance", p)
            if m and T:
                cid = int(m[1])
                if not member(c, u, cid):
                    return self.err(u, "គ្មានសិទ្ធិ។", 403)
                dt = f.get("date", today_iso())
                if not valid_date(dt):
                    dt = today_iso()
                for k in f:
                    ms = re.fullmatch(r"st_(\d+)", k)
                    if ms:
                        sid = int(ms[1])
                        if not c.execute(
                            "select 1 from enroll where student_id=? and class_id=?", (sid, cid)
                        ).fetchone():
                            continue
                        st_val = f.get(k, "present")
                        if st_val not in ("present", "absent", "late", "excused"):
                            st_val = "present"
                        note = f.get(f"note_{sid}", "").strip()[:200]
                        c.execute(
                            "insert or replace into attendance(class_id,student_id,date,status,note) values(?,?,?,?,?)",
                            (cid, sid, dt, st_val, note),
                        )
                log_act(c, u["id"], "កត់ត្រាវត្តមាន", f"class={cid} date={dt}")
                c.commit()
                return self.go(f"/class/{cid}/attendance?date={dt}", msg="បានរក្សាទុកវត្តមាន។")

            if p == "/backup/restore" and is_admin(u):
                if "backup_file" not in files or not files["backup_file"][1]:
                    return self.err(u, "សូមជ្រើសរើសឯកសារ Backup។")
                raw = files["backup_file"][1]
                try:
                    if raw[:2] == b"PK":
                        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
                            if sum(z.file_size for z in zf.infolist()) > 1024 ** 3:
                                raise ValueError("too big")
                            pkg = json.loads(zf.read("data.json").decode("utf-8"))
                            uploads = {}
                            for name in zf.namelist():
                                if name.startswith("uploads/") and "/" not in name[len("uploads/"):]:
                                    fn = name[len("uploads/"):]
                                    if re.fullmatch(r"[0-9a-f]+\.[a-z0-9]+", fn):
                                        uploads[fn] = zf.read(name)
                    else:
                        pkg = json.loads(raw.decode("utf-8"))
                        uploads = {}
                        for fn, b64 in (pkg.get("uploads") or {}).items():
                            base_fn = os.path.basename(fn)
                            if base_fn and re.fullmatch(r"[0-9a-f]+\.[a-z0-9]+", base_fn):
                                uploads[base_fn] = base64.b64decode(b64)
                    tbls = pkg["tables"]
                except Exception:
                    return self.err(u, "ឯកសារ Backup មិនត្រឹមត្រូវ។")
                for t in (
                    "comments", "item_views", "quiz_attempts", "quiz_questions", "subs", "attendance",
                    "announcements", "items", "class_teachers", "enroll", "classes", "users",
                    "activity_log", "sessions", "class_timetable", "class_posts", "class_post_replies", "report_notes",
                ):
                    c.execute(f"delete from {t}")
                for r in tbls.get("users", []):
                    c.execute(
                        "insert or replace into users(id,name,role,username,pw) values(?,?,?,?,?)",
                        (r["id"], r["name"], r["role"], r["username"], r["pw"]),
                    )
                for r in tbls.get("classes", []):
                    c.execute(
                        "insert or replace into classes(id,name,teacher_id,join_code,w_homework,w_quiz,w_exam,pass_pct) values(?,?,?,?,?,?,?,?)",
                        (
                            r["id"], r["name"], r.get("teacher_id", 0), r.get("join_code", ""),
                            r.get("w_homework", 0), r.get("w_quiz", 0), r.get("w_exam", 0), r.get("pass_pct", 50),
                        ),
                    )
                for r in tbls.get("class_teachers", []):
                    c.execute(
                        "insert or replace into class_teachers(class_id,teacher_id) values(?,?)",
                        (r["class_id"], r["teacher_id"]),
                    )
                for r in tbls.get("enroll", []):
                    c.execute(
                        "insert or replace into enroll(student_id,class_id) values(?,?)",
                        (r["student_id"], r["class_id"]),
                    )
                for r in tbls.get("items", []):
                    c.execute(
                        "insert or replace into items(id,class_id,kind,title,info,file,fname,opens,due,max_score,allow_resubmit,submissions_open,link_url,duration_min,pinned) values(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (
                            r["id"], r["class_id"], r["kind"], r["title"], r["info"], r["file"], r["fname"],
                            r["opens"], r["due"], r["max_score"], r.get("allow_resubmit", 0),
                            r.get("submissions_open", 1), r.get("link_url", ""), r.get("duration_min", 30),
                            r.get("pinned", 0),
                        ),
                    )
                for r in tbls.get("subs", []):
                    c.execute(
                        "insert or replace into subs(id,item_id,student_id,file,fname,at,late,score,feedback) values(?,?,?,?,?,?,?,?,?)",
                        (
                            r["id"], r["item_id"], r["student_id"], r["file"], r["fname"],
                            r["at"], r["late"], r["score"], r["feedback"],
                        ),
                    )
                for r in tbls.get("quiz_questions", []):
                    c.execute(
                        "insert or replace into quiz_questions(id,item_id,q,opt_a,opt_b,opt_c,opt_d,correct_idx,points) values(?,?,?,?,?,?,?,?,?)",
                        (
                            r["id"], r["item_id"], r["q"], r["opt_a"], r["opt_b"], r["opt_c"],
                            r["opt_d"], r["correct_idx"], r.get("points", 1),
                        ),
                    )
                for r in tbls.get("quiz_attempts", []):
                    c.execute(
                        "insert or replace into quiz_attempts(id,item_id,student_id,answers_json,score,max_score,started_at,submitted_at) values(?,?,?,?,?,?,?,?)",
                        (
                            r["id"], r["item_id"], r["student_id"], r["answers_json"], r["score"],
                            r["max_score"], r["started_at"], r["submitted_at"],
                        ),
                    )
                for r in tbls.get("announcements", []):
                    c.execute(
                        "insert or replace into announcements(id,class_id,title,body,author_id,at) values(?,?,?,?,?,?)",
                        (r["id"], r["class_id"], r["title"], r["body"], r["author_id"], r["at"]),
                    )
                for r in tbls.get("attendance", []):
                    c.execute(
                        "insert or replace into attendance(id,class_id,student_id,date,status,note) values(?,?,?,?,?,?)",
                        (r["id"], r["class_id"], r["student_id"], r["date"], r["status"], r["note"]),
                    )
                for r in tbls.get("activity_log", []):
                    c.execute(
                        "insert or replace into activity_log(id,user_id,action,detail,at) values(?,?,?,?,?)",
                        (r["id"], r.get("user_id"), r["action"], r.get("detail", ""), r["at"]),
                    )
                for r in tbls.get("class_timetable", []):
                    c.execute(
                        "insert or replace into class_timetable(id,class_id,day_idx,start_time,end_time,subject,room) values(?,?,?,?,?,?,?)",
                        (
                            r["id"], r["class_id"], r["day_idx"], r["start_time"],
                            r["end_time"], r["subject"], r["room"],
                        ),
                    )
                for r in tbls.get("class_posts", []):
                    c.execute(
                        "insert or replace into class_posts(id,class_id,user_id,body,at,pinned,locked) values(?,?,?,?,?,?,?)",
                        (
                            r["id"], r["class_id"], r["user_id"], r["body"], r["at"],
                            r.get("pinned", 0), r.get("locked", 0),
                        ),
                    )
                for r in tbls.get("class_post_replies", []):
                    c.execute(
                        "insert or replace into class_post_replies(id,post_id,user_id,body,at) values(?,?,?,?,?)",
                        (r["id"], r["post_id"], r["user_id"], r["body"], r["at"]),
                    )
                for r in tbls.get("report_notes", []):
                    c.execute(
                        "insert or replace into report_notes(class_id,student_id,body,at) values(?,?,?,?)",
                        (r["class_id"], r["student_id"], r["body"], r["at"]),
                    )
                for r in tbls.get("settings", []):
                    c.execute("insert or replace into settings(key,val) values(?,?)", (r["key"], r["val"]))
                for fn, data in uploads.items():
                    try:
                        with open(os.path.join(UP, fn), "wb") as fh:
                            fh.write(data)
                    except OSError:
                        pass
                c.commit()
                return self.go("/login", msg="Restore បានជោគជ័យ។ សូមចូលម្តងទៀត។")

            if p == "/class/new" and T:
                nm = f.get("name", "").strip()
                if nm:
                    tid = 0 if is_admin(u) else u["id"]
                    code = gen_join_code(c)
                    c.execute("insert into classes(name,teacher_id,join_code) values(?,?,?)", (nm, tid, code))
                    c.commit()
                return self.go("/", msg="បានបង្កើតថ្នាក់រៀន។")

            m = re.fullmatch(r"/class/(\d+)/edit", p)
            if m and T:
                cid = int(m[1])
                nm = f.get("name", "").strip()
                tid = to_int(f.get("teacher_id"), 0)
                if nm and member(c, u, cid):
                    c.execute("update classes set name=?,teacher_id=? where id=?", (nm, tid, cid))
                    c.commit()
                return self.go("/", msg="បានកែថ្នាក់រៀន។")

            m = re.fullmatch(r"/class/(\d+)/delete", p)
            if m and T:
                cid = int(m[1])
                if member(c, u, cid):
                    for it in c.execute("select id from items where class_id=?", (cid,)).fetchall():
                        delete_item_data(c, it["id"])
                    for t in (
                        "enroll", "class_teachers", "attendance", "announcements",
                        "class_timetable", "report_notes",
                    ):
                        c.execute(f"delete from {t} where class_id=?", (cid,))
                    for pp in c.execute("select id from class_posts where class_id=?", (cid,)).fetchall():
                        c.execute("delete from class_post_replies where post_id=?", (pp["id"],))
                    c.execute("delete from class_posts where class_id=?", (cid,))
                    c.execute("delete from classes where id=?", (cid,))
                    c.commit()
                return self.go("/", msg="បានលុបថ្នាក់រៀន។")

            m = re.fullmatch(r"/class/(\d+)/students/add", p)
            if m and T:
                cid = int(m[1])
                if not can_manage_class(c, u, cid):
                    return self.err(u, "គ្មានសិទ្ធិ។", 403)
                added = 0
                for k in f:
                    if k == "student_id":
                        sid = to_int(f[k])
                        if sid:
                            c.execute(
                                "insert or ignore into enroll(student_id,class_id) values(?,?)", (sid, cid)
                            )
                            added += 1
                c.commit()
                return self.go(f"/class/{cid}/students", msg=f"បានបន្ថែមសិស្ស {added} នាក់។")

            m = re.fullmatch(r"/class/(\d+)/students/new", p)
            if m and T:
                cid = int(m[1])
                if not can_manage_class(c, u, cid):
                    return self.err(u, "គ្មានសិទ្ធិ។", 403)
                nm, un, pw = f.get("name", "").strip(), f.get("username", "").strip().lower(), f.get("password", "")
                if not nm or not re.fullmatch(r"[a-z0-9_.]{2,30}", un) or len(pw) < 8:
                    return self.err(u, "ព័ត៌មានមិនត្រឹមត្រូវ (ពាក្យសម្ងាត់ >= ៨ តួ)។")
                if c.execute("select 1 from users where username=?", (un,)).fetchone():
                    return self.err(u, "Username នេះមានរួចហើយ។")
                c.execute("insert into users(name,role,username,pw) values(?,?,?,?)", (nm, "student", un, hp(pw)))
                sid = c.execute("select id from users where username=?", (un,)).fetchone()[0]
                c.execute("insert or ignore into enroll(student_id,class_id) values(?,?)", (sid, cid))
                c.commit()
                return self.go(f"/class/{cid}/students", msg="បានបង្កើតសិស្ស និងចូលថ្នាក់។")

            m = re.fullmatch(r"/class/(\d+)/students/remove", p)
            if m and T:
                cid = int(m[1])
                if not can_manage_class(c, u, cid):
                    return self.err(u, "គ្មានសិទ្ធិ។", 403)
                sid = to_int(f.get("student_id"))
                if sid:
                    c.execute("delete from enroll where student_id=? and class_id=?", (sid, cid))
                    c.commit()
                return self.go(f"/class/{cid}/students", msg="បានដកសិស្សចេញពីថ្នាក់។")

            m = re.fullmatch(r"/class/(\d+)/students/import", p)
            if m and T:
                cid = int(m[1])
                if not can_manage_class(c, u, cid):
                    return self.err(u, "គ្មានសិទ្ធិ។", 403)
                lines = [ln.strip() for ln in (f.get("bulk_lines", "") or "").splitlines() if ln.strip()]
                added = 0
                for ln in lines:
                    parts = [x.strip() for x in ln.split(",")]
                    if len(parts) < 3:
                        continue
                    nm, un, pw = parts[0], parts[1].lower(), parts[2]
                    if not nm or len(pw) < 8 or not re.fullmatch(r"[a-z0-9_.]{2,30}", un):
                        continue
                    ex = c.execute("select id,role from users where username=?", (un,)).fetchone()
                    if ex:
                        if ex["role"] == "student":
                            sid = ex["id"]
                        else:
                            continue
                    else:
                        c.execute("insert into users(name,role,username,pw) values(?,?,?,?)", (nm, "student", un, hp(pw)))
                        sid = c.execute("select id from users where username=?", (un,)).fetchone()[0]
                        added += 1
                    c.execute("insert or ignore into enroll(student_id,class_id) values(?,?)", (sid, cid))
                c.commit()
                return self.go(f"/class/{cid}/students", msg=f"បាននាំចូលសិស្សថ្មី {added} នាក់។")

            m = re.fullmatch(r"/class/(\d+)/gradebook/save", p)
            if m and T:
                cid = int(m[1])
                if not can_manage_class(c, u, cid):
                    return self.err(u, "គ្មានសិទ្ធិ។", 403)
                updated = 0
                skipped = 0
                for k in f:
                    ms = re.fullmatch(r"sc_(\d+)", k)
                    if not ms:
                        continue
                    sub_id = int(ms[1])
                    row = c.execute(
                        "select s.id,i.max_score,i.kind,i.class_id from subs s join items i on i.id=s.item_id where s.id=?",
                        (sub_id,),
                    ).fetchone()
                    if not row or row["class_id"] != cid or row["kind"] == "quiz":
                        continue
                    val = clean_score(f[k], row["max_score"])
                    if val is None:
                        skipped += 1
                        continue
                    c.execute("update subs set score=? where id=?", (val, sub_id))
                    updated += 1
                c.commit()
                msg = f"បានរក្សាទុក {updated} ពិន្ទុ។"
                if skipped:
                    msg += f" (រំលង {skipped} តម្លៃមិនត្រឹមត្រូវ)"
                return self.go(f"/class/{cid}/gradebook", msg=msg)

            m = re.fullmatch(r"/class/(\d+)/timetable/add", p)
            if m and T:
                cid = int(m[1])
                if not can_manage_class(c, u, cid):
                    return self.err(u, "គ្មានសិទ្ធិ។", 403)
                day_idx = to_int(f.get("day_idx"), 0)
                st_t = (f.get("start_time", "") or "").strip()
                en_t = (f.get("end_time", "") or "").strip()
                subj = (f.get("subject", "") or "").strip()
                room = (f.get("room", "") or "").strip()
                if day_idx is None or not (0 <= day_idx <= 6) or not valid_time(st_t) or not valid_time(en_t) or not subj:
                    return self.err(u, "ព័ត៌មានកាលវិភាគមិនត្រឹមត្រូវ។")
                c.execute(
                    "insert into class_timetable(class_id,day_idx,start_time,end_time,subject,room) values(?,?,?,?,?,?)",
                    (cid, day_idx, st_t, en_t, subj[:100], room[:50]),
                )
                c.commit()
                return self.go(f"/class/{cid}/calendar", msg="បានបន្ថែមម៉ោងរៀន។")

            m = re.fullmatch(r"/class/(\d+)/timetable/(\d+)/delete", p)
            if m and T:
                cid, tid = int(m[1]), int(m[2])
                if can_manage_class(c, u, cid):
                    c.execute("delete from class_timetable where id=? and class_id=?", (tid, cid))
                    c.commit()
                return self.go(f"/class/{cid}/calendar", msg="បានលុបម៉ោងរៀន។")

            m = re.fullmatch(r"/class/(\d+)/discussion/new", p)
            if m:
                cid = int(m[1])
                if not member(c, u, cid):
                    return self.err(u, "គ្មានសិទ្ធិ។", 403)
                txt = (f.get("body", "") or "").strip()
                if txt and len(txt) <= MAX_COMMENT:
                    c.execute(
                        "insert into class_posts(class_id,user_id,body,at) values(?,?,?,?)",
                        (cid, u["id"], txt, now()),
                    )
                    c.commit()
                return self.go(f"/class/{cid}/discussion", msg="បានផ្សាយ។")

            m = re.fullmatch(r"/class/(\d+)/discussion/(\d+)/reply", p)
            if m:
                cid, pid = int(m[1]), int(m[2])
                if not member(c, u, cid):
                    return self.err(u, "គ្មានសិទ្ធិ។", 403)
                pp = c.execute(
                    "select * from class_posts where id=? and class_id=?", (pid, cid)
                ).fetchone()
                if not pp or pp["locked"]:
                    return self.err(u, "ប្រកាសនេះត្រូវ Lock ឬមិនមាន។")
                txt = (f.get("body", "") or "").strip()
                if txt and len(txt) <= MAX_COMMENT:
                    c.execute(
                        "insert into class_post_replies(post_id,user_id,body,at) values(?,?,?,?)",
                        (pid, u["id"], txt, now()),
                    )
                    c.commit()
                return self.go(f"/class/{cid}/discussion", msg="បានឆ្លើយតប។")

            m = re.fullmatch(r"/class/(\d+)/discussion/(\d+)/delete", p)
            if m:
                cid, pid = int(m[1]), int(m[2])
                pp = c.execute(
                    "select * from class_posts where id=? and class_id=?", (pid, cid)
                ).fetchone()
                if pp and (is_admin(u) or can_manage_class(c, u, cid) or pp["user_id"] == u["id"]):
                    c.execute("delete from class_post_replies where post_id=?", (pid,))
                    c.execute("delete from class_posts where id=?", (pid,))
                    c.commit()
                return self.go(f"/class/{cid}/discussion", msg="បានលុបប្រកាស។")

            m = re.fullmatch(r"/class/(\d+)/discussion/(\d+)/pin", p)
            if m and T:
                cid, pid = int(m[1]), int(m[2])
                if can_manage_class(c, u, cid):
                    pp = c.execute(
                        "select pinned from class_posts where id=? and class_id=?", (pid, cid)
                    ).fetchone()
                    if pp:
                        c.execute(
                            "update class_posts set pinned=? where id=?",
                            (0 if pp["pinned"] else 1, pid),
                        )
                        c.commit()
                return self.go(f"/class/{cid}/discussion")

            m = re.fullmatch(r"/class/(\d+)/discussion/(\d+)/lock", p)
            if m and T:
                cid, pid = int(m[1]), int(m[2])
                if can_manage_class(c, u, cid):
                    pp = c.execute(
                        "select locked from class_posts where id=? and class_id=?", (pid, cid)
                    ).fetchone()
                    if pp:
                        c.execute(
                            "update class_posts set locked=? where id=?",
                            (0 if pp["locked"] else 1, pid),
                        )
                        c.commit()
                return self.go(f"/class/{cid}/discussion")

            m = re.fullmatch(r"/class/(\d+)/report/(\d+)/note", p)
            if m and T:
                cid, sid = int(m[1]), int(m[2])
                if can_manage_class(c, u, cid):
                    body_txt = (f.get("body", "") or "").strip()[:2000]
                    c.execute(
                        "insert or replace into report_notes(class_id,student_id,body,at) values(?,?,?,?)",
                        (cid, sid, body_txt, now()),
                    )
                    c.commit()
                return self.go(f"/class/{cid}/report/{sid}", msg="បានរក្សាទុកមតិ។")

            m = re.fullmatch(r"/class/(\d+)/settings", p)
            if m and T:
                cid = int(m[1])
                if not can_manage_class(c, u, cid):
                    return self.err(u, "គ្មានសិទ្ធិ។", 403)
                w_hw = max(0, to_float(f.get("w_homework"), 0))
                w_qz = max(0, to_float(f.get("w_quiz"), 0))
                w_ex = max(0, to_float(f.get("w_exam"), 0))
                pass_pct = max(0, min(100, to_float(f.get("pass_pct"), 50)))
                c.execute(
                    "update classes set w_homework=?,w_quiz=?,w_exam=?,pass_pct=? where id=?",
                    (w_hw, w_qz, w_ex, pass_pct, cid),
                )
                c.commit()
                return self.go(f"/class/{cid}/settings", msg="បានរក្សាទុកការកំណត់ថ្នាក់។")

            m = re.fullmatch(r"/class/(\d+)/join_code/regen", p)
            if m and T:
                cid = int(m[1])
                if can_manage_class(c, u, cid):
                    code = gen_join_code(c)
                    c.execute("update classes set join_code=? where id=?", (code, cid))
                    c.commit()
                return self.go(f"/class/{cid}/settings", msg="បានបង្កើតកូដថ្មី។")

            m = re.fullmatch(r"/class/(\d+)/clone", p)
            if m and T:
                cid = int(m[1])
                if not can_manage_class(c, u, cid):
                    return self.err(u, "គ្មានសិទ្ធិ។", 403)
                src = c.execute("select * from classes where id=?", (cid,)).fetchone()
                new_name = (f.get("new_name", "") or "").strip()[:120] or (src["name"] + " (Copy)")
                code = gen_join_code(c)
                tid = 0 if is_admin(u) else u["id"]
                c.execute(
                    "insert into classes(name,teacher_id,join_code,w_homework,w_quiz,w_exam,pass_pct) values(?,?,?,?,?,?,?)",
                    (new_name, tid, code, src["w_homework"], src["w_quiz"], src["w_exam"], src["pass_pct"]),
                )
                ncid = c.execute("select last_insert_rowid() as id").fetchone()["id"]
                if f.get("copy_students") == "1":
                    for r in c.execute("select student_id from enroll where class_id=?", (cid,)).fetchall():
                        c.execute(
                            "insert or ignore into enroll(student_id,class_id) values(?,?)",
                            (r["student_id"], ncid),
                        )
                if f.get("copy_items") == "1":
                    for it in c.execute("select * from items where class_id=? order by id", (cid,)).fetchall():
                        new_fn = copy_stored_file(it["file"])
                        c.execute(
                            "insert into items(class_id,kind,title,info,file,fname,opens,due,max_score,allow_resubmit,submissions_open,link_url,duration_min,pinned) values(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                            (
                                ncid, it["kind"], it["title"], it["info"], new_fn, it["fname"] if new_fn else "",
                                "", "", it["max_score"], it["allow_resubmit"], 1, it["link_url"],
                                it["duration_min"], 0,
                            ),
                        )
                        if it["kind"] == "quiz":
                            new_iid = c.execute("select last_insert_rowid() as id").fetchone()["id"]
                            for q in c.execute(
                                "select * from quiz_questions where item_id=?", (it["id"],)
                            ).fetchall():
                                c.execute(
                                    "insert into quiz_questions(item_id,q,opt_a,opt_b,opt_c,opt_d,correct_idx,points) values(?,?,?,?,?,?,?,?)",
                                    (
                                        new_iid, q["q"], q["opt_a"], q["opt_b"], q["opt_c"],
                                        q["opt_d"], q["correct_idx"], q["points"],
                                    ),
                                )
                if f.get("copy_timetable") == "1":
                    for s in c.execute("select * from class_timetable where class_id=?", (cid,)).fetchall():
                        c.execute(
                            "insert into class_timetable(class_id,day_idx,start_time,end_time,subject,room) values(?,?,?,?,?,?)",
                            (ncid, s["day_idx"], s["start_time"], s["end_time"], s["subject"], s["room"]),
                        )
                log_act(c, u["id"], "ចម្លងថ្នាក់", f"{src['name']} -> {new_name}")
                c.commit()
                return self.go(f"/class/{ncid}", msg=f"បានចម្លងថ្នាក់។ កូដចូលថ្នាក់៖ {code}")

            m = re.fullmatch(r"/item/(\d+)/pin", p)
            if m and T:
                iid = int(m[1])
                it = c.execute("select * from items where id=?", (iid,)).fetchone()
                if it and member(c, u, it["class_id"]):
                    c.execute("update items set pinned=? where id=?", (0 if it["pinned"] else 1, iid))
                    c.commit()
                return self.go(f"/class/{it['class_id']}" if it else "/")

            if p == "/students" and T:
                un, nm, pw = f.get("username", "").strip().lower(), f.get("name", "").strip(), f.get("password", "")
                if not re.fullmatch(r"[a-z0-9_.]{2,30}", un):
                    return self.err(u, "Username មិនត្រឹមត្រូវ។")
                row = c.execute("select * from users where username=?", (un,)).fetchone()
                if row and row["role"] != "student":
                    return self.err(u, "Username នេះមិនមែនសិស្សទេ។")
                if not row:
                    if not nm or len(pw) < 8:
                        return self.err(u, "ត្រូវការឈ្មោះ និងពាក្យសម្ងាត់ >= ៨ តួ។")
                    c.execute("insert into users(name,role,username,pw) values(?,?,?,?)", (nm, "student", un, hp(pw)))
                    sid = c.execute("select id from users where username=?", (un,)).fetchone()[0]
                else:
                    sid = row["id"]
                    if nm:
                        c.execute("update users set name=? where id=?", (nm, sid))
                    if pw:
                        if len(pw) < 8:
                            return self.err(u, "ពាក្យសម្ងាត់ >= ៨ តួ។")
                        c.execute("update users set pw=? where id=?", (hp(pw), sid))
                for k in f:
                    mc = re.fullmatch(r"c(\d+)", k)
                    if mc:
                        c.execute("insert or ignore into enroll values(?,?)", (sid, int(mc[1])))
                c.commit()
                return self.go("/students", msg="បានរក្សាទុកសិស្ស។")

            if p == "/students/bulk" and T:
                lines = [ln.strip() for ln in (f.get("bulk_lines", "") or "").splitlines() if ln.strip()]
                selected_cids = [int(mc[1]) for k in f if (mc := re.fullmatch(r"c(\d+)", k))]
                added = 0
                for ln in lines:
                    parts = [x.strip() for x in ln.split(",")]
                    if len(parts) < 3:
                        continue
                    nm, un, pw = parts[0], parts[1].lower(), parts[2]
                    if not nm or len(pw) < 8 or not re.fullmatch(r"[a-z0-9_.]{2,30}", un):
                        continue
                    ex = c.execute("select id,role from users where username=?", (un,)).fetchone()
                    if ex:
                        if ex["role"] == "student":
                            sid = ex["id"]
                        else:
                            continue
                    else:
                        c.execute("insert into users(name,role,username,pw) values(?,?,?,?)", (nm, "student", un, hp(pw)))
                        sid = c.execute("select id from users where username=?", (un,)).fetchone()[0]
                        added += 1
                    for cid in selected_cids:
                        c.execute("insert or ignore into enroll values(?,?)", (sid, cid))
                c.commit()
                return self.go("/students", msg=f"បានបន្ថែមសិស្សថ្មី {added} នាក់។")

            if p == "/students/unenroll" and T:
                sid, cid = to_int(f.get("student_id")), to_int(f.get("class_id"))
                if sid and cid:
                    c.execute("delete from enroll where student_id=? and class_id=?", (sid, cid))
                    c.commit()
                return self.go("/students", msg="បានដកសិស្សចេញពីថ្នាក់។")

            m = re.fullmatch(r"/students/(\d+)/delete", p)
            if m and T:
                sid = int(m[1])
                for sr in c.execute("select file from subs where student_id=?", (sid,)).fetchall():
                    rm_file(sr["file"])
                c.execute("delete from subs where student_id=?", (sid,))
                c.execute("delete from quiz_attempts where student_id=?", (sid,))
                c.execute("delete from attendance where student_id=?", (sid,))
                c.execute("delete from enroll where student_id=?", (sid,))
                c.execute("delete from sessions where user_id=?", (sid,))
                c.execute("delete from item_views where student_id=?", (sid,))
                c.execute("delete from report_notes where student_id=?", (sid,))
                c.execute("delete from users where id=? and role='student'", (sid,))
                c.commit()
                return self.go("/students", msg="បានលុបសិស្ស។")

            m = re.fullmatch(r"/class/(\d+)/item", p)
            if m and T:
                base_cid = int(m[1])
                kind = (f.get("kind") or "").strip()
                title = (f.get("title") or "").strip()
                if kind not in KINDS or not title:
                    return self.err(u, "សូមជ្រើសប្រភេទ និងចំណងជើង។")
                fn = fname = ""
                if "file" in files and files["file"][0] and files["file"][1]:
                    fname = files["file"][0]
                    fn = save(*files["file"])
                    if not fn:
                        return self.err(u, "ឯកសារមិនត្រឹមត្រូវ ឬធំពេក។")
                resub = 1 if f.get("allow_resubmit") == "1" else 0
                lk = safe_external_url(f.get("link_url", ""))
                opens_v = f.get("opens", "") if valid_dt(f.get("opens", "")) else ""
                due_v = f.get("due", "") if valid_dt(f.get("due", "")) else ""
                dur = max(1, min(300, to_int(f.get("duration_min"), 30)))
                pinned = 1 if f.get("pinned") == "1" else 0
                target_cids = []
                for k in f:
                    mex = re.fullmatch(r"extra_c(\d+)", k)
                    if mex:
                        tc = to_int(mex[1])
                        if tc and member(c, u, tc) and tc not in target_cids:
                            target_cids.append(tc)
                if base_cid not in target_cids:
                    target_cids.insert(0, base_cid)
                for idx, tcid in enumerate(target_cids):
                    use_fn = (fn or "") if idx == 0 else (copy_stored_file(fn) if fn else "")
                    c.execute(
                        "insert into items(class_id,kind,title,info,file,fname,opens,due,max_score,allow_resubmit,submissions_open,link_url,duration_min,pinned) values(?,?,?,?,?,?,?,?,?,?,1,?,?,?)",
                        (
                            tcid, kind, title, f.get("info", "")[:MAX_COMMENT * 4], use_fn,
                            fname if use_fn else "", opens_v, due_v,
                            (f.get("max_score") or "").strip(), resub, lk, dur, pinned,
                        ),
                    )
                log_act(c, u["id"], "បង្ហោះធាតុ", f"{title} ({kind})")
                c.commit()
                return self.go(f"/class/{base_cid}", msg="បានបង្ហោះដោយជោគជ័យ។")

            m = re.fullmatch(r"/item/(\d+)/edit", p)
            if m and T:
                iid = int(m[1])
                cur = c.execute("select * from items where id=?", (iid,)).fetchone()
                if not cur or not member(c, u, cur["class_id"]):
                    return self.err(u, "រកមិនឃើញ។", 404)
                fn, fname = cur["file"], cur["fname"]
                if f.get("remove_file") == "1":
                    rm_file(cur["file"])
                    fn = fname = ""
                if "file" in files and files["file"][0] and files["file"][1]:
                    new_fn = save(*files["file"])
                    if not new_fn:
                        return self.err(u, "ឯកសារមិនត្រឹមត្រូវ។")
                    rm_file(fn)
                    fn, fname = new_fn, files["file"][0]
                resub = 1 if f.get("allow_resubmit") == "1" else 0
                sub_open = 1 if f.get("submissions_open") == "1" else 0
                lk = safe_external_url(f.get("link_url", ""))
                opens_v = f.get("opens", "") if valid_dt(f.get("opens", "")) else ""
                due_v = f.get("due", "") if valid_dt(f.get("due", "")) else ""
                dur = max(1, min(300, to_int(f.get("duration_min"), 30)))
                pinned = 1 if f.get("pinned") == "1" else 0
                c.execute(
                    "update items set kind=?,title=?,info=?,file=?,fname=?,opens=?,due=?,max_score=?,allow_resubmit=?,submissions_open=?,link_url=?,duration_min=?,pinned=? where id=?",
                    (
                        f.get("kind"), f.get("title", "").strip(), f.get("info", "")[:MAX_COMMENT * 4],
                        fn, fname, opens_v, due_v, f.get("max_score", "").strip(),
                        resub, sub_open, lk, dur, pinned, iid,
                    ),
                )
                c.commit()
                return self.go(f"/item/{iid}", msg="បានរក្សាទុក។")

            m = re.fullmatch(r"/item/(\d+)/quiz_q_add", p)
            if m and T:
                iid = int(m[1])
                it = c.execute("select * from items where id=?", (iid,)).fetchone()
                if not it or not member(c, u, it["class_id"]):
                    return self.err(u, "គ្មានសិទ្ធិ។", 403)
                q = f.get("q", "").strip()
                oa, ob, oc, od = [f.get(k, "").strip() for k in ("opt_a", "opt_b", "opt_c", "opt_d")]
                ci = to_int(f.get("correct_idx"), 0)
                pts = max(0.5, to_float(f.get("points"), 1.0))
                if q and oa and ob and oc and od and 0 <= ci <= 3:
                    c.execute(
                        "insert into quiz_questions(item_id,q,opt_a,opt_b,opt_c,opt_d,correct_idx,points) values(?,?,?,?,?,?,?,?)",
                        (iid, q[:1000], oa[:300], ob[:300], oc[:300], od[:300], ci, pts),
                    )
                    tot_pts = c.execute(
                        "select coalesce(sum(points),0) from quiz_questions where item_id=?", (iid,)
                    ).fetchone()[0]
                    c.execute("update items set max_score=? where id=?", (f"{tot_pts:g}", iid))
                    c.commit()
                return self.go(f"/item/{iid}/quiz_edit", msg="បានបន្ថែមសំណួរ។")

            m = re.fullmatch(r"/item/(\d+)/quiz_q_del", p)
            if m and T:
                iid = int(m[1])
                qid = to_int(f.get("qid"))
                it = c.execute("select * from items where id=?", (iid,)).fetchone()
                if it and member(c, u, it["class_id"]) and qid:
                    c.execute("delete from quiz_questions where id=? and item_id=?", (qid, iid))
                    tot_pts = c.execute(
                        "select coalesce(sum(points),0) from quiz_questions where item_id=?", (iid,)
                    ).fetchone()[0]
                    c.execute("update items set max_score=? where id=?", (f"{tot_pts:g}", iid))
                    c.commit()
                return self.go(f"/item/{iid}/quiz_edit", msg="បានលុបសំណួរ។")

            m = re.fullmatch(r"/item/(\d+)/quiz_submit", p)
            if m and not T:
                iid = int(m[1])
                it = c.execute("select * from items where id=?", (iid,)).fetchone()
                if not it or it["kind"] != "quiz" or not member(c, u, it["class_id"]):
                    return self.err(u, "រកមិនឃើញ។", 404)
                if not it["submissions_open"] or (it["due"] and now() > it["due"]):
                    return self.err(u, "ការប្រឡងត្រូវបានបិទ។")
                att = c.execute(
                    "select * from quiz_attempts where item_id=? and student_id=?", (iid, u["id"])
                ).fetchone()
                if att and att["submitted_at"]:
                    return self.go(f"/item/{iid}", msg="អ្នកបានបញ្ជូនរួចហើយ។")
                if not att:
                    c.execute(
                        "insert into quiz_attempts(item_id,student_id,answers_json,score,max_score,started_at,submitted_at) values(?,?,?,?,?,?,?)",
                        (iid, u["id"], "", 0, 0, now(), ""),
                    )
                qs_list = c.execute(
                    "select * from quiz_questions where item_id=? order by id", (iid,)
                ).fetchall()
                answers = {}
                sc = 0.0
                mx = 0.0
                for q in qs_list:
                    pts = to_float(q["points"], 1.0)
                    mx += pts
                    chosen = to_int(f.get(f'q_{q["id"]}'), -1)
                    answers[str(q["id"])] = chosen
                    if chosen == q["correct_idx"]:
                        sc += pts
                t_now = now()
                c.execute(
                    "update quiz_attempts set answers_json=?,score=?,max_score=?,submitted_at=? where item_id=? and student_id=?",
                    (json.dumps(answers), sc, mx, t_now, iid, u["id"]),
                )
                c.execute(
                    "insert or replace into subs(item_id,student_id,file,fname,at,late,score,feedback) values(?,?,?,?,?,?,?,?)",
                    (iid, u["id"], "", "Quiz", t_now, 0, f"{sc:g}", f"Auto-graded: {sc:g}/{mx:g}"),
                )
                log_act(c, u["id"], "ប្រឡង Quiz", f"item={iid} score={sc:g}/{mx:g}")
                c.commit()
                return self.go(f"/item/{iid}", msg=f"បានបញ្ជូនចម្លើយ! ពិន្ទុ៖ {sc:g} / {mx:g}")

            m = re.fullmatch(r"/item/(\d+)/copy", p)
            if m and T:
                iid = int(m[1])
                cur = c.execute("select * from items where id=?", (iid,)).fetchone()
                tcid = to_int(f.get("target_cid"))
                if not cur or not tcid or not member(c, u, tcid):
                    return self.err(u, "ថ្នាក់គោលដៅមិនត្រឹមត្រូវ។")
                copied_fn = copy_stored_file(cur["file"])
                c.execute(
                    "insert into items(class_id,kind,title,info,file,fname,opens,due,max_score,allow_resubmit,submissions_open,link_url,duration_min,pinned) values(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        tcid, cur["kind"], cur["title"], cur["info"], copied_fn,
                        cur["fname"] if copied_fn else "", cur["opens"], cur["due"],
                        cur["max_score"], cur["allow_resubmit"], cur["submissions_open"],
                        cur["link_url"], cur["duration_min"], 0,
                    ),
                )
                if cur["kind"] == "quiz":
                    new_iid = c.execute("select last_insert_rowid() as id").fetchone()["id"]
                    for q in c.execute(
                        "select * from quiz_questions where item_id=?", (iid,)
                    ).fetchall():
                        c.execute(
                            "insert into quiz_questions(item_id,q,opt_a,opt_b,opt_c,opt_d,correct_idx,points) values(?,?,?,?,?,?,?,?)",
                            (
                                new_iid, q["q"], q["opt_a"], q["opt_b"], q["opt_c"],
                                q["opt_d"], q["correct_idx"], q["points"],
                            ),
                        )
                c.commit()
                return self.go(f"/class/{tcid}", msg="បានចម្លង។")

            m = re.fullmatch(r"/item/(\d+)/toggle_open", p)
            if m and T:
                iid = int(m[1])
                cur = c.execute("select * from items where id=?", (iid,)).fetchone()
                if cur and member(c, u, cur["class_id"]):
                    nxt = 0 if cur["submissions_open"] else 1
                    c.execute("update items set submissions_open=? where id=?", (nxt, iid))
                    c.commit()
                return self.go(f"/item/{iid}", msg="បានប្តូរស្ថានភាព។")

            m = re.fullmatch(r"/item/(\d+)/delete", p)
            if m and T:
                iid = int(m[1])
                cur = delete_item_data(c, iid)
                if cur:
                    c.commit()
                    return self.go(f"/class/{cur['class_id']}", msg="បានលុបធាតុ។")
                return self.err(u, "រកមិនឃើញ។", 404)

            m = re.fullmatch(r"/item/(\d+)/batch_grade", p)
            if m and T:
                iid = int(m[1])
                def_sc = (f.get("default_score", "") or "").strip()
                def_fb = (f.get("default_feedback", "") or "").strip()
                if def_sc or def_fb:
                    for s in c.execute(
                        "select id,score,feedback from subs where item_id=?", (iid,)
                    ).fetchall():
                        if not (s["score"] or "").strip():
                            new_fb = (s["feedback"] or "").strip() or def_fb
                            c.execute(
                                "update subs set score=?,feedback=? where id=?",
                                (def_sc or s["score"], new_fb, s["id"]),
                            )
                    c.commit()
                return self.go(f"/item/{iid}", msg="បានបំពេញពិន្ទុជាក្រុម។")

            m = re.fullmatch(r"/item/(\d+)/mark_read", p)
            if m and not T:
                iid = int(m[1])
                i = c.execute("select * from items where id=?", (iid,)).fetchone()
                if i and member(c, u, i["class_id"]):
                    c.execute(
                        "insert or replace into item_views(item_id,student_id,viewed_at) values(?,?,?)",
                        (iid, u["id"], now()),
                    )
                    c.commit()
                return self.go(f"/item/{iid}", msg="បានសម្គាល់ថាបានអាន។")

            m = re.fullmatch(r"/item/(\d+)/comment", p)
            if m:
                iid = int(m[1])
                i = c.execute("select * from items where id=?", (iid,)).fetchone()
                if not i or not member(c, u, i["class_id"]):
                    return self.err(u, "រកមិនឃើញ។", 404)
                txt = (f.get("body", "") or "").strip()
                if txt and len(txt) <= MAX_COMMENT:
                    c.execute(
                        "insert into comments(item_id,user_id,body,at) values(?,?,?,?)",
                        (iid, u["id"], txt, now()),
                    )
                    c.commit()
                return self.go(f"/item/{iid}", msg="បានផ្ញើមតិយោបល់។")

            m = re.fullmatch(r"/item/(\d+)/submit", p)
            if m and not T:
                i = c.execute("select * from items where id=?", (int(m[1]),)).fetchone()
                if not i or i["kind"] in ("lesson", "quiz") or not member(c, u, i["class_id"]):
                    return self.err(u, "រកមិនឃើញ។", 404)
                if not i["submissions_open"]:
                    return self.err(u, "បានបិទការទទួល។")
                t = now()
                if i["opens"] and t < i["opens"]:
                    return self.err(u, "មិនទាន់ដល់ម៉ោងបើក។")
                if i["kind"] == "exam" and i["due"] and t > i["due"]:
                    return self.err(u, "ប្រឡងបានបិទ។")
                if "file" not in files:
                    return self.err(u, "សូមជ្រើសរើសឯកសារ។")
                old = c.execute(
                    "select * from subs where item_id=? and student_id=?", (i["id"], u["id"])
                ).fetchone()
                if old and (
                    i["kind"] == "exam" or ((old["score"] or old["feedback"]) and not i["allow_resubmit"])
                ):
                    return self.err(u, "មិនអាចកែប្រែបានទេ។")
                fn = save(*files["file"])
                if not fn:
                    return self.err(u, "ឯកសារមិនត្រឹមត្រូវ ឬធំពេក។")
                late = 1 if (i["due"] and t > i["due"]) else 0
                if old:
                    rm_file(old["file"])
                    c.execute(
                        "update subs set file=?,fname=?,at=?,late=? where id=?",
                        (fn, files["file"][0], t, late, old["id"]),
                    )
                else:
                    c.execute(
                        "insert into subs(item_id,student_id,file,fname,at,late) values(?,?,?,?,?,?)",
                        (i["id"], u["id"], fn, files["file"][0], t, late),
                    )
                c.commit()
                return self.go(f"/item/{i['id']}", msg="បានផ្ញើឯកសារដោយជោគជ័យ។")

            m = re.fullmatch(r"/grade/(\d+)", p)
            if m and T:
                s = c.execute(
                    "select s.item_id,i.max_score,i.class_id from subs s join items i on i.id=s.item_id where s.id=?",
                    (int(m[1]),),
                ).fetchone()
                if not s or not member(c, u, s["class_id"]):
                    return self.err(u, "រកមិនឃើញ។", 404)
                val = clean_score(f.get("score"), s["max_score"])
                fb = f.get("feedback", "").strip()[:MAX_COMMENT]
                if val is None:
                    return self.go(f"/item/{s['item_id']}", msg="ពិន្ទុមិនត្រឹមត្រូវ។")
                c.execute(
                    "update subs set score=?,feedback=? where id=?",
                    (val, fb, int(m[1])),
                )
                c.commit()
                return self.go(f"/item/{s['item_id']}", msg="បានរក្សាទុកពិន្ទុ។")

            self.err(u, "មិនត្រូវបានអនុញ្ញាតទេ។", 403)
        finally:
            c.close()


if __name__ == "__main__":
    init()
    port = to_int(os.environ.get("PORT")) or to_int(sys.argv[1] if len(sys.argv) > 1 else None, 8000)
    print(f"Portal running. Open http://localhost:{port}  (stop with Ctrl+C)", flush=True)
    ThreadingHTTPServer(("0.0.0.0", port), H).serve_forever()
