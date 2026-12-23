#!/usr/bin/env python3
"""Student portal — Class-focused edition.
Run: python3 app.py [port]   (Python 3.9+; Windows: pip install tzdata)"""
import os, re, sys, math, csv, io, json, time, random, shutil, tempfile, unicodedata, hmac, uuid, html, sqlite3, secrets, hashlib, zipfile
from datetime import datetime, timezone, timedelta
from zoneinfo import ZoneInfo
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from http.cookies import SimpleCookie
from email.parser import BytesParser
from email import policy
from urllib.parse import parse_qs, urlparse, quote

# ============== Constants ==============
HERE = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = (os.environ.get("PORTAL_DATA") or "").strip() or HERE
os.makedirs(DATA_DIR, exist_ok=True)
DB = os.path.join(DATA_DIR, "portal.db")
UP = os.path.join(DATA_DIR, "uploads")
MAX_MB = 25
MAX_COMMENT = 4000
ALLOWED = {"pdf", "doc", "docx", "ppt", "pptx", "xls", "xlsx", "jpg", "jpeg", "png", "txt", "mp4"}
KINDS = {"lesson": "មេរៀន", "homework": "កិច្ចការផ្ទះ",
         "exam": "ប្រឡង (Upload)", "quiz": "ប្រឡងអនឡាញ (Quiz)",
         "present": "បទបង្ហាញជាក្រុម"}
INLINE_EXTS = {"pdf", "jpg", "jpeg", "png", "txt", "mp4"}
MIME_TYPES = {"pdf": "application/pdf", "jpg": "image/jpeg", "jpeg": "image/jpeg",
              "png": "image/png", "txt": "text/plain; charset=utf-8", "mp4": "video/mp4"}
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


def _unlist(v):
    if isinstance(v, list):
        return v[0] if v else ""
    return v if v is not None else ""


def multi(v):
    if v is None:
        return []
    if isinstance(v, list):
        return v
    return [v]


def to_int(val, default=None):
    try:
        s = str(_unlist(val)).strip()
        if not s:
            return default
        return int(s)
    except (ValueError, TypeError):
        return default


def to_float(val, default=0.0):
    try:
        s = str(_unlist(val)).strip()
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
    s = _unlist(s)
    return bool(re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}", s))


def valid_date(s):
    s = _unlist(s)
    return bool(re.fullmatch(r"\d{4}-\d{2}-\d{2}", s))


def valid_time(s):
    s = _unlist(s)
    return bool(re.fullmatch(r"\d{2}:\d{2}", s))


def parse_dt(s):
    s = _unlist(s)
    try:
        return datetime.strptime(s, "%Y-%m-%dT%H:%M").replace(tzinfo=TZ)
    except Exception:
        return None


def safe_external_url(u):
    s = (_unlist(u) or "").strip()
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
        return hmac.compare_digest(hp(p, parts[1], iters), h)
    if len(parts) == 2:
        return hmac.compare_digest(
            parts[0] + "$" + hashlib.pbkdf2_hmac("sha256", p.encode(), parts[0].encode(), 100000).hex(), h)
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
create table if not exists items(id integer primary key,class_id int,kind text,title text,info text,file text,fname text,opens text,due text,max_score text,allow_resubmit int default 0,submissions_open int default 1,link_url text default '',duration_min int default 30,pinned int default 0,is_group int default 0);
create table if not exists subs(id integer primary key,item_id int,student_id int,group_id int default 0,file text,fname text,at text,late int,score text,feedback text,unique(item_id,student_id));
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
create table if not exists item_groups(id integer primary key,item_id int,name text,created_at text default '',unique(item_id,name));
create table if not exists item_group_members(group_id int,student_id int,primary key(group_id,student_id));
""")
    for col, defn in [("allow_resubmit", "int default 0"), ("submissions_open", "int default 1"),
                      ("link_url", "text default ''"), ("duration_min", "int default 30"),
                      ("pinned", "int default 0"), ("is_group", "int default 0")]:
        ensure_col(c, "items", col, defn)
    ensure_col(c, "subs", "group_id", "int default 0")
    ensure_col(c, "items", "shuffle", "int default 0")
    ensure_col(c, "items", "rubric", "text default ''")
    ensure_col(c, "classes", "w_present", "real default 0")
    c.execute("create table if not exists present_scores(item_id int,student_id int,total text,"
              "detail text,feedback text,absent int default 0,primary key(item_id,student_id))")
    ensure_col(c, "quiz_questions", "qtype", "text default 'mc'")
    ensure_col(c, "quiz_attempts", "late", "int default 0")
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


def max_upload_mb():
    c = db()
    mb = to_int(get_setting(c, "max_mb", str(MAX_MB)), MAX_MB)
    c.close()
    return mb


def save(fn, data):
    ext = file_ext(fn)
    if ext not in ALLOWED or len(data) > max_upload_mb() * 1024 * 1024:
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
    c.execute("delete from present_scores where item_id=?", (iid,))
    c.execute("delete from item_group_members where group_id in "
              "(select id from item_groups where item_id=?)", (iid,))
    c.execute("delete from item_groups where item_id=?", (iid,))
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
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.65 "Khmer OS Battambang","Battambang","Noto Sans Khmer","Leelawadee UI",Arial,sans-serif}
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
.gb-group{background:rgba(127,127,127,.08);color:var(--mu)}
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
.stat-card{border-top:3px solid var(--a);border-radius:12px;box-shadow:0 1px 3px rgba(0,0,0,.05)}
.grid{grid-template-columns:repeat(auto-fill,minmax(320px,1fr))}
.card{border-radius:14px;box-shadow:0 2px 8px rgba(0,0,0,.05);transition:box-shadow .15s,border-color .15s}
.card:hover{border-color:var(--a);box-shadow:0 6px 18px rgba(0,0,0,.09)}
.card b{font-size:1.2rem}
.row > a,.card .row a,td a[href$="/edit"],td a[href$="/groups"],td a[href$="/present"],td a[href$="/quiz_edit"]{display:inline-flex;align-items:center;gap:4px;padding:5px 9px;border:1px solid var(--ln);border-radius:8px;background:var(--bg);text-decoration:none;font-size:.86rem;white-space:nowrap}
.row > a:hover,td a[href$="/edit"]:hover,td a[href$="/groups"]:hover,td a[href$="/present"]:hover{border-color:var(--a)}
.card .row{gap:6px}.card .row form{margin-left:auto}
td,th{vertical-align:middle}
tbody tr:hover{background:rgba(31,111,178,.05)}
input,select,textarea{border-radius:8px}
input:focus,select:focus,textarea:focus{border-color:var(--a);background:var(--s);outline:2px solid rgba(31,111,178,.25)}
input[type=file]{display:block;width:100%;border-style:dashed;padding:10px}
input::file-selector-button{font:inherit;border:1px solid var(--ln);border-radius:6px;background:var(--s);color:var(--a);padding:4px 12px;margin-right:10px;cursor:pointer}
button{border-radius:8px}
.tabs{border-bottom:0;gap:6px;flex-wrap:wrap;background:var(--s);border:1px solid var(--ln);border-radius:12px;padding:6px}
.tab{border:0;border-radius:8px}
.tab.active{background:var(--a);color:#fff!important}
a.secondary,a.sm{display:inline-flex;align-items:center;padding:5px 12px;border:1px solid var(--ln);border-radius:8px;background:var(--bg);text-decoration:none;font-size:.84rem;white-space:nowrap}
a.secondary:hover,a.sm:hover{border-color:var(--a)}
a > button{margin-top:0}
.card .row a{background:var(--a);color:#fff;border-color:var(--a);padding:5px 10px;font-size:.84rem}
.card .row a:hover{opacity:.9}
.sf{display:inline-block;vertical-align:bottom;margin:0 16px 8px 0}
@media(max-width:640px){header{position:static;padding:10px 14px}.nav-links{flex-wrap:nowrap;overflow-x:auto;width:100%}.nav-links>*{flex:none;white-space:nowrap}.tbl td .row{flex-wrap:nowrap}.grid{grid-template-columns:1fr}.tabs{flex-wrap:nowrap;overflow-x:auto}td,th{padding:8px}}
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
      el.style.maxHeight = heights[sz] || '560px'; el.style.width = 'auto';
    } else {
      el.style.height = heights[sz] || '560px'; el.style.maxHeight = heights[sz] || '560px';
    }
  };
  window.toggleFullscreen = function(){
    const el = document.getElementById('pv-frame') || document.getElementById('pv-img') || document.getElementById('pv-vid');
    if (!el) return;
    const target = el.requestFullscreen ? el : document.getElementById('pv-wrap');
    if (document.fullscreenElement) { document.exitFullscreen().catch(()=>{}); }
    else if (target && target.requestFullscreen) { target.requestFullscreen().catch(()=>{}); }
  };
  window.setAllAttendance = function(val){
    document.querySelectorAll('select[name^="st_"]').forEach(s => { s.value = val; });
  };
  window.addEventListener('pageshow', function(){
    document.querySelectorAll('button[data-locked]').forEach(b => { b.disabled = false; delete b.dataset.locked; });
  });
  document.addEventListener('submit', function(ev){
    const form = ev.target;
    if (!form || ev.defaultPrevented || form.dataset.noLock === '1') return;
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
        c = db(); close_c = True
    school_name = get_setting(c, "school_name", "ប្រព័ន្ធគ្រប់គ្រងថ្នាក់រៀន")
    if close_c:
        c.close()
    if u:
        if is_staff(u):
            t_link = '<a href="/teachers">គ្រូបង្រៀន</a>' if is_admin(u) else ''
            s_link = '<a href="/settings">ការកំណត់</a>' if is_admin(u) else ''
            b_link = '<a href="/backup">បម្រុងទុក</a>' if is_admin(u) else ''
            extra_nav = f'<a href="/students">សិស្ស</a>{t_link}<a href="/announcements">ជូនដំណឹង</a>{b_link}<a href="/logs">កំណត់ហេតុ</a>{s_link}'
        else:
            extra_nav = '<a href="/todo">កិច្ចការត្រូវធ្វើ</a><a href="/announcements">ជូនដំណឹង</a><a href="/join">ចូលថ្នាក់ដោយកូដ</a>'
        who = ('<div class="nav-links">'
               f'<span class="nav-user">{E(u["name"])}</span>'
               '<span class="nav-divider"></span>'
               f'{extra_nav}'
               '<a href="/password">ប្តូរពាក្យសម្ងាត់</a>'
               '<button type="button" class="nav-theme" onclick="toggleTheme()">ពន្លឺ / ងងឹត</button>'
               f'<form method="post" action="/logout" class="nav-form">{csrf_field(u)}<button type="submit">ចាកចេញ</button></form>'
               '</div>')
    else:
        who = '<div class="nav-links"><button type="button" class="nav-theme" onclick="toggleTheme()">ពន្លឺ / ងងឹត</button></div>'
    bn = notice_banner(qs or {})
    top_btn = '<button type="button" class="secondary top-btn" onclick="window.scrollTo({top:0,behavior:\'smooth\'})">&uarr; ទៅលើ</button>' if u else ""
    return (f'<!doctype html><html lang="km"><head><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width,initial-scale=1"><title>{E(title)} - {E(school_name)}</title>'
            f'<link rel="stylesheet" href="/static/app.css?v={asset_version(CSS)}">{THEME_BOOTSTRAP}</head><body>'
            f'<header><a class="brand" href="/">{E(school_name)}</a>{who}</header>'
            f'<main>{bn}{body}</main>{top_btn}'
            f'<script src="/static/app.js?v={asset_version(UI_JS)}"></script></body></html>')


def login_page(msg=""):
    m = f'<p class="bad">{E(msg)}</p>' if msg else ""
    return page("ចូលប្រើប្រាស់",
                f'<h1>ចូលប្រើប្រាស់</h1>{m}<form class="box" method="post" action="/login" style="max-width:380px">'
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
        if cl["teacher_id"] == u["id"]:
            return True
        return bool(c.execute("select 1 from class_teachers where class_id=? and teacher_id=?",
                              (cid, u["id"])).fetchone())
    return bool(c.execute("select 1 from enroll where student_id=? and class_id=?",
                          (u["id"], cid)).fetchone())


def can_manage_class(c, u, cid):
    return is_staff(u) and member(c, u, cid)


def fmt_score(score, max_score):
    sc = (_unlist(score) or "").strip()
    mx = (_unlist(max_score) or "").strip()
    if sc and mx:
        return f"{E(sc)} / {E(mx)}"
    if sc:
        return E(sc)
    return ""


def clean_score(val, mx=""):
    v = (_unlist(val) or "").strip()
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


# ---------- Group helpers ----------
def get_student_group(c, item_id, student_id):
    return c.execute(
        "select ig.* from item_groups ig "
        "join item_group_members igm on igm.group_id=ig.id "
        "where ig.item_id=? and igm.student_id=?",
        (item_id, student_id)).fetchone()


def get_group_members(c, group_id):
    return c.execute(
        "select u.id, u.name from users u "
        "join item_group_members igm on igm.student_id=u.id "
        "where igm.group_id=? order by u.name",
        (group_id,)).fetchall()


def get_group_sub(c, item_id, group_id):
    if not group_id:
        return None
    return c.execute("select * from subs where item_id=? and group_id=?",
                     (item_id, group_id)).fetchone()


def item_groups_list(c, item_id):
    groups = c.execute("select * from item_groups where item_id=? order by id",
                       (item_id,)).fetchall()
    return [(g, get_group_members(c, g["id"])) for g in groups]


def class_tabs(cid, active, T):
    tabs = [("all", f"/class/{cid}", "ទាំងអស់")]
    for k, lbl in [("lesson", "មេរៀន"), ("homework", "កិច្ចការផ្ទះ"),
                   ("exam", "ប្រឡង"), ("quiz", "Quiz"), ("present", "បទបង្ហាញ")]:
        tabs.append((k, f"/class/{cid}?tab={k}", lbl))
    if T:
        tabs += [("gradebook", f"/class/{cid}/gradebook", "📊 ពិន្ទុ"),
                 ("attendance", f"/class/{cid}/attendance", "✅ វត្តមាន"),
                 ("calendar", f"/class/{cid}/calendar", "📅 ប្រតិទិន"),
                 ("discussion", f"/class/{cid}/discussion", "💬 ពិភាក្សា"),
                 ("students", f"/class/{cid}/students", "👥 សិស្ស"),
                 ("analytics", f"/class/{cid}/analytics", "📈 វិភាគ"),
                 ("reports", f"/class/{cid}/report", "📄 ព្រឹត្តិបត្រ"),
                 ("settings", f"/class/{cid}/settings", "⚙️ កំណត់")]
    else:
        tabs += [("attendance", f"/class/{cid}/attendance", "✅ វត្តមាន"),
                 ("calendar", f"/class/{cid}/calendar", "📅 ប្រតិទិន"),
                 ("discussion", f"/class/{cid}/discussion", "💬 ពិភាក្សា")]
    return ('<div class="tabs">' + "".join(
        f'<a class="tab{" active" if k == active else ""}" href="{url}">{lbl}</a>'
        for k, url, lbl in tabs) + '</div>')


def class_grades(c, cid):
    cl = c.execute("select * from classes where id=?", (cid,)).fetchone()
    items = c.execute(
        "select * from items where class_id=? and kind in ('homework','exam','quiz','present') order by id asc",
        (cid,)).fetchall()
    students = c.execute(
        "select u.id,u.name from users u join enroll e on e.student_id=u.id "
        "where e.class_id=? order by u.name", (cid,)).fetchall()

    subs = {}
    for s in c.execute(
        "select s.student_id,s.item_id,s.score from subs s join items i on i.id=s.item_id "
        "where i.class_id=? and i.kind in ('homework','exam','quiz') "
        "and (s.group_id is null or s.group_id=0)", (cid,)).fetchall():
        subs[(s["student_id"], s["item_id"])] = (s["score"] or "").strip()

    group_member_map = {}
    for row in c.execute(
        "select igm.student_id, ig.item_id, igm.group_id "
        "from item_group_members igm join item_groups ig on ig.id=igm.group_id "
        "join items i on i.id=ig.item_id where i.class_id=?", (cid,)).fetchall():
        group_member_map[(row["item_id"], row["student_id"])] = row["group_id"]

    group_subs = {}
    for s in c.execute(
        "select s.item_id, s.group_id, s.score from subs s join items i on i.id=s.item_id "
        "where i.class_id=? and s.group_id > 0", (cid,)).fetchall():
        group_subs[(s["item_id"], s["group_id"])] = (s["score"] or "").strip()

    present = {(r["student_id"], r["item_id"]): r["total"] for r in c.execute(
        "select p.* from present_scores p join items i on i.id=p.item_id where i.class_id=?", (cid,))}

    w_pr = to_float(cl["w_present"], 0)
    w_hw = to_float(cl["w_homework"], 0)
    w_qz = to_float(cl["w_quiz"], 0)
    w_ex = to_float(cl["w_exam"], 0)
    use_w = (w_hw + w_qz + w_ex + w_pr) > 0
    weights = {"homework": w_hw, "quiz": w_qz, "exam": w_ex, "present": w_pr}
    pass_pct = to_float(cl["pass_pct"], 50)
    out = []
    for st in students:
        by_kind = {"homework": [], "quiz": [], "exam": [], "present": []}
        sc_map = {}
        for it in items:
            if it["kind"] == "present":
                sc = present.get((st["id"], it["id"]), "")
            elif it["is_group"]:
                gid = group_member_map.get((it["id"], st["id"]))
                sc = group_subs.get((it["id"], gid), "") if gid else ""
            else:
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


# ============== HTTP Handler ==============
QUIZ_GRACE_SEC = 60  # allowance for slow networks
MAX_RESTORE_MB = 500
QUIZ_CSV_HEAD = ["type", "question", "a", "b", "c", "d", "correct", "points"]


def norm_answer(v):
    s = unicodedata.normalize("NFC", str(v or "")).replace("\u200b", "")
    return " ".join(s.split()).casefold()


def quiz_seconds_left(it, att):
    started = parse_dt(att["started_at"])
    if not started:
        return it["duration_min"] * 60
    return int(it["duration_min"] * 60 - (datetime.now(TZ) - started).total_seconds())


def parse_question(qtype, q, a, b, cc, d, correct, points):
    """Return (row, error). row = (qtype,q,a,b,c,d,correct_idx,points)."""
    qtype = (qtype or "mc").strip().lower()
    q, a, b, cc, d = [(x or "").strip() for x in (q, a, b, cc, d)]
    correct = (correct or "").strip()
    pts = to_float(points, None) if str(points or "").strip() else 1.0
    if not q:
        return None, "ខ្វះសំណួរ"
    if pts is None or pts <= 0:
        return None, "ពិន្ទុមិនត្រឹមត្រូវ"
    if qtype == "tf":
        key = correct.lower()
        if key in ("true", "t", "ត្រូវ", "a", "0"):
            ci = 0
        elif key in ("false", "f", "ខុស", "b", "1"):
            ci = 1
        else:
            return None, "ចម្លើយត្រូវតែជា true ឬ false"
        return ("tf", q, "ត្រូវ", "ខុស", "", "", ci, pts), None
    if qtype == "short":
        answers = "|".join(x.strip() for x in correct.split("|") if x.strip())
        if not answers:
            return None, "ខ្វះចម្លើយត្រឹមត្រូវ"
        return ("short", q, answers, "", "", "", 0, pts), None
    if qtype != "mc":
        return None, "ប្រភេទត្រូវតែជា mc, tf ឬ short"
    if not a or not b:
        return None, "ត្រូវមានជម្រើស A និង B"
    key = correct.upper()
    idx = {"A": 0, "B": 1, "C": 2, "D": 3, "0": 0, "1": 1, "2": 2, "3": 3}.get(key)
    if idx is None or not (a, b, cc, d)[idx]:
        return None, "ចម្លើយត្រូវតែជា A-D ហើយជម្រើសនោះមិនទទេ"
    return ("mc", q, a, b, cc, d, idx, pts), None


def insert_question(c, iid, row):
    c.execute("insert into quiz_questions(item_id,qtype,q,opt_a,opt_b,opt_c,opt_d,correct_idx,points) "
              "values(?,?,?,?,?,?,?,?,?)", (iid,) + row)


def snapshot_db(dest):
    """Consistent copy of the live database, including data still in the WAL file."""
    src, out = sqlite3.connect(DB), sqlite3.connect(dest)
    try:
        src.backup(out)
    finally:
        src.close(); out.close()


def write_backup_zip(target):
    with tempfile.TemporaryDirectory() as td:
        snap = os.path.join(td, "portal.db")
        snapshot_db(snap)
        with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.write(snap, "portal.db")
            for fn in os.listdir(UP):
                p = os.path.join(UP, fn)
                if os.path.isfile(p):
                    zf.write(p, f"uploads/{fn}")


def restore_backup(data):
    """Validate a backup ZIP, save a safety copy, then restore. Raises ValueError."""
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise ValueError("ឯកសារមិនមែនជា ZIP")
    with zf, tempfile.TemporaryDirectory() as td:
        if sum(i.file_size for i in zf.infolist()) > 4 * MAX_RESTORE_MB * 1024 * 1024:
            raise ValueError("ទិន្នន័យក្នុង ZIP ធំពេក")
        if "portal.db" not in zf.namelist() or zf.testzip() is not None:
            raise ValueError("Backup ខូច ឬគ្មាន portal.db")
        new_db = os.path.join(td, "portal.db")
        with zf.open("portal.db") as r, open(new_db, "wb") as w:
            shutil.copyfileobj(r, w)
        try:
            src = sqlite3.connect(new_db)
            try:
                ok = src.execute("pragma integrity_check").fetchone()[0] == "ok"
                ok = ok and src.execute("select 1 from users where role='admin'").fetchone()
                for t in ("classes", "items", "subs", "enroll", "settings", "sessions"):
                    src.execute(f"select 1 from {t} limit 1")
            finally:
                src.close()
        except sqlite3.Error:
            ok = False
        if not ok:
            raise ValueError("Database ក្នុង Backup មិនត្រឹមត្រូវ")
        stamp = datetime.now(TZ).strftime("%Y%m%d_%H%M%S")
        write_backup_zip(os.path.join(DATA_DIR, f"pre_restore_{stamp}.zip"))
        for name in zf.namelist():
            m = re.fullmatch(r"uploads/([A-Za-z0-9_-]+\.[A-Za-z0-9]+)", name)
            if m:
                with zf.open(name) as r, open(os.path.join(UP, m[1]), "wb") as w:
                    shutil.copyfileobj(r, w)
        src, live = sqlite3.connect(new_db), sqlite3.connect(DB)
        try:
            src.backup(live)
        finally:
            src.close(); live.close()
    init()
    c = db()
    c.execute("delete from sessions")
    c.commit(); c.close()


# name | max points | g (same for the whole group) or i (each member)
DEFAULT_RUBRIC = """ខ្លឹមសារ និងការស្រាវជ្រាវ|30|g
ស្លាយ និងការរៀបចំ|20|g
ការបកស្រាយ និងទំនុកចិត្ត|20|i
ការឆ្លើយសំណួរ|20|i
ការគ្រប់គ្រងពេលវេលា (១០-១៥ នាទី)|10|g"""


def parse_rubric(text):
    rows = []
    for line in str(text or "").splitlines():
        if not line.strip():
            continue
        parts = [x.strip() for x in line.split("|")]
        mx = to_float(parts[1], 0) if len(parts) == 3 else 0
        if len(parts) != 3 or not parts[0] or mx <= 0 or parts[2].lower() not in ("g", "i"):
            return None
        rows.append((parts[0], mx, parts[2].lower()))
    return rows or None


def get_rubric(it):
    return parse_rubric(it["rubric"]) or parse_rubric(DEFAULT_RUBRIC)


def sync_present(c):
    for it in c.execute("select * from items where kind='present'").fetchall():
        c.execute("update items set is_group=1,max_score=? where id=?",
                  (f"{sum(r[1] for r in get_rubric(it)):g}", it["id"]))


def present_result_html(c, it, sid):
    rows = get_rubric(it)
    r = c.execute("select * from present_scores where item_id=? and student_id=?",
                  (it["id"], sid)).fetchone()
    detail = json.loads(r["detail"]) if r else []
    trs = "".join(
        f'<tr><td>{E(n)}</td><td>{"ក្រុម" if k == "g" else "បុគ្គល"}</td>'
        f'<td>{E(detail[i]) if detail else "-"} / {mx:g}</td></tr>' for i, (n, mx, k) in enumerate(rows))
    result = ""
    if r:
        note = " (អវត្តមាន)" if r["absent"] else ""
        result = f'<p><b>ពិន្ទុសរុប៖ {E(r["total"])} / {E(it["max_score"])}{note}</b></p><p>{E(r["feedback"])}</p>'
    return (f'<h2>លក្ខខណ្ឌដាក់ពិន្ទុ</h2><div class="tbl"><table><thead><tr><th>លក្ខខណ្ឌ</th>'
            f'<th>ប្រភេទ</th><th>ពិន្ទុ</th></tr></thead><tbody>{trs}</tbody></table></div>{result}')


def asset_version(text):
    # changes whenever the file changes, so browsers never keep an old copy
    return hashlib.sha256(text.encode()).hexdigest()[:10]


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
        r = c.execute(
            "select u.*,s.csrf,s.last_used from sessions s join users u on u.id=s.user_id where s.tok=?",
            (th,)).fetchone()
        if not r:
            c.close(); return None
        days = to_int(get_setting(c, "session_days", "30"), 30)
        cutoff = (datetime.now(TZ) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M")
        if r["last_used"] and r["last_used"] < cutoff:
            c.execute("delete from sessions where tok=?", (th,))
            c.commit(); c.close()
            return None
        cur_hour = now()[:13]
        if (r["last_used"] or "")[:13] != cur_hour:
            c.execute("update sessions set last_used=? where tok=?", (now(), th))
            c.commit()
        if not r["csrf"]:
            new_csrf = secrets.token_urlsafe(16)
            c.execute("update sessions set csrf=? where tok=?", (new_csrf, th))
            c.commit()
            r = c.execute(
                "select u.*,s.csrf from sessions s join users u on u.id=s.user_id where s.tok=?",
                (th,)).fetchone()
        c.close()
        d = dict(r)
        d["_tok"] = th
        d["_csrf"] = r["csrf"] or ""
        return d

    def valid_csrf(self, u, f):
        sent = _unlist(f.get("_csrf", ""))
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
                "default-src 'self'; script-src 'self' 'unsafe-inline'; "
                "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                "media-src 'self'; frame-src 'self' https://www.youtube.com; "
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
        self.send(code, page("មានបញ្ហា",
                             f'<h1>មិនអាចដំណើរការបានទេ</h1><p>{E(msg)}</p>'
                             '<p><a href="javascript:history.back()">ត្រឡប់ក្រោយ</a></p>', u))

    def form(self, max_mb=None):
        n = to_int(self.headers.get("Content-Length", 0), 0)
        if n > (max_mb or max_upload_mb()) * 1024 * 1024 + 200000:
            self.close_connection = True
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
                    val = data.decode("utf-8", "replace")
                    if name in f:
                        if isinstance(f[name], list):
                            f[name].append(val)
                        else:
                            f[name] = [f[name], val]
                    else:
                        f[name] = val
        else:
            parsed = parse_qs(raw.decode("utf-8", "replace"), keep_blank_values=True)
            for k, vs in parsed.items():
                f[k] = vs[0] if len(vs) == 1 else vs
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

    # ==================== GET ====================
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
        m = re.fullmatch(r"/students/(\d+)/edit", p)
        if m and is_staff(u):
            return self.student_edit_page(u, int(m[1]), qs)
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
        if p == "/quiz_template.csv" and is_staff(u):
            text = ("\ufeff" + ",".join(QUIZ_CSV_HEAD) + "\r\n"
                    "mc,2 + 2 = ?,3,4,5,,B,1\r\n"
                    "tf,ភ្នំពេញជារាជធានីកម្ពុជា,,,,,true,1\r\n"
                    "short,5 x 5 = ?,,,,,25|២៥,2\r\n")
            return self.send(200, text, "text/csv; charset=utf-8",
                             [("Content-Disposition", 'attachment; filename="quiz_template.csv"')])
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
        m = re.fullmatch(r"/item/(\d+)/quiz_take", p)
        if m:
            return self.quiz_take_page(u, int(m[1]), qs)
        m = re.fullmatch(r"/item/(\d+)/present", p)
        if m and is_staff(u):
            return self.present_page(u, int(m[1]), qs)
        m = re.fullmatch(r"/item/(\d+)/groups", p)
        if m and is_staff(u):
            return self.item_groups_page(u, int(m[1]), qs)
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
                f'<form class="box" method="post" action="/password" style="max-width:420px">{csrf_field(u)}'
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
                f'</div>')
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
                "from classes c join enroll e on e.class_id=c.id where e.student_id=? order by c.name",
                (now(), u["id"], u["id"])).fetchall()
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
                f'<span class="mu">({nice(a["at"])})</span><div style="margin-top:6px">'
                f'{E(a["body"]).replace(chr(10), "<br>")}</div></div>' for a in anns)
            body = ('<h1>ថ្នាក់រៀនរបស់ខ្ញុំ</h1>' +
                    (f'<div class="grid">{cards}</div>' if cards else '<p>អ្នកមិនទាន់មានថ្នាក់រៀនទេ។</p>'))
            body += ('<div class="box"><b>មានកូដថ្នាក់ពីគ្រូ?</b> '
                     '<a href="/join">ចូលថ្នាក់ដោយប្រើកូដ</a></div>')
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
            "where i.kind not in ('lesson','present') order by (i.due=''), i.due asc, i.id desc",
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
                + (f'<div class="tbl"><table><thead><tr><th>ប្រភេទ</th><th>ថ្នាក់</th>'
                   f'<th>ចំណងជើង</th><th>កំណត់</th></tr></thead><tbody>{p_trs}</tbody></table></div>'
                   if p_trs else '<p class="ok">អស់ចិត្ត! គ្មានកិច្ចការត្រូវធ្វើទេ។</p>')
                + f'<h2>បានផ្ញើរួច ({len(done)})</h2>'
                + (f'<div class="tbl"><table><thead><tr><th>ប្រភេទ</th><th>ថ្នាក់</th>'
                   f'<th>ចំណងជើង</th><th>កំណត់</th></tr></thead><tbody>{d_trs}</tbody></table></div>'
                   if d_trs else '<p class="mu">មិនទាន់មានទេ។</p>'))
        self.send(200, page("កិច្ចការត្រូវធ្វើ", body, u, qs))

    def announcements_page(self, u, qs):
        c = db()
        if is_staff(u):
            cls = c.execute("select * from classes order by name").fetchall()
            cls_opts = ('<option value="0">គ្រប់ថ្នាក់ / ទូទៅ</option>' if is_admin(u) else '') + "".join(
                f'<option value="{k["id"]}">{E(k["name"])}</option>'
                for k in cls if member(c, u, k["id"]))
            form = (f'<form class="box" method="post" action="/announcements">{csrf_field(u)}'
                    '<b>បង្កើតសេចក្តីជូនដំណឹងថ្មី</b>'
                    f'<label>ថ្នាក់គោលដៅ</label><select name="class_id">{cls_opts}</select>'
                    '<label>ចំណងជើង</label><input type="text" name="title" required>'
                    '<label>ខ្លឹមសារ</label><textarea name="body" required></textarea>'
                    '<button>ផ្សព្វផ្សាយ</button></form>')
            rows = c.execute("select a.*,cl.name cname,us.name aname from announcements a "
                             "left join classes cl on cl.id=a.class_id "
                             "left join users us on us.id=a.author_id order by a.id desc limit 50").fetchall()
        else:
            form = ""
            rows = c.execute(
                "select a.*,cl.name cname,us.name aname from announcements a "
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
        body = (f'<h1>សេចក្តីជូនដំណឹង</h1>{form}'
                f'{items_html or "<p class=mu>មិនទាន់មានសេចក្តីជូនដំណឹងទេ។</p>"}')
        self.send(200, page("សេចក្តីជូនដំណឹង", body, u, qs))

    def teachers_page(self, u, qs):
        c = db()
        cls = c.execute("select * from classes order by name").fetchall()
        rows = c.execute("select * from users where role in ('teacher','admin') order by id").fetchall()
        boxes = "".join(
            f'<label style="display:inline-block;margin-right:12px">'
            f'<input type="checkbox" name="c{k["id"]}"> {E(k["name"])}</label>' for k in cls)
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
            trs += (f'<tr><td>{E(r["name"])}</td><td>{E(r["username"])}</td>'
                    f'<td><span class="tag">{role_lbl}</span></td>'
                    f'<td>{E(", ".join(assigned) or "គ្រប់ថ្នាក់")}</td><td>{del_btn}</td></tr>')
        body = ('<h1>គ្រប់គ្រងគ្រូបង្រៀន និង Admin</h1>'
                f'<form class="box" method="post" action="/teachers">{csrf_field(u)}'
                '<b>បន្ថែមគ្រូបង្រៀនថ្មី</b>'
                '<label>ឈ្មោះពេញ</label><input type="text" name="name" required>'
                '<label>ឈ្មោះអ្នកប្រើ</label><input type="text" name="username" required>'
                '<label>ពាក្យសម្ងាត់ (យ៉ាងតិច ៨ តួ)</label><input type="text" name="password" required>'
                '<label>តួនាទី</label><select name="role"><option value="teacher">គ្រូបង្រៀន</option>'
                '<option value="admin">Admin</option></select>'
                f'<label>ចាត់ថ្នាក់ (ស្រេចចិត្ត)</label>{boxes}<br>'
                '<button>បន្ថែមគ្រូ</button></form>'
                f'<div class="tbl"><table><thead><tr><th>ឈ្មោះ</th><th>Username</th>'
                f'<th>តួនាទី</th><th>ថ្នាក់ដែលទទួលបន្ទុក</th><th>សកម្មភាព</th></tr></thead>'
                f'<tbody>{trs}</tbody></table></div>')
        c.close()
        self.send(200, page("គ្រូបង្រៀន", body, u, qs))

    def settings_page(self, u, qs):
        c = db()
        vals = {r["key"]: r["val"] for r in c.execute("select * from settings").fetchall()}
        c.close()
        body = (f'<h1>ការកំណត់ប្រព័ន្ធ</h1>'
                f'<form class="box" method="post" action="/settings" style="max-width:520px">{csrf_field(u)}'
                f'<label>ឈ្មោះសាលា / ប្រព័ន្ធ</label>'
                f'<input type="text" name="school_name" value="{E(vals.get("school_name",""))}" required>'
                f'<label>តំណ Logo</label>'
                f'<input type="url" name="school_logo" value="{E(vals.get("school_logo",""))}">'
                f'<label>រយៈពេល Session (ថ្ងៃ)</label>'
                f'<input type="number" name="session_days" value="{E(vals.get("session_days","30"))}" min="1" max="365">'
                f'<label>ទំហំឯកសារអតិបរមា (MB)</label>'
                f'<input type="number" name="max_mb" value="{E(vals.get("max_mb","25"))}" min="1" max="200">'
                f'<button>រក្សាទុកការកំណត់</button></form>')
        self.send(200, page("ការកំណត់", body, u, qs))

    def edit_class_page(self, u, cid):
        c = db()
        cl = c.execute("select * from classes where id=?", (cid,)).fetchone()
        if not cl or not member(c, u, cid):
            c.close(); return self.err(u, "រកមិនឃើញថ្នាក់រៀននេះទេ។", 404)
        teachers = c.execute(
            "select id,name from users where role in ('teacher','admin') order by name").fetchall()
        opts = '<option value="0">គ្មានគ្រូបន្ទុកជាក់លាក់</option>' + "".join(
            f'<option value="{t["id"]}"{" selected" if cl["teacher_id"] == t["id"] else ""}>'
            f'{E(t["name"])}</option>' for t in teachers)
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
        boxes = "".join(
            f'<label style="display:inline-block;margin-right:14px">'
            f'<input type="checkbox" name="c{k["id"]}"> {E(k["name"])}</label>' for k in cls)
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
                            f'<button type="submit" aria-label="ដកចេញ" '
                            f'style="background:none;color:var(--bad);padding:0 2px;margin:0;font-size:.85rem">&times;</button>'
                            f'</form></span>')
                unenroll_html = "".join(parts)
            edit_btn = f'<a href="/students/{r["id"]}/edit" class="secondary sm">កែ</a>'
            del_btn = (f'<form method="post" action="/students/{r["id"]}/delete" style="display:inline" '
                       f'onsubmit="return confirm(\'លុបគណនីសិស្សនេះចេញ?\');">'
                       f'{csrf_field(u)}<button class="danger sm">លុប</button></form>')
            trs += (f'<tr><td>{E(r["name"])}</td><td>{E(r["username"])}</td>'
                    f'<td>{unenroll_html}</td><td><div class="row">{edit_btn}{del_btn}</div></td></tr>')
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
                '<input type="text" id="stu-search" placeholder="ស្វែងរក..." '
                'oninput="filterTable(\'stu-search\',\'stu-table\')">'
                '<a href="/students/export.csv">ទាញយកបញ្ជីសិស្ស (CSV)</a></div>'
                f'<div class="tbl"><table id="stu-table"><thead><tr><th>ឈ្មោះ</th>'
                f'<th>Username</th><th>ថ្នាក់</th><th>សកម្មភាព</th></tr></thead>'
                f'<tbody>{trs}</tbody></table></div>')
        self.send(200, page("គ្រប់គ្រងសិស្ស", body, u, qs))

    def student_edit_page(self, u, sid, qs):
        c = db()
        stu = c.execute("select * from users where id=? and role='student'", (sid,)).fetchone()
        if not stu:
            c.close(); return self.err(u, "រកមិនឃើញសិស្ស។", 404)
        enr = {r["class_id"] for r in c.execute(
            "select class_id from enroll where student_id=?", (sid,)).fetchall()}
        cls = c.execute("select * from classes order by name").fetchall()
        c.close()
        boxes = "".join(
            f'<label style="display:inline-block;margin-right:14px">'
            f'<input type="checkbox" name="c{k["id"]}" value="1"'
            f'{" checked" if k["id"] in enr else ""}> {E(k["name"])}</label>'
            for k in cls)
        back = qs.get("back", ["/students"])[0]
        if not back.startswith("/"):
            back = "/students"
        body = (f'<p><a href="{E(back)}">&larr; ត្រឡប់ក្រោយ</a></p>'
                f'<h1>កែប្រែព័ត៌មានសិស្ស</h1>'
                f'<form class="box" method="post" action="/students/{sid}/edit">{csrf_field(u)}'
                f'<input type="hidden" name="back" value="{E(back)}">'
                f'<label>ឈ្មោះពេញ</label>'
                f'<input type="text" name="name" value="{E(stu["name"])}" required>'
                f'<label>ឈ្មោះអ្នកប្រើ (មិនអាចប្តូរបាន)</label>'
                f'<input type="text" value="{E(stu["username"])}" disabled>'
                f'<label>ពាក្យសម្ងាត់ថ្មី (ទុកទំនេរ = មិនប្តូរ)</label>'
                f'<input type="text" name="password" placeholder="យ៉ាងតិច ៨ តួអក្សរ">'
                f'<label>ថ្នាក់រៀន</label>{boxes}<br>'
                f'<button>រក្សាទុក</button></form>')
        self.send(200, page("កែសិស្ស", body, u, qs))

    def classpage(self, u, cid, qs):
        c = db()
        if not member(c, u, cid):
            c.close(); return self.err(u, "រកមិនឃើញថ្នាក់រៀននេះទេ។", 404)
        cl = c.execute("select * from classes where id=?", (cid,)).fetchone()
        T = can_manage_class(c, u, cid)
        tab = (qs.get("tab", [""])[0] or "").strip()
        if tab and tab not in ("lesson", "homework", "exam", "quiz", "present"):
            tab = ""
        all_classes = [k for k in c.execute("select * from classes order by name").fetchall()
                       if member(c, u, k["id"])]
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
            grp_badge = ' <span class="tag">👥</span>' if i["is_group"] else ""
            actions = ""
            if T:
                toggle_lbl = "បិទផ្ញើ" if i["submissions_open"] else "បើកផ្ញើ"
                toggle_form = ""
                if i["kind"] != "lesson":
                    toggle_form = (f'<form method="post" action="/item/{i["id"]}/toggle_open" style="display:inline">'
                                   f'{csrf_field(u)}<button class="secondary sm">{toggle_lbl}</button></form>')
                quiz_btn = f'<a href="/item/{i["id"]}/quiz_edit">សំណួរ</a>' if i["kind"] == "quiz" else ""
                grp_btn = f'<a href="/item/{i["id"]}/groups">ក្រុម</a>' if i["is_group"] else ""
                pin_lbl = "ដោះ Pin" if i["pinned"] else "Pin"
                actions = (f'<td><div class="row"><a href="/item/{i["id"]}/edit">កែ</a>'
                           f'{quiz_btn}{grp_btn}'
                           + (f' <a href="/item/{i["id"]}/present"><b>📝 ដាក់ពិន្ទុ</b></a> ' if i["kind"] == "present" else '')
                           + f''
                           f'<form method="post" action="/item/{i["id"]}/pin" style="display:inline">'
                           f'{csrf_field(u)}<button class="secondary sm">{pin_lbl}</button></form>'
                           f'{toggle_form}'
                           f'<form method="post" action="/item/{i["id"]}/delete" style="display:inline" '
                           f'onsubmit="return confirm(\'លុបធាតុនេះ?\');">'
                           f'{csrf_field(u)}<button class="danger sm">លុប</button></form></div></td>')
            trs += (f'<tr><td><span class="tag">{KINDS[i["kind"]]}</span></td>'
                    f'<td><a href="/item/{i["id"]}">{E(i["title"])}</a>{grp_badge}{pin_badge}{new_badge}</td>'
                    f'<td>{dl}</td><td>{last}</td>{actions}</tr>')
        hdr_act = "<th>សកម្មភាព</th>" if T else ""
        body = (f'<p><a href="/">&larr; ថ្នាក់ទាំងអស់</a></p>'
                f'<h1>{E(cl["name"])}</h1>'
                f'{class_tabs(cid, tab or "all", T)}')
        twd = today_wd()
        tiso = today_iso()
        today_slots = c.execute(
            "select * from class_timetable where class_id=? and day_idx=? order by start_time",
            (cid, twd)).fetchall()
        today_due = c.execute(
            "select id,title,kind,due from items where class_id=? and due like ? order by due",
            (cid, tiso + "%")).fetchall()
        if today_slots or today_due:
            t_html = '<div class="box" style="border-left:4px solid var(--a)">'
            t_html += f'<b>ថ្ងៃនេះ ({E(tiso)} · {WEEKDAYS_KM[twd]})</b>'
            if today_slots:
                t_html += '<div style="margin-top:6px"><b>ម៉ោងរៀន៖</b> '
                t_html += " · ".join(
                    f'{E(s["start_time"])}-{E(s["end_time"])} {E(s["subject"])}' for s in today_slots)
                t_html += '</div>'
            if today_due:
                t_html += '<div style="margin-top:6px"><b>កំណត់ថ្ងៃនេះ៖</b> '
                t_html += " · ".join(
                    f'<a href="/item/{d["id"]}">{E(d["title"])}</a>' for d in today_due)
                t_html += '</div>'
            t_html += '</div>'
            body += t_html
        body += ('<div class="row" style="margin-bottom:10px">'
                 '<input type="text" id="item-search" placeholder="ស្វែងរក..." '
                 'oninput="filterTable(\'item-search\',\'item-table\')"></div>')
        body += (f'<div class="tbl"><table id="item-table"><thead><tr>'
                 f'<th>ប្រភេទ</th><th>ចំណងជើង</th><th>កាលបរិច្ឆេទ</th>'
                 f'<th>ស្ថានភាព</th>{hdr_act}</tr></thead><tbody>{trs}</tbody></table></div>'
                 if trs else '<p>មិនទាន់មានការបង្ហោះអ្វីនៅឡើយទេ។</p>')
        if T:
            other_cls = "".join(
                f'<label style="display:inline-block;margin-right:12px">'
                f'<input type="checkbox" name="extra_c{k["id"]}"'
                f'{" checked" if k["id"] == cid else ""}> {E(k["name"])}</label>'
                for k in all_classes)
            body += ('<h2>បង្ហោះធាតុថ្មី</h2>'
                     f'<form class="box" method="post" enctype="multipart/form-data" '
                     f'action="/class/{cid}/item">{csrf_field(u)}'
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
                     '<label>រយៈពេលប្រឡង Quiz (នាទី)</label>'
                     '<input type="number" name="duration_min" value="30" min="1" max="300" style="width:140px">'
                     f'<label>ថ្នាក់ដែលត្រូវបង្ហោះ</label>{other_cls}'
                     '<label style="display:flex;align-items:center;gap:8px;margin-top:10px">'
                     '<input type="checkbox" name="allow_resubmit" value="1"> អនុញ្ញាតផ្ញើឡើងវិញ</label>'
                     '<label style="display:flex;align-items:center;gap:8px;margin-top:8px">'
                     '<input type="checkbox" name="pinned" value="1"> 📌 Pin ធាតុនេះ</label>'
                     '<label style="display:flex;align-items:center;gap:8px;margin-top:8px">'
                     '<input type="checkbox" name="is_group" value="1"> 👥 កិច្ចការក្រុម (Group work — ត្រូវការក្រុម)</label>'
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
        all_students = c.execute(
            "select id,name,username from users where role='student' order by name").fetchall()
        not_in = [s for s in all_students if s["id"] not in enrolled_ids]
        c.close()
        enr_trs = ""
        for r in enrolled:
            enr_trs += (
                f'<tr><td>{E(r["name"])}</td><td>{E(r["username"])}</td><td>'
                f'<div class="row">'
                f'<a href="/students/{r["id"]}/edit?back=/class/{cid}/students" '
                f'class="secondary sm">កែឈ្មោះ</a>'
                f'<form method="post" action="/class/{cid}/students/remove" style="display:inline" '
                f'onsubmit="return confirm(\'ដកសិស្សនេះចេញពីថ្នាក់?\');">{csrf_field(u)}'
                f'<input type="hidden" name="student_id" value="{r["id"]}">'
                f'<button class="danger sm">ដកចេញ</button></form>'
                f'</div></td></tr>')
        add_opts = "".join(
            f'<label style="display:inline-block;margin-right:14px">'
            f'<input type="checkbox" name="student_id" value="{s["id"]}"> '
            f'{E(s["name"])} ({E(s["username"])})</label>' for s in not_in)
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
                       f'<textarea name="bulk_lines" '
                       f'placeholder="សុខ ចាន់ណា, chantha01, Pass1234\nលី សានា, sana02, Pass1234"></textarea>'
                       f'<button>នាំចូលសិស្ស</button></form>')
        body = (f'<p><a href="/class/{cid}">&larr; ត្រឡប់ទៅថ្នាក់រៀន</a></p>'
                f'<h1>សិស្សក្នុងថ្នាក់ — {E(cl["name"])}</h1>'
                f'{class_tabs(cid, "students", True)}'
                f'<h2>បញ្ជីសិស្ស ({len(enrolled)} នាក់)</h2>'
                f'<div class="tbl"><table><thead><tr><th>ឈ្មោះ</th><th>Username</th>'
                f'<th>សកម្មភាព</th></tr></thead>'
                f'<tbody>{enr_trs or "<tr><td colspan=3 class=mu>មិនទាន់មានសិស្ស</td></tr>"}</tbody></table></div>'
                f'{add_form}{new_form}{import_form}')
        self.send(200, page("សិស្សក្នុងថ្នាក់", body, u, qs))

    def gradebook_page(self, u, cid, qs):
        c = db()
        if not can_manage_class(c, u, cid):
            c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
        cl, items, students, rows = class_grades(c, cid)
        sub_ids = {}
        for s in c.execute(
            "select s.id,s.student_id,s.item_id from subs s join items i on i.id=s.item_id "
            "where i.class_id=? and (s.group_id is null or s.group_id=0)", (cid,)).fetchall():
            sub_ids[(s["student_id"], s["item_id"])] = s["id"]
        c.close()
        use_w = sum(to_float(cl[k]) for k in ("w_homework", "w_quiz", "w_exam", "w_present")) > 0
        w_info = ""
        if use_w:
            w_info = (f'<div class="box" style="border-left:4px solid var(--a)">'
                      f'<b>ទម្ងន់ពិន្ទុ៖</b> កិច្ចការផ្ទះ {cl["w_homework"]:g} · '
                      f'Quiz {cl["w_quiz"]:g} · ប្រឡង {cl["w_exam"]:g} '
                      f'· បទបង្ហាញ {cl["w_present"]:g} '
                      f'<span class="mu">(សរុប {sum(to_float(cl[k]) for k in ("w_homework", "w_quiz", "w_exam", "w_present")):g})</span>'
                      + ('<div class="bad">បទបង្ហាញមានទម្ងន់ ០ ដូច្នេះមិនរាប់ចូលមធ្យមទេ។ កែក្នុង ⚙️ កំណត់។</div>'
                         if not cl["w_present"] and any(i["kind"] == "present" for i in items) else '')
                      + '</div>')
        ths = ""
        for i in items:
            q = ' <span class="tag">Quiz</span>' if i["kind"] == "quiz" else ""
            g = ' <span class="tag">👥</span>' if i["is_group"] else ""
            ths += (f'<th>{E(i["title"])}{q}{g}<br>'
                    f'<span class="mu" style="font-weight:400">({E(i["max_score"] or "-")})</span></th>')
        trs = ""
        for st in rows:
            tds = ""
            for i in items:
                sc = (st["scores"].get(i["id"]) or "").strip()
                sid_sub = sub_ids.get((st["id"], i["id"]))
                if i["kind"] == "quiz":
                    tds += f'<td>{E(sc) if sc else "-"}</td>'
                elif i["is_group"] or i["kind"] == "present":
                    tds += f'<td class="gb-group">{E(sc) if sc else "-"}</td>'
                elif sid_sub:
                    tds += (f'<td><input type="text" name="sc_{sid_sub}" value="{E(sc)}" '
                            f'style="width:60px" placeholder="-"></td>')
                else:
                    tds += f'<td class="mu">-</td>'
            avg_txt = f"{st['avg']:.1f}%" if st["avg"] is not None else "-"
            letter = st["letter"]
            rank_txt = f"#{st['rank']}" if st["rank"] else "-"
            trs += (f'<tr><td><b>{E(st["name"])}</b></td>{tds}'
                    f'<td class="gb-tot">{E(avg_txt)}</td>'
                    f'<td class="gb-tot">{E(letter) or "-"}</td>'
                    f'<td class="gb-tot">{E(rank_txt)}</td></tr>')
        body = (f'<p><a href="/class/{cid}">&larr; ត្រឡប់ទៅថ្នាក់រៀន</a></p>'
                f'<div class="row" style="justify-content:space-between">'
                f'<h1>តារាងពិន្ទុរួម — {E(cl["name"])}</h1>'
                f'<a href="/class/{cid}/gradebook.csv">ទាញយក CSV</a></div>'
                f'{class_tabs(cid, "gradebook", True)}'
                f'{w_info}'
                f'<form method="post" action="/class/{cid}/gradebook/save">{csrf_field(u)}'
                f'<div class="tbl"><table><thead><tr><th>សិស្ស</th>{ths}'
                f'<th>មធ្យម</th><th>និទ្ទេស</th><th>ចំណាត់ថ្នាក់</th></tr></thead>'
                f'<tbody>{trs or "<tr><td colspan=99 class=mu>គ្មានទិន្នន័យ</td></tr>"}</tbody></table></div>'
                f'<button>រក្សាទុកពិន្ទុទាំងអស់</button></form>'
                f'<p class="mu">ចំណាំ៖ Quiz ដាក់ពិន្ទុស្វ័យប្រវត្តិ។ ធាតុ 👥 (កិច្ចការក្រុម) '
                f'ត្រូវដាក់ពិន្ទុតាមទំព័រធាតុ។ ប្រអប់ទទេ = មិនទាន់ដាក់ពិន្ទុ។</p>')
        self.send(200, page("តារាងពិន្ទុរួម", body, u, qs))

    def export_gradebook_csv(self, u, cid):
        c = db()
        if not can_manage_class(c, u, cid):
            c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
        cl, items, students, rows = class_grades(c, cid)
        c.close()
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["Student"] + [f'{i["title"]} ({i["max_score"] or ""})' for i in items]
                   + ["Avg(%)", "Letter", "Rank"])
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
                    for k, v in [("present", "មានវត្តមាន"), ("absent", "អវត្តមាន"),
                                 ("late", "មកយឺត"), ("excused", "សុំច្បាប់")])
                trs += (f'<tr><td>{E(st["name"])}</td>'
                        f'<td><select name="st_{st["id"]}" style="width:auto">{opts}</select></td>'
                        f'<td><input type="text" name="note_{st["id"]}" value="{E(note)}" '
                        f'placeholder="កំណត់សម្គាល់"></td></tr>')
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
                sum_trs += (f'<tr><td>{E(r["name"])}</td><td>{r["p"] or 0}</td>'
                            f'<td>{r["l"] or 0}</td><td>{r["e"] or 0}</td>'
                            f'<td>{r["ab"] or 0}</td><td>{total}</td><td>{pct_txt}</td></tr>')
            body = (f'<p><a href="/class/{cid}">&larr; ត្រឡប់ទៅថ្នាក់រៀន</a></p>'
                    f'<h1>វត្តមាន — {E(cl["name"])}</h1>'
                    f'{class_tabs(cid, "attendance", True)}'
                    f'<div class="row" style="justify-content:space-between;margin-bottom:12px">'
                    f'<form class="row" method="get" action="/class/{cid}/attendance" style="margin:0">'
                    f'<label style="margin:0">ថ្ងៃទី៖</label>'
                    f'<input type="date" name="date" value="{E(date_q)}" style="width:auto">'
                    f'<button class="secondary sm">បង្ហាញ</button></form>'
                    f'<a href="/class/{cid}/attendance.csv">ទាញយក CSV</a></div>'
                    f'<form method="post" action="/class/{cid}/attendance">{csrf_field(u)}'
                    f'<input type="hidden" name="date" value="{E(date_q)}">'
                    f'<div class="att-row-actions">'
                    f'<button type="button" class="secondary sm" onclick="setAllAttendance(\'present\')">មានវត្តមានទាំងអស់</button>'
                    f'<button type="button" class="secondary sm" onclick="setAllAttendance(\'absent\')">អវត្តមានទាំងអស់</button>'
                    f'</div>'
                    f'<div class="tbl"><table><thead><tr><th>សិស្ស</th><th>ស្ថានភាព</th>'
                    f'<th>កំណត់សម្គាល់</th></tr></thead><tbody>{trs}</tbody></table></div>'
                    f'<button>រក្សាទុកវត្តមាន</button></form>'
                    f'<h2>របាយការណ៍សង្ខេបវត្តមានសរុប</h2>'
                    f'<div class="tbl"><table><thead><tr><th>សិស្ស</th><th>មាន</th>'
                    f'<th>យឺត</th><th>សុំច្បាប់</th><th>អវត្តមាន</th><th>សរុប</th><th>%</th></tr></thead>'
                    f'<tbody>{sum_trs or "<tr><td colspan=7 class=mu>មិនទាន់មានទិន្នន័យ</td></tr>"}</tbody></table></div>')
        else:
            rows = c.execute(
                "select date,status,note from attendance where class_id=? and student_id=? "
                "order by date desc limit 60", (cid, u["id"])).fetchall()
            trs = "".join(
                f'<tr><td>{nice(r["date"])}</td><td>{E(r["status"])}</td>'
                f'<td>{E(r["note"])}</td></tr>' for r in rows)
            body = (f'<p><a href="/class/{cid}">&larr; ត្រឡប់ទៅថ្នាក់រៀន</a></p>'
                    f'<h1>វត្តមានរបស់ខ្ញុំ — {E(cl["name"])}</h1>'
                    f'{class_tabs(cid, "attendance", False)}'
                    f'<div class="tbl"><table><thead><tr><th>ថ្ងៃ</th><th>ស្ថានភាព</th>'
                    f'<th>កំណត់សម្គាល់</th></tr></thead>'
                    f'<tbody>{trs or "<tr><td colspan=3 class=mu>គ្មានទិន្នន័យ</td></tr>"}</tbody></table></div>')
        c.close()
        self.send(200, page("វត្តមាន", body, u, qs))

    def attendance_csv(self, u, cid):
        c = db()
        if not can_manage_class(c, u, cid):
            c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
        rows = c.execute(
            "select u.name, a.date, a.status, a.note from attendance a "
            "join users u on u.id=a.student_id where a.class_id=? order by u.name, a.date",
            (cid,)).fetchall()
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
            "select * from class_timetable where class_id=? order by day_idx, start_time",
            (cid,)).fetchall()
        by_day = {i: [] for i in range(7)}
        for s in slots:
            by_day[s["day_idx"]].append(s)
        cutoff = (datetime.now(TZ) + timedelta(days=14)).strftime("%Y-%m-%dT%H:%M")
        upcoming = c.execute(
            "select id,title,kind,due,opens from items where class_id=? and kind!='lesson' "
            "and due<>'' and due>=? and due<=? order by due", (cid, now(), cutoff)).fetchall()
        upcoming_html = ""
        for it in upcoming:
            upcoming_html += (f'<tr><td>{nice(it["due"])}</td>'
                              f'<td><span class="tag">{KINDS[it["kind"]]}</span></td>'
                              f'<td><a href="/item/{it["id"]}">{E(it["title"])}</a></td></tr>')
        tt_html = ""
        for d in range(7):
            if by_day[d]:
                tt_rows = "".join(
                    f'<tr><td>{E(s["start_time"])} - {E(s["end_time"])}</td>'
                    f'<td>{E(s["subject"])}</td><td>{E(s["room"])}</td><td>'
                    + (f'<form method="post" action="/class/{cid}/timetable/{s["id"]}/delete" '
                       f'style="display:inline">{csrf_field(u)}'
                       f'<button class="danger sm">លុប</button></form>' if T else '')
                    + '</td></tr>' for s in by_day[d])
                tt_html += (f'<h3 style="margin:16px 0 6px">{WEEKDAYS_KM[d]}</h3>'
                            f'<div class="tbl"><table><thead><tr><th>ម៉ោង</th>'
                            f'<th>មុខវិជ្ជា</th><th>បន្ទប់</th><th></th></tr></thead>'
                            f'<tbody>{tt_rows}</tbody></table></div>')
        add_form = ""
        if T:
            day_opts = "".join(f'<option value="{i}">{WEEKDAYS_KM[i]}</option>' for i in range(7))
            add_form = (f'<form class="box" method="post" action="/class/{cid}/timetable/add">{csrf_field(u)}'
                        f'<b>បន្ថែមម៉ោងរៀន</b>'
                        f'<label>ថ្ងៃ</label><select name="day_idx">{day_opts}</select>'
                        f'<label>ម៉ោងចាប់ផ្តើម (HH:MM)</label>'
                        f'<input type="text" name="start_time" placeholder="08:00" required>'
                        f'<label>ម៉ោងបញ្ចប់</label>'
                        f'<input type="text" name="end_time" placeholder="09:30" required>'
                        f'<label>មុខវិជ្ជា</label><input type="text" name="subject" required>'
                        f'<label>បន្ទប់ (ជម្រើស)</label><input type="text" name="room">'
                        f'<button>បន្ថែម</button></form>')
        body = (f'<p><a href="/class/{cid}">&larr; ត្រឡប់ទៅថ្នាក់រៀន</a></p>'
                f'<h1>ប្រតិទិន និងកាលវិភាគ — {E(cl["name"])}</h1>'
                f'{class_tabs(cid, "calendar", T)}'
                f'<h2>កំណត់ជិតដល់ (14 ថ្ងៃ)</h2>'
                + (f'<div class="tbl"><table><thead><tr><th>កំណត់</th><th>ប្រភេទ</th>'
                   f'<th>ចំណងជើង</th></tr></thead><tbody>{upcoming_html}</tbody></table></div>'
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
                f'<div class="post-reply"><b>{E(r["uname"])}</b> '
                f'<span class="mu">({nice(r["at"])})</span>'
                f'<div>{E(r["body"]).replace(chr(10), "<br>")}</div></div>' for r in replies)
            pin_lbl = "ដោះ Pin" if p["pinned"] else "Pin"
            lock_lbl = "ដោះ Lock" if p["locked"] else "Lock"
            controls = ""
            if T or p["user_id"] == u["id"]:
                controls += (f'<form method="post" action="/class/{cid}/discussion/{p["id"]}/delete" '
                             f'style="display:inline" onsubmit="return confirm(\'លុបប្រកាសនេះ?\');">'
                             f'{csrf_field(u)}<button class="danger sm">លុប</button></form>')
            if T:
                controls += (f'<form method="post" action="/class/{cid}/discussion/{p["id"]}/pin" '
                             f'style="display:inline">{csrf_field(u)}'
                             f'<button class="secondary sm">{pin_lbl}</button></form>'
                             f'<form method="post" action="/class/{cid}/discussion/{p["id"]}/lock" '
                             f'style="display:inline">{csrf_field(u)}'
                             f'<button class="secondary sm">{lock_lbl}</button></form>')
            reply_form = ""
            if not p["locked"]:
                reply_form = (f'<form method="post" action="/class/{cid}/discussion/{p["id"]}/reply" '
                              f'style="margin-top:8px">{csrf_field(u)}'
                              f'<textarea name="body" placeholder="ឆ្លើយតប..." required '
                              f'style="min-height:50px"></textarea>'
                              f'<button class="secondary sm">ឆ្លើយតប</button></form>')
            pin_badge = ' 📌' if p["pinned"] else ''
            lock_badge = ' 🔒' if p["locked"] else ''
            html_posts += (f'<div class="post-item">'
                           f'<div class="row" style="justify-content:space-between">'
                           f'<div><b>{E(p["uname"])}</b> '
                           f'<span class="mu">({nice(p["at"])})</span>{pin_badge}{lock_badge}</div>'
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
            c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
        cl, items, students, rows = class_grades(c, cid)
        c.close()
        trs_list = []
        for st in rows:
            avg_txt = f"{st['avg']:.1f}%" if st["avg"] is not None else "-"
            trs_list.append(
                f'<tr><td><a href="/class/{cid}/report/{st["id"]}">{E(st["name"])}</a></td>'
                f'<td>{avg_txt}</td><td>{E(st["letter"]) or "-"}</td>'
                f'<td>{st["rank"] or "-"}</td></tr>')
        trs = "".join(trs_list)
        body = (f'<p><a href="/class/{cid}">&larr; ត្រឡប់ទៅថ្នាក់រៀន</a></p>'
                f'<h1>ព្រឹត្តិបត្រពិន្ទុ — {E(cl["name"])}</h1>'
                f'{class_tabs(cid, "reports", True)}'
                f'<div class="tbl"><table><thead><tr><th>សិស្ស</th><th>មធ្យម</th>'
                f'<th>និទ្ទេស</th><th>ចំណាត់ថ្នាក់</th></tr></thead>'
                f'<tbody>{trs or "<tr><td colspan=4 class=mu>មិនមានសិស្ស</td></tr>"}</tbody></table></div>')
        self.send(200, page("ព្រឹត្តិបត្រ", body, u, qs))

    def class_report(self, u, cid, sid, qs):
        c = db()
        if not member(c, u, cid):
            c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
        T = can_manage_class(c, u, cid)
        if not T and u["id"] != sid:
            c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
        cl, items, students, rows = class_grades(c, cid)
        st = next((r for r in rows if r["id"] == sid), None)
        if not st:
            c.close(); return self.err(u, "រកមិនឃើញសិស្ស។", 404)
        att_rows = c.execute(
            "select status,count(*) cnt from attendance where class_id=? and student_id=? "
            "group by status", (cid, sid)).fetchall()
        att_counts = {r["status"]: r["cnt"] for r in att_rows}
        att_total = sum(att_counts.values())
        att_pct = (((att_counts.get("present", 0) + att_counts.get("late", 0)) / att_total * 100)
                   if att_total else None)
        note_row = c.execute(
            "select * from report_notes where class_id=? and student_id=?", (cid, sid)).fetchone()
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
                f'<tr><td>{E(it["title"])}</td>'
                f'<td><span class="tag">{KINDS[it["kind"]]}</span></td>'
                f'<td>{E(sc) or "-"}</td><td>{E(mx) or "-"}</td>'
                f'<td>{E(pct) or "-"}</td></tr>')
        avg_txt = f"{st['avg']:.1f}%" if st["avg"] is not None else "-"
        att_pct_txt = f"· <b>{att_pct:.1f}%</b>" if att_pct is not None else ""
        body = (
            f'<div class="no-print"><p><a href="/class/{cid}/report">&larr; ត្រឡប់</a> · '
            f'<button type="button" class="secondary sm" onclick="window.print()">🖨️ បោះពុម្ព</button></p></div>'
            f'<div class="box"><h1>ព្រឹត្តិបត្រពិន្ទុ</h1>'
            f'<p><b>សិស្ស៖</b> {E(st["name"])}</p>'
            f'<p><b>ថ្នាក់៖</b> {E(cl["name"])} · <b>កាលបរិច្ឆេទ៖</b> {E(today_iso())}</p></div>'
            f'<div class="tbl"><table><thead><tr><th>ធាតុ</th><th>ប្រភេទ</th>'
            f'<th>ពិន្ទុ</th><th>អតិបរមា</th><th>%</th></tr></thead>'
            f'<tbody>{item_rows or "<tr><td colspan=5 class=mu>គ្មានធាតុ</td></tr>"}</tbody></table></div>'
            f'<div class="box"><b>មធ្យមភាគទម្ងន់៖</b> {E(avg_txt)} · '
            f'<b>និទ្ទេស៖</b> {E(st["letter"]) or "-"} · '
            f'<b>ចំណាត់ថ្នាក់៖</b> #{st["rank"] or "-"} / {len(rows)}</div>'
            f'<div class="box"><b>វត្តមាន៖</b> មាន {att_counts.get("present", 0)} · '
            f'យឺត {att_counts.get("late", 0)} · សុំច្បាប់ {att_counts.get("excused", 0)} · '
            f'អវត្តមាន {att_counts.get("absent", 0)} {att_pct_txt}</div>'
            + (f'<div class="box"><b>មតិយោបល់គ្រូ៖</b><br>'
               f'{E(note).replace(chr(10), "<br>")}</div>' if note else ""))
        if T:
            body += (f'<form class="box no-print" method="post" '
                     f'action="/class/{cid}/report/{sid}/note">{csrf_field(u)}'
                     f'<b>កែមតិយោបល់គ្រូ</b>'
                     f'<textarea name="body" placeholder="សរសេរមតិយោបល់គ្រូ...">{E(note)}</textarea>'
                     f'<button>រក្សាទុកមតិ</button></form>')
        self.send(200, page("ព្រឹត្តិបត្រពិន្ទុ", body, u, qs))

    def class_analytics(self, u, cid, qs):
        c = db()
        if not can_manage_class(c, u, cid):
            c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
        cl = c.execute("select * from classes where id=?", (cid,)).fetchone()
        n_stu = c.execute("select count(*) from enroll where class_id=?", (cid,)).fetchone()[0]
        items = c.execute(
            "select * from items where class_id=? and kind in ('homework','exam','quiz') order by id",
            (cid,)).fetchall()
        item_stats = []
        for it in items:
            if it["kind"] == "quiz":
                n_sub = c.execute(
                    "select count(*) from quiz_attempts where item_id=? and submitted_at<>''",
                    (it["id"],)).fetchone()[0]
                avg_sc = c.execute(
                    "select avg(score) from quiz_attempts where item_id=? and submitted_at<>''",
                    (it["id"],)).fetchone()[0]
            else:
                n_sub = c.execute("select count(*) from subs where item_id=?", (it["id"],)).fetchone()[0]
                avg_sc = c.execute(
                    "select avg(cast(score as real)) from subs where item_id=? "
                    "and score<>'' and score is not null", (it["id"],)).fetchone()[0]
            rate = (n_sub / n_stu * 100) if n_stu else 0
            item_stats.append({"title": it["title"], "kind": it["kind"],
                               "n_sub": n_sub or 0, "n_stu": n_stu,
                               "avg": avg_sc, "max": to_float(it["max_score"], 0), "rate": rate})
        students = c.execute(
            "select u.id,u.name from users u join enroll e on e.student_id=u.id "
            "where e.class_id=? order by u.name", (cid,)).fetchall()
        att_stats = []
        for st in students:
            r = c.execute(
                "select status,count(*) cnt from attendance where class_id=? and student_id=? "
                "group by status", (cid, st["id"])).fetchall()
            counts = {x["status"]: x["cnt"] for x in r}
            total = sum(counts.values())
            pct = (((counts.get("present", 0) + counts.get("late", 0)) / total * 100)
                   if total else None)
            att_stats.append({"name": st["name"], "total": total, "counts": counts, "pct": pct})
        att_stats.sort(key=lambda x: (x["pct"] is None, x["pct"] or 0))
        miss_stats = []
        for st in students:
            miss = 0
            for it in items:
                if it["kind"] == "quiz":
                    ex = c.execute(
                        "select 1 from quiz_attempts where item_id=? and student_id=? "
                        "and submitted_at<>''", (it["id"], st["id"])).fetchone()
                else:
                    ex = c.execute("select 1 from subs where item_id=? and student_id=?",
                                   (it["id"], st["id"])).fetchone()
                if not ex:
                    miss += 1
            miss_stats.append({"name": st["name"], "miss": miss, "total": len(items)})
        miss_stats.sort(key=lambda x: -x["miss"])
        c.close()

        item_trs = "".join(
            f'<tr><td>{E(it["title"])}</td>'
            f'<td><span class="tag">{KINDS[it["kind"]]}</span></td>'
            f'<td>{it["n_sub"]} / {it["n_stu"]} ({it["rate"]:.0f}%)</td>'
            f'<td>{format(it["avg"], ".1f") if it["avg"] is not None else "-"}</td>'
            f'<td>{format(it["max"], "g") if it["max"] else "-"}</td></tr>' for it in item_stats)

        att_trs = "".join(
            f'<tr><td>{E(a["name"])}</td><td>{a["total"]}</td>'
            f'<td>{format(a["pct"], ".1f") + "%" if a["pct"] is not None else "-"}</td></tr>'
            for a in att_stats[:10])

        miss_trs = "".join(
            f'<tr><td>{E(m["name"])}</td>'
            f'<td class="{"bad" if m["miss"] > 0 else ""}">{m["miss"]}</td>'
            f'<td>{m["total"]}</td></tr>' for m in miss_stats[:10])

        body = (f'<p><a href="/class/{cid}">&larr; ត្រឡប់ទៅថ្នាក់រៀន</a></p>'
                f'<h1>វិភាគ — {E(cl["name"])}</h1>'
                f'{class_tabs(cid, "analytics", True)}'
                f'<h2>អត្រាដាក់ស្នើតាមធាតុ</h2>'
                f'<div class="tbl"><table><thead><tr><th>ចំណងជើង</th><th>ប្រភេទ</th>'
                f'<th>ដាក់ស្នើ</th><th>មធ្យម</th><th>អតិបរមា</th></tr></thead>'
                f'<tbody>{item_trs or "<tr><td colspan=5 class=mu>គ្មានធាតុ</td></tr>"}</tbody></table></div>'
                f'<h2>វត្តមានទាបបំផុត</h2>'
                f'<div class="tbl"><table><thead><tr><th>សិស្ស</th>'
                f'<th>ម៉ោងសរុប</th><th>%</th></tr></thead>'
                f'<tbody>{att_trs or "<tr><td colspan=3 class=mu>គ្មានទិន្នន័យ</td></tr>"}</tbody></table></div>'
                f'<h2>សិស្សមិនដាក់ស្នើច្រើនបំផុត</h2>'
                f'<div class="tbl"><table><thead><tr><th>សិស្ស</th>'
                f'<th>មិនដាក់ស្នើ</th><th>សរុប</th></tr></thead>'
                f'<tbody>{miss_trs or "<tr><td colspan=3 class=mu>គ្មានទិន្នន័យ</td></tr>"}</tbody></table></div>')
        self.send(200, page("វិភាគ", body, u, qs))

    def class_settings(self, u, cid, qs):
        c = db()
        if not can_manage_class(c, u, cid):
            c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
        cl = c.execute("select * from classes where id=?", (cid,)).fetchone()
        c.close()
        body = (f'<p><a href="/class/{cid}">&larr; ត្រឡប់ទៅថ្នាក់រៀន</a></p>'
                f'<h1>ការកំណត់ថ្នាក់ — {E(cl["name"])}</h1>'
                f'{class_tabs(cid, "settings", True)}'
                f'<form class="box" method="post" action="/class/{cid}/settings" style="max-width:520px">{csrf_field(u)}'
                f'<label>ឈ្មោះថ្នាក់</label><input type="text" name="name" value="{E(cl["name"])}" required>'
                f'<label>កូដចូលថ្នាក់ (សម្រាប់សិស្ស)</label>'
                f'<input type="text" name="join_code" value="{E(cl["join_code"])}" readonly>'
                f'<label>ទម្ងន់កិច្ចការផ្ទះ</label>'
                f'<input type="number" name="w_homework" value="{cl["w_homework"]:g}" min="0" step="0.1">'
                f'<label>ទម្ងន់ Quiz</label>'
                f'<input type="number" name="w_quiz" value="{cl["w_quiz"]:g}" min="0" step="0.1">'
                f'<label>ទម្ងន់ប្រឡង</label>'
                f'<input type="number" name="w_exam" value="{cl["w_exam"]:g}" min="0" step="0.1">'
                f'<label>ទម្ងន់ បទបង្ហាញជាក្រុម</label>'
                f'<input type="number" name="w_present" value="{cl["w_present"]:g}" min="0" step="0.1">'
                f'<label>ភាគរយជាប់ (Pass %)</label>'
                f'<input type="number" name="pass_pct" value="{cl["pass_pct"]:g}" min="0" max="100">'
                f'<button>រក្សាទុកការកំណត់</button></form>'
                f'<form class="box" method="post" action="/class/{cid}/settings/regen" '
                f'onsubmit="return confirm(\'បង្កើតកូដថ្មី? កូដចាស់នឹងលែងប្រើបាន!\');">{csrf_field(u)}'
                f'<b>បង្កើតកូដចូលថ្នាក់ថ្មី</b><br>'
                f'<button class="secondary">បង្កើតកូដថ្មី</button></form>')
        self.send(200, page("ការកំណត់ថ្នាក់", body, u, qs))

    def itempage(self, u, iid, qs):
        c = db()
        it = c.execute("select * from items where id=?", (iid,)).fetchone()
        if not it:
            c.close(); return self.err(u, "រកមិនឃើញធាតុនេះទេ។", 404)
        cid = it["class_id"]
        if not member(c, u, cid):
            c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
        cl = c.execute("select * from classes where id=?", (cid,)).fetchone()
        T = can_manage_class(c, u, cid)
        now_s = now()

        if not T:
            try:
                c.execute(
                    "insert or ignore into item_views(item_id,student_id,viewed_at) values(?,?,?)",
                    (iid, u["id"], now_s))
                c.commit()
            except Exception:
                pass

        head = (f'<p><a href="/class/{cid}">&larr; ត្រឡប់ទៅថ្នាក់រៀន</a></p>'
                f'<div class="row" style="justify-content:space-between">'
                f'<h1>{E(it["title"])}</h1>'
                + (f'<div class="row"><a href="/item/{iid}/edit">កែ</a>'
                   + (f'<a href="/item/{iid}/quiz_edit">សំណួរ Quiz</a>' if it["kind"] == "quiz" else '')
                   + (f'<a href="/item/{iid}/groups">ក្រុម</a>' if it["is_group"] else '')
                   + (f'<a href="/item/{iid}/present">📝 ដាក់ពិន្ទុ</a>' if it["kind"] == "present" else '')
                   + f'<a href="/item/{iid}/export.csv">CSV</a></div>' if T else '')
                + '</div>'
                f'<div class="row"><span class="tag">{KINDS[it["kind"]]}</span>'
                + ('<span class="tag">👥 ក្រុម</span>' if it["is_group"] else '')
                + ('<span class="badge-pin">📌</span>' if it["pinned"] else '')
                + f'<span class="mu">ថ្នាក់៖ <a href="/class/{cid}">{E(cl["name"])}</a></span></div>')

        if T and it["kind"] == "present":
            head += (f'<div class="box"><a href="/item/{iid}/present">'
                     f'<button type="button">📝 ដាក់ពិន្ទុក្រុម</button></a></div>')

        meta = ""
        if it["opens"]:
            meta += f'<p><b>ម៉ោងបើក៖</b> {nice(it["opens"])}</p>'
        if it["due"]:
            meta += f'<p><b>កាលបរិច្ឆេទកំណត់៖</b> {nice(it["due"])}'
            if now_s > it["due"]:
                meta += ' <span class="bad">(ហួសកំណត់)</span>'
            meta += '</p>'
        if it["max_score"]:
            meta += f'<p><b>ពិន្ទុអតិបរមា៖</b> {E(it["max_score"])}</p>'
        if it["info"]:
            meta += f'<div style="margin-top:8px">{E(it["info"]).replace(chr(10), "<br>")}</div>'

        media = ""
        if it["link_url"]:
            safe = safe_external_url(it["link_url"])
            yt = youtube_embed_url(it["link_url"])
            if yt:
                media += (f'<div class="box"><b>វីដេអូ</b><br>'
                          f'<iframe src="{E(yt)}" style="width:100%;height:400px;border:0;'
                          f'border-radius:8px" allowfullscreen></iframe></div>')
            elif safe:
                media += (f'<div class="box"><b>តំណភ្ជាប់៖</b> '
                          f'<a href="{E(safe)}" target="_blank" rel="noopener">{E(safe)}</a></div>')
        if it["file"]:
            fname = it["fname"] or it["file"]
            dl = f'/file/item/{iid}'
            view = f'/file/item/{iid}?view=1'
            media += (f'<div class="box"><b>ឯកសារភ្ជាប់៖</b> {E(fname)} '
                      f'<span class="mu">({fmt_size(it["file"])})</span> '
                      f'<a href="{dl}">ទាញយក</a>')
            if file_ext(fname) in INLINE_EXTS:
                media += f' · <a href="{view}">មើល</a>'
            media += '</div>'
            if qs.get("view", ["0"])[0] == "1":
                media += web_viewer_html(view, fname)

        # ---- Student submission block ----
        sub_box = ""
        if not T and it["kind"] in ("homework", "exam", "present"):
            if it["is_group"]:
                grp = get_student_group(c, iid, u["id"])
                if not grp:
                    sub_box += (
                        '<div class="box" style="border-left:4px solid var(--warn)">'
                        '<b class="warn-txt">អ្នកមិនទាន់នៅក្នុងក្រុមទេ។</b><br>'
                        'សូមទាក់ទងគ្រូដើម្បីដាក់អ្នកចូលក្រុម មុនពេលអាចមើល ឬផ្ញើកិច្ចការនេះ។</div>')
                else:
                    members = get_group_members(c, grp["id"])
                    member_names = ", ".join(m["name"] for m in members)
                    sub_box += (
                        f'<div class="box" style="border-left:4px solid var(--ok)">'
                        f'<b>ក្រុមរបស់អ្នក៖</b> {E(grp["name"])}<br>'
                        f'<span class="mu">សមាជិក៖ {E(member_names)}</span></div>')
                    sub = get_group_sub(c, iid, grp["id"])
                    if not it["submissions_open"]:
                        sub_box += '<div class="box"><b class="warn-txt">បិទការផ្ញើ។</b></div>'
                    elif sub and not it["allow_resubmit"]:
                        t = '<span class="bad">យឺត</span>' if sub["late"] else '<span class="ok">ទាន់ពេល</span>'
                        sc = (f' · ពិន្ទុ៖ <b>{E(sub["score"])} / {E(it["max_score"] or "-")}</b>'
                              if sub["score"] else '')
                        fn = (f' · <a href="/file/sub/{sub["id"]}">{E(sub["fname"] or "")}</a>'
                              if sub["fname"] else '')
                        submitter = c.execute("select name from users where id=?",
                                              (sub["student_id"],)).fetchone()
                        who = submitter["name"] if submitter else "?"
                        sub_box += (
                            f'<div class="box"><b class="ok">ក្រុមបានផ្ញើរួច</b> — {nice(sub["at"])} {t}{sc}{fn}'
                            f'<div class="mu">ដោយ៖ {E(who)}</div></div>')
                        if sub["feedback"]:
                            sub_box += (f'<div class="box"><b>មតិគ្រូ៖</b><br>'
                                        f'{E(sub["feedback"]).replace(chr(10), "<br>")}</div>')
                    else:
                        cur = ""
                        if sub and sub["fname"]:
                            cur = (f'<p class="mu">ឯកសារបច្ចុប្បន្ន៖ '
                                   f'<a href="/file/sub/{sub["id"]}">{E(sub["fname"])}</a></p>')
                        sub_box += (
                            f'<form class="box" method="post" enctype="multipart/form-data" '
                            f'action="/item/{iid}/submit">{csrf_field(u)}'
                            f'<b>ផ្ញើកិច្ចការជាក្រុម</b>'
                            f'<p class="mu">ការផ្ញើនេះនឹងអនុវត្តចំពោះសមាជិកទាំងអស់ក្នុងក្រុម '
                            f'{E(grp["name"])}។</p>{cur}'
                            f'<label>ឯកសារ (ធំបំផុត {MAX_MB} MB)</label>'
                            f'<input type="file" name="file">'
                            f'<button>ផ្ញើសម្រាប់ក្រុម</button></form>')
            else:
                sub = c.execute(
                    "select * from subs where item_id=? and student_id=? "
                    "and (group_id is null or group_id=0)", (iid, u["id"])).fetchone()
                if not it["submissions_open"]:
                    sub_box += '<div class="box"><b class="warn-txt">បិទការផ្ញើ។</b></div>'
                elif sub and not it["allow_resubmit"]:
                    t = '<span class="bad">យឺត</span>' if sub["late"] else '<span class="ok">ទាន់ពេល</span>'
                    sc = (f' · ពិន្ទុ៖ <b>{E(sub["score"])} / {E(it["max_score"] or "-")}</b>'
                          if sub["score"] else '')
                    fn = (f' · <a href="/file/sub/{sub["id"]}">{E(sub["fname"] or "")}</a>'
                          if sub["fname"] else '')
                    sub_box += (f'<div class="box"><b class="ok">បានផ្ញើរួច</b> — {nice(sub["at"])} {t}{sc}{fn}</div>')
                    if sub["feedback"]:
                        sub_box += (f'<div class="box"><b>មតិគ្រូ៖</b><br>'
                                    f'{E(sub["feedback"]).replace(chr(10), "<br>")}</div>')
                else:
                    cur = ""
                    if sub and sub["fname"]:
                        cur = (f'<p class="mu">ឯកសារបច្ចុប្បន្ន៖ '
                               f'<a href="/file/sub/{sub["id"]}">{E(sub["fname"])}</a></p>')
                    sub_box += (
                        f'<form class="box" method="post" enctype="multipart/form-data" '
                        f'action="/item/{iid}/submit">{csrf_field(u)}'
                        f'<b>ផ្ញើកិច្ចការ</b>{cur}'
                        f'<label>ឯកសារ (ធំបំផុត {MAX_MB} MB)</label>'
                        f'<input type="file" name="file">'
                        f'<button>ផ្ញើ</button></form>')

        # ---- Quiz box (student) ----
        quiz_box = ""
        if it["kind"] == "quiz" and not T:
            att = c.execute("select * from quiz_attempts where item_id=? and student_id=?",
                            (iid, u["id"])).fetchone()
            if att and att["submitted_at"]:
                pct = (att["score"] / att["max_score"] * 100) if att["max_score"] else 0
                quiz_box += (f'<div class="box"><b class="ok">បានធ្វើរួច</b> — '
                             f'ពិន្ទុ៖ <b>{att["score"]:.1f} / {att["max_score"]:.1f}</b> '
                             f'({pct:.0f}%) · {nice(att["submitted_at"])}</div>')
            else:
                open_, msg = True, ""
                if not it["submissions_open"]:
                    open_, msg = False, "បិទការធ្វើ Quiz"
                elif it["opens"] and now_s < it["opens"]:
                    open_, msg = False, f'Quiz នឹងបើកនៅ {nice(it["opens"])}'
                elif it["due"] and now_s > it["due"]:
                    open_, msg = False, "ហួសកំណត់"
                if open_:
                    nq = c.execute("select count(*) from quiz_questions where item_id=?",
                                   (iid,)).fetchone()[0]
                    quiz_box += (f'<div class="box"><b>Quiz</b> — រយៈពេល {it["duration_min"]} នាទី · '
                                 f'{nq} សំណួរ<br>'
                                 f'<form method="post" action="/item/{iid}/quiz_start" '
                                 f'onsubmit="return confirm(\'ចាប់ផ្តើមធ្វើ Quiz? ម៉ោងនឹងចាប់ផ្តើមរាប់!\');">'
                                 f'{csrf_field(u)}<button>ចាប់ផ្តើមធ្វើ Quiz</button></form></div>')
                else:
                    quiz_box += f'<div class="box"><b class="warn-txt">{E(msg)}</b></div>'

        # ---- Teacher: submissions ----
        subs_html = ""
        if T and it["kind"] == "present":
            trs = ""
            for g, members in item_groups_list(c, iid):
                sr = get_group_sub(c, iid, g["id"])
                link = (f'<a href="/file/sub/{sr["id"]}">{E(sr["fname"])}</a> '
                        f'<span class="mu">{nice(sr["at"])}</span>'
                        + (' <span class="bad">(យឺត)</span>' if sr["late"] else '')
                        ) if sr else '<span class="mu">មិនទាន់ផ្ញើ</span>'
                trs += f'<tr><td>{E(g["name"])}</td><td>{link}</td></tr>'
            if trs:
                subs_html += (f'<h2>ស្លាយរបស់ក្រុម</h2><div class="tbl"><table><thead><tr>'
                              f'<th>ក្រុម</th><th>ឯកសារ</th></tr></thead><tbody>{trs}</tbody></table></div>')
        if T and it["kind"] in ("homework", "exam"):
            if it["is_group"]:
                groups = item_groups_list(c, iid)
                if groups:
                    trs = ""
                    for g, members in groups:
                        sub = get_group_sub(c, iid, g["id"])
                        member_names = ", ".join(m["name"] for m in members) or "-"
                        if sub:
                            late = ' <span class="bad">(យឺត)</span>' if sub["late"] else ''
                            trs += (
                                f'<tr><td><b>{E(g["name"])}</b><br>'
                                f'<span class="mu">{E(member_names)}</span></td>'
                                f'<td>{nice(sub["at"])}{late}</td>'
                                f'<td><a href="/file/sub/{sub["id"]}">{E(sub["fname"] or "")}</a></td>'
                                f'<td><input type="text" name="sc_{sub["id"]}" '
                                f'value="{E(sub["score"] or "")}" style="width:70px" placeholder="-"></td>'
                                f'<td><input type="text" name="fb_{sub["id"]}" '
                                f'value="{E(sub["feedback"] or "")}" placeholder="មតិ"></td></tr>')
                        else:
                            trs += (
                                f'<tr><td><b>{E(g["name"])}</b><br>'
                                f'<span class="mu">{E(member_names)}</span></td>'
                                f'<td class="mu">មិនទាន់ផ្ញើ</td><td>-</td><td>-</td><td>-</td></tr>')
                    subs_html += (
                        f'<h2>ការផ្ញើតាមក្រុម ({len(groups)} ក្រុម) '
                        f'<a href="/item/{iid}/groups" style="font-size:.85rem">⚙️ គ្រប់គ្រងក្រុម</a></h2>'
                        f'<form method="post" action="/item/{iid}/grade">{csrf_field(u)}'
                        f'<div class="tbl"><table><thead><tr>'
                        f'<th>ក្រុម / សមាជិក</th><th>ពេលវេលា</th><th>ឯកសារ</th>'
                        f'<th>ពិន្ទុ / {E(it["max_score"] or "-")}</th><th>មតិ</th></tr></thead>'
                        f'<tbody>{trs}</tbody></table></div>'
                        f'<button>រក្សាទុកពិន្ទុ</button></form>'
                        f'<p class="mu">ចំណាំ៖ ពិន្ទុត្រូវបានអនុវត្តចំពោះសមាជិកទាំងអស់ក្នុងក្រុម។</p>')
                else:
                    subs_html += (f'<h2>ក្រុម</h2><p class="mu">មិនទាន់មានក្រុមទេ។ '
                                  f'<a href="/item/{iid}/groups">បង្កើតក្រុម</a></p>')
            else:
                subs = c.execute(
                    "select s.*,us.name sname from subs s join users us on us.id=s.student_id "
                    "where s.item_id=? and (s.group_id is null or s.group_id=0) order by us.name",
                    (iid,)).fetchall()
                if subs:
                    trs = ""
                    for s in subs:
                        late = ' <span class="bad">(យឺត)</span>' if s["late"] else ''
                        trs += (f'<tr><td>{E(s["sname"])}{late}</td>'
                                f'<td>{nice(s["at"])}</td>'
                                f'<td><a href="/file/sub/{s["id"]}">{E(s["fname"] or "")}</a></td>'
                                f'<td><input type="text" name="sc_{s["id"]}" '
                                f'value="{E(s["score"] or "")}" style="width:70px" placeholder="-"></td>'
                                f'<td><input type="text" name="fb_{s["id"]}" '
                                f'value="{E(s["feedback"] or "")}" placeholder="មតិ"></td></tr>')
                    subs_html += (
                        f'<h2>ការផ្ញើ ({len(subs)})</h2>'
                        f'<form method="post" action="/item/{iid}/grade">{csrf_field(u)}'
                        f'<div class="tbl"><table><thead><tr>'
                        f'<th>សិស្ស</th><th>ពេលវេលា</th><th>ឯកសារ</th>'
                        f'<th>ពិន្ទុ / {E(it["max_score"] or "-")}</th><th>មតិ</th></tr></thead>'
                        f'<tbody>{trs}</tbody></table></div>'
                        f'<button>រក្សាទុកពិន្ទុ</button></form>')
                else:
                    subs_html += '<h2>ការផ្ញើ</h2><p class="mu">មិនទាន់មានការផ្ញើទេ។</p>'

        # ---- Teacher: quiz attempts ----
        if T and it["kind"] == "quiz":
            atts = c.execute(
                "select a.*,us.name sname from quiz_attempts a join users us on us.id=a.student_id "
                "where a.item_id=? order by us.name", (iid,)).fetchall()
            if atts:
                trs = "".join(
                    f'<tr><td>{E(a["sname"])}</td><td>{nice(a["submitted_at"])}</td>'
                    f'<td>{a["score"]:.1f} / {a["max_score"]:.1f}'
                    f'{" <span class=bad>ហួសម៉ោង</span>" if a["late"] else ""}</td>'
                    f'<td><form method="post" action="/item/{iid}/quiz_reset" '
                    f'onsubmit="return confirm(\'លុបលទ្ធផល ហើយឱ្យធ្វើម្តងទៀត?\');">{csrf_field(u)}'
                    f'<input type="hidden" name="student_id" value="{a["student_id"]}">'
                    f'<button class="secondary sm">ឱ្យធ្វើម្តងទៀត</button></form></td></tr>' for a in atts)
                subs_html += (f'<h2>លទ្ធផល Quiz ({len(atts)})</h2>'
                              f'<div class="tbl"><table><thead><tr>'
                              f'<th>សិស្ស</th><th>ពេលវេលា</th><th>ពិន្ទុ</th><th></th></tr></thead>'
                              f'<tbody>{trs}</tbody></table></div>')

        if it["kind"] == "present" and not T:
            quiz_box = present_result_html(c, it, u["id"])

        # ---- Comments ----
        cms = c.execute(
            "select cm.*,us.name uname,us.role urole from comments cm "
            "join users us on us.id=cm.user_id where cm.item_id=? order by cm.id",
            (iid,)).fetchall()
        cm_html = ""
        for cm in cms:
            role = ' <span class="tag">គ្រូ</span>' if cm["urole"] in ("teacher", "admin") else ''
            delb = ""
            if T or cm["user_id"] == u["id"]:
                delb = (f'<form method="post" action="/comment/{cm["id"]}/delete" '
                        f'style="display:inline" onsubmit="return confirm(\'លុបមតិ?\');">'
                        f'{csrf_field(u)}<button class="danger sm">លុប</button></form>')
            cm_html += (f'<div class="comment-item">'
                        f'<div class="row" style="justify-content:space-between">'
                        f'<div><b>{E(cm["uname"])}</b>{role} '
                        f'<span class="mu">({nice(cm["at"])})</span></div>'
                        f'{delb}</div>'
                        f'<div>{E(cm["body"]).replace(chr(10), "<br>")}</div></div>')
        comment_section = (
            f'<h2>មតិយោបល់ ({len(cms)})</h2>'
            + (f'<div class="box">{cm_html}</div>' if cm_html
               else '<p class="mu">មិនទាន់មានមតិទេ។</p>')
            + f'<form class="box" method="post" action="/item/{iid}/comment">{csrf_field(u)}'
              f'<b>បញ្ចេញមតិ</b>'
              f'<textarea name="body" required maxlength="{MAX_COMMENT}"></textarea>'
              f'<button>ផ្សាយមតិ</button></form>')

        c.close()
        body = (head
                + (f'<div class="box">{meta}</div>' if meta else '')
                + media + sub_box + quiz_box + subs_html + comment_section)
        self.send(200, page(it["title"], body, u, qs))

    def editpage(self, u, iid):
        c = db()
        it = c.execute("select * from items where id=?", (iid,)).fetchone()
        if not it:
            c.close(); return self.err(u, "រកមិនឃើញ។", 404)
        if not can_manage_class(c, u, it["class_id"]):
            c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
        c.close()
        kind_opts = "".join(
            f'<option value="{k}"{" selected" if it["kind"] == k else ""}>{v}</option>'
            for k, v in KINDS.items())
        chk = lambda v: ' checked' if v else ''
        body = (
            f'<p><a href="/item/{iid}">&larr; ត្រឡប់ទៅធាតុ</a></p>'
            f'<h1>កែធាតុ</h1>'
            f'<form class="box" method="post" enctype="multipart/form-data" '
            f'action="/item/{iid}/edit">{csrf_field(u)}'
            f'<label>ប្រភេទ</label><select name="kind">{kind_opts}</select>'
            f'<label>ចំណងជើង</label><input type="text" name="title" value="{E(it["title"])}" required>'
            f'<label>សេចក្តីណែនាំ</label><textarea name="info">{E(it["info"])}</textarea>'
            f'<label>តំណភ្ជាប់</label><input type="url" name="link_url" value="{E(it["link_url"])}">'
            f'<label>ឯកសារថ្មី (ទុកទំនេរ = រក្សាចាស់)</label><input type="file" name="file">'
            f'<label>ម៉ោងបើក</label><input type="datetime-local" name="opens" value="{E(it["opens"])}">'
            f'<label>កាលបរិច្ឆេទកំណត់</label>'
            f'<input type="datetime-local" name="due" value="{E(it["due"])}">'
            f'<label>ពិន្ទុអតិបរមា</label><input type="text" name="max_score" '
            f'value="{E(it["max_score"])}" style="width:140px">'
            f'<label>រយៈពេល Quiz (នាទី)</label><input type="number" name="duration_min" '
            f'value="{it["duration_min"]}" min="1" max="300" style="width:140px">'
            f'<label style="display:flex;gap:8px;align-items:center">'
            f'<input type="checkbox" name="allow_resubmit" value="1"{chk(it["allow_resubmit"])}> '
            f'អនុញ្ញាតផ្ញើឡើងវិញ</label>'
            f'<label style="display:flex;gap:8px;align-items:center">'
            f'<input type="checkbox" name="submissions_open" value="1"{chk(it["submissions_open"])}> '
            f'បើកផ្ញើ</label>'
            f'<label style="display:flex;gap:8px;align-items:center">'
            f'<input type="checkbox" name="pinned" value="1"{chk(it["pinned"])}> 📌 Pin</label>'
            f'<label style="display:flex;gap:8px;align-items:center">'
            f'<input type="checkbox" name="is_group" value="1"{chk(it["is_group"])}> 👥 កិច្ចការក្រុម</label>'
            f'<br><button>រក្សាទុក</button></form>')
        self.send(200, page("កែធាតុ", body, u))

    def quiz_edit_page(self, u, iid, qs):
        c = db()
        it = c.execute("select * from items where id=?", (iid,)).fetchone()
        if not it or it["kind"] != "quiz":
            c.close(); return self.err(u, "រកមិនឃើញ Quiz។", 404)
        if not can_manage_class(c, u, it["class_id"]):
            c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
        qs_rows = c.execute("select * from quiz_questions where item_id=? order by id",
                            (iid,)).fetchall()
        c.close()
        qhtml = ""
        for q in qs_rows:
            if q["qtype"] == "short":
                oh = f'<div class="ok">ចម្លើយ៖ {E(q["opt_a"].replace("|", " / "))}</div>'
            else:
                oh = ""
                for idx, o in enumerate([q["opt_a"], q["opt_b"], q["opt_c"], q["opt_d"]]):
                    if o:
                        mark = ' <span class="ok">✓</span>' if idx == q["correct_idx"] else ''
                        oh += f'<div>{"ABCD"[idx]}. {E(o)}{mark}</div>'
            qhtml += (f'<div class="box"><div class="row" style="justify-content:space-between">'
                      f'<b>សំណួរ៖ {E(q["q"])}</b>'
                      f'<form method="post" action="/quiz_questions/{q["id"]}/delete" '
                      f'style="display:inline" onsubmit="return confirm(\'លុប?\');">'
                      f'{csrf_field(u)}<button class="danger sm">លុប</button></form></div>'
                      f'{oh}<div class="mu">ពិន្ទុ៖ {q["points"]:g}</div></div>')
        checked = "checked" if it["shuffle"] else ""
        body = (
            f'<p><a href="/item/{iid}">&larr; ត្រឡប់ទៅ Quiz</a></p>'
            f'<h1>កែសំណួរ Quiz — {E(it["title"])}</h1>'
            f'<form class="box" method="post" action="/item/{iid}/quiz_shuffle">{csrf_field(u)}'
            f'<label><input type="checkbox" name="shuffle" value="1" {checked}> សាប់លំដាប់សំណួរ និងចម្លើយ</label>'
            f'<button class="sm">រក្សាទុក</button></form>'
            f'{qhtml or "<p class=mu>មិនទាន់មានសំណួរទេ។</p>"}'
            f'<form class="box" method="post" action="/item/{iid}/quiz_questions/add">{csrf_field(u)}'
            f'<b>បន្ថែមសំណួរថ្មី</b>'
            f'<label>ប្រភេទ</label><select name="qtype" id="qtype">'
            f'<option value="mc">ពហុជ្រើសរើស</option><option value="tf">ត្រូវ / ខុស</option>'
            f'<option value="short">ចម្លើយខ្លី</option></select>'
            f'<label>សំណួរ</label><textarea name="q" required></textarea>'
            f'<div data-for="mc">'
            f'<label>ជម្រើស A</label><input type="text" name="opt_a">'
            f'<label>ជម្រើស B</label><input type="text" name="opt_b">'
            f'<label>ជម្រើស C</label><input type="text" name="opt_c">'
            f'<label>ជម្រើស D</label><input type="text" name="opt_d">'
            f'<label>ចម្លើយត្រឹមត្រូវ</label><select name="correct_idx">'
            f'<option value="A">A</option><option value="B">B</option>'
            f'<option value="C">C</option><option value="D">D</option></select></div>'
            f'<div data-for="tf"><label>ចម្លើយត្រឹមត្រូវ</label><select name="correct_tf">'
            f'<option value="true">ត្រូវ</option><option value="false">ខុស</option></select></div>'
            f'<div data-for="short"><label>ចម្លើយដែលទទួលយក (ច្រើនចម្លើយ ខណ្ឌដោយ | )</label>'
            f'<input type="text" name="correct_short"></div>'
            f'<label>ពិន្ទុ</label><input type="number" name="points" value="1" min="0.5" step="0.5" style="width:100px">'
            f'<button>បន្ថែមសំណួរ</button></form>'
            f'<form class="box" method="post" action="/item/{iid}/quiz_import" enctype="multipart/form-data">{csrf_field(u)}'
            f'<b>Import សំណួរពី CSV (UTF-8)</b> <a href="/quiz_template.csv">ទាញយកគំរូ</a>'
            f'<input type="file" name="file" accept=".csv" required><button>Import</button></form>'
            f'<script>(function(){{const s=document.getElementById("qtype");function f(){{'
            f'document.querySelectorAll("[data-for]").forEach(d=>d.hidden=d.dataset.for!==s.value);}}'
            f's.addEventListener("change",f);f();}})();</script>')
        self.send(200, page("កែសំណួរ Quiz", body, u, qs))

    def quiz_take_page(self, u, iid, qs):
        c = db()
        it = c.execute("select * from items where id=?", (iid,)).fetchone()
        if not it or it["kind"] != "quiz":
            c.close(); return self.err(u, "រកមិនឃើញ Quiz។", 404)
        if not member(c, u, it["class_id"]):
            c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
        att = c.execute("select * from quiz_attempts where item_id=? and student_id=?",
                        (iid, u["id"])).fetchone()
        if not att or att["submitted_at"]:
            c.close(); return self.go(f"/item/{iid}")
        left = quiz_seconds_left(it, att)
        if left <= 0:
            c.close(); return self.go(f"/item/{iid}", msg="អស់ម៉ោងហើយ!")
        qs_rows = list(c.execute("select * from quiz_questions where item_id=? order by id",
                                 (iid,)).fetchall())
        c.close()
        if not qs_rows:
            return self.go(f"/item/{iid}", msg="Quiz មិនទាន់មានសំណួរ។")
        # seeded per student, so the order stays the same after a page reload
        rng = random.Random(f"{iid}-{u['id']}")
        if it["shuffle"]:
            rng.shuffle(qs_rows)
        qforms = ""
        for i, q in enumerate(qs_rows, 1):
            if q["qtype"] == "short":
                oh = f'<input type="text" name="q_{q["id"]}" maxlength="200" autocomplete="off">'
            else:
                opts = [(idx, o) for idx, o in enumerate(
                    [q["opt_a"], q["opt_b"], q["opt_c"], q["opt_d"]]) if o]
                if it["shuffle"] and q["qtype"] == "mc":
                    rng.shuffle(opts)
                oh = "".join(
                    f'<label style="display:block;margin:4px 0">'
                    f'<input type="radio" name="q_{q["id"]}" value="{idx}" required> '
                    f'{"ABCD"[n]}. {E(o)}</label>' for n, (idx, o) in enumerate(opts))
            qforms += (f'<div class="box"><b>{i}. {E(q["q"])}</b><div>{oh}</div>'
                       f'<div class="mu">ពិន្ទុ៖ {q["points"]:g}</div></div>')
        body = (
            f'<h1>{E(it["title"])}</h1>'
            f'<div class="timer-box" id="quiz-timer">⏱️ ម៉ោងនៅសល់៖ <span id="t-left"></span></div>'
            f'<form method="post" action="/item/{iid}/quiz_submit" id="quiz-form" data-no-lock="1">'
            f'{csrf_field(u)}{qforms}'
            f'<button>ដាក់ស្នើចម្លើយ</button></form>'
            f'<script>(function(){{const end=Date.now()+{left}*1000;const el=document.getElementById("t-left");'
            f'let t;function f(){{const s=Math.max(0,Math.round((end-Date.now())/1000));'
            f'el.textContent=Math.floor(s/60)+":"+String(s%60).padStart(2,"0");'
            f'if(s<=0){{clearInterval(t);document.getElementById("quiz-form").submit();}}}}'
            f't=setInterval(f,1000);f();}})();</script>')
        self.send(200, page("ធ្វើ Quiz", body, u, qs))

    def present_page(self, u, iid, qs):
        c = db()
        it = c.execute("select * from items where id=? and kind='present'", (iid,)).fetchone()
        if not it or not can_manage_class(c, u, it["class_id"]):
            c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
        rows = get_rubric(it)
        saved = {r["student_id"]: r for r in c.execute(
            "select * from present_scores where item_id=?", (iid,))}
        groups = item_groups_list(c, iid)
        enrolled = c.execute("select count(*) from enroll where class_id=?", (it["class_id"],)).fetchone()[0]
        ungrouped = [r for r in c.execute(
            "select u.id,u.name from users u join enroll e on e.student_id=u.id where e.class_id=? "
            "and u.id not in (select m.student_id from item_group_members m join item_groups g "
            "on g.id=m.group_id where g.item_id=?) order by u.name", (it["class_id"], iid))]
        c.close()

        def box(name, i, mx, val):
            return (f'<div class="sf"><label>{E(rows[i][0])} (/{mx:g})</label><input type="number" name="{name}" '
                    f'value="{E(val)}" min="0" max="{mx:g}" step="any" style="width:110px"></div>')

        forms = ""
        for g, members in groups:
            details = {m["id"]: json.loads(saved[m["id"]]["detail"]) for m in members if m["id"] in saved}
            # group marks come from any present member who has been graded
            shared = next((d for sid, d in details.items() if not saved[sid]["absent"]), None)
            inner = "".join(box(f"g_{i}", i, mx, shared[i] if shared else "")
                            for i, (_, mx, k) in enumerate(rows) if k == "g")
            for m in members:
                old = saved.get(m["id"])
                d = details.get(m["id"])
                checked = "checked" if old and old["absent"] else ""
                inner += (f'<div class="post-item"><b>{E(m["name"])}</b>'
                          + (f' <span class="tag">{E(old["total"])}</span>' if old else '')
                          + "".join(box(f"i_{m['id']}_{i}", i, mx, d[i] if d and not checked else "")
                                    for i, (_, mx, k) in enumerate(rows) if k == "i")
                          + f'<label><input type="checkbox" name="abs_{m["id"]}" value="1" {checked}> អវត្តមាន (០ ពិន្ទុ)</label>'
                          f'<label>មតិកែលម្អ</label><input type="text" name="fb_{m["id"]}" '
                          f'value="{E(old["feedback"] if old else "")}"></div>')
            add = "".join(f'<label><input type="checkbox" name="student_id" value="{s["id"]}"> {E(s["name"])}</label>'
                          for s in ungrouped)
            if add:
                forms += (f'<form class="box" method="post" action="/item/{iid}/groups/{g["id"]}/assign">{csrf_field(u)}'
                          f'<b>➕ បន្ថែមសិស្សទៅ {E(g["name"])}</b>{add}'
                          f'<input type="hidden" name="back" value="present"><button class="sm">បន្ថែមសិស្ស</button></form>')
            if not members:
                forms += (f'<div class="box warn-txt">{E(g["name"])} មិនទាន់មានសមាជិកទេ។ '
                          f'ត្រូវបន្ថែមសិស្សជាមុន ទើបដាក់ពិន្ទុបាន។</div>')
                continue
            forms += (f'<form class="box" method="post" action="/item/{iid}/present/{g["id"]}">{csrf_field(u)}'
                      f'<h2 style="margin-top:0">👥 {E(g["name"])}</h2>{inner}<div style="margin-top:12px"><button>រក្សាទុកក្រុមនេះ</button></div></form>')
        warn = (f'<div class="box bad">មិនទាន់មានក្រុម៖ {E(", ".join(r["name"] for r in ungrouped))}</div>') if ungrouped else ""
        if not enrolled:
            warn = (f'<div class="box bad">ថ្នាក់នេះមិនទាន់មានសិស្សទេ។ '
                    f'<a href="/class/{it["class_id"]}/students">បញ្ចូលសិស្សក្នុងថ្នាក់</a> ជាមុន។</div>')
        rubric_text = it["rubric"] or DEFAULT_RUBRIC
        body = (f'<p><a href="/item/{iid}">&larr; ត្រឡប់ក្រោយ</a></p><h1>ដាក់ពិន្ទុបទបង្ហាញ — {E(it["title"])}</h1>'
                f'<p><a href="/item/{iid}/groups">បង្កើត / កែក្រុម</a></p>{warn}'
                f'<form class="box" method="post" action="/item/{iid}/present/total">{csrf_field(u)}'
                f'<label>ពិន្ទុសរុប (ឧ. 50 ឬ 100)</label>'
                f'<input type="number" name="total" value="{sum(r[1] for r in rows):g}" min="1" max="1000" step="any" required style="width:140px">'
                f'<p class="mu">លក្ខខណ្ឌ និងពិន្ទុដែលបានដាក់រួច នឹងប្ដូរតាមសមាមាត្រ។</p>'
                f'<button>ប្ដូរពិន្ទុសរុប</button></form>'
                f'<form class="box" method="post" action="/item/{iid}/present/rubric">{csrf_field(u)}'
                f'<label>លក្ខខណ្ឌ (មួយបន្ទាត់៖ ឈ្មោះ|ពិន្ទុ|g ឬ i)</label>'
                f'<textarea name="rubric" rows="6">{E(rubric_text)}</textarea><button>រក្សាទុកលក្ខខណ្ឌ</button></form>'
                f'{forms or "<p class=mu>មិនទាន់មានក្រុមទេ។</p>"}')
        self.send(200, page("ដាក់ពិន្ទុបទបង្ហាញ", body, u, qs))

    def present_save(self, u, iid, target, f):
        c = db()
        it = c.execute("select * from items where id=? and kind='present'", (iid,)).fetchone()
        if not it or not can_manage_class(c, u, it["class_id"]):
            c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
        back = f"/item/{iid}/present"
        if target == "total":
            total = to_float(_unlist(f.get("total")), None)
            if total is None or not 1 <= total <= 1000:
                c.close(); return self.err(u, "ពិន្ទុសរុបត្រូវនៅចន្លោះ ១ ដល់ ១០០០។")
            old = get_rubric(it)
            factor = total / sum(r[1] for r in old)
            new = [round(r[1] * factor, 2) for r in old[:-1]]
            new.append(round(total - sum(new), 2))  # last row absorbs rounding
            if min(new) <= 0:
                c.close(); return self.err(u, "ពិន្ទុសរុបតូចពេកសម្រាប់លក្ខខណ្ឌទាំងនេះ។")
            text = "\n".join(f"{n}|{mx:g}|{k}" for (n, _, k), mx in zip(old, new))
            c.execute("update items set rubric=? where id=?", (text, iid))
            for r in c.execute("select * from present_scores where item_id=?", (iid,)).fetchall():
                values = [min(round(float(v) * nm / o[1], 2), nm)
                          for v, o, nm in zip(json.loads(r["detail"]), old, new)]
                c.execute("update present_scores set total=?,detail=? where item_id=? and student_id=?",
                          (f"{round(sum(values), 2):g}", json.dumps([f"{v:g}" for v in values]),
                           iid, r["student_id"]))
            sync_present(c)
            log_act(c, u["id"], "present_total", f"item_id={iid} total={total:g}")
            c.commit(); c.close()
            return self.go(back, msg=f"ពិន្ទុសរុបឥឡូវគឺ {total:g}។")
        if target == "rubric":
            text = (_unlist(f.get("rubric")) or "").replace("\r", "").strip()
            if c.execute("select 1 from present_scores where item_id=?", (iid,)).fetchone():
                c.close(); return self.err(u, "មិនអាចកែលក្ខខណ្ឌបានទេ ព្រោះបានដាក់ពិន្ទុខ្លះហើយ។")
            if not parse_rubric(text):
                c.close(); return self.err(u, "ទម្រង់មិនត្រឹមត្រូវ។ ឧទាហរណ៍៖ ស្លាយ|20|g")
            c.execute("update items set rubric=? where id=?", (text, iid))
            sync_present(c)
            c.commit(); c.close()
            return self.go(back, msg="បានរក្សាទុកលក្ខខណ្ឌ។")
        group = c.execute("select * from item_groups where id=? and item_id=?", (int(target), iid)).fetchone()
        if not group:
            c.close(); return self.err(u, "រកមិនឃើញក្រុម។", 404)
        rows = get_rubric(it)
        results = []
        for m in get_group_members(c, group["id"]):
            absent = 1 if f.get(f"abs_{m['id']}") else 0
            values = []
            for i, (_, mx, k) in enumerate(rows):
                v = 0.0 if absent else to_float(f.get(f"g_{i}" if k == "g" else f"i_{m['id']}_{i}"), None)
                if v is None or v < 0 or v > mx:
                    c.close()
                    return self.err(u, f"សូមបំពេញពិន្ទុឱ្យគ្រប់ និងមិនលើសកំណត់ ({m['name']})។")
                values.append(f"{v:g}")
            results.append((iid, m["id"], f"{sum(map(float, values)):g}", json.dumps(values),
                            (_unlist(f.get(f"fb_{m['id']}")) or "")[:MAX_COMMENT], absent))
        c.executemany("insert or replace into present_scores(item_id,student_id,total,detail,feedback,absent) "
                      "values(?,?,?,?,?,?)", results)
        log_act(c, u["id"], "present_grade", f"item_id={iid} group_id={group['id']}")
        c.commit(); c.close()
        return self.go(back, msg=f"បានរក្សាទុកពិន្ទុ {group['name']}។")

    def item_groups_page(self, u, iid, qs):
        c = db()
        it = c.execute("select * from items where id=?", (iid,)).fetchone()
        if not it or not can_manage_class(c, u, it["class_id"]):
            c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
        if not it["is_group"]:
            c.close(); return self.err(u, "ធាតុនេះមិនមែនជាកិច្ចការក្រុមទេ។")
        students = c.execute(
            "select u.id,u.name from users u join enroll e on e.student_id=u.id "
            "where e.class_id=? order by u.name", (it["class_id"],)).fetchall()
        smap = {}
        for row in c.execute(
            "select igm.student_id, igm.group_id from item_group_members igm "
            "join item_groups ig on ig.id=igm.group_id where ig.item_id=?", (iid,)).fetchall():
            smap[row["student_id"]] = row["group_id"]
        groups = item_groups_list(c, iid)
        c.close()

        groups_html = ""
        unassigned_ids = [s["id"] for s in students if s["id"] not in smap]
        for g, members in groups:
            assign_opts = "".join(
                f'<label style="display:inline-block;margin-right:10px">'
                f'<input type="checkbox" name="student_id" value="{s["id"]}"> '
                f'{E(s["name"])}</label>'
                for s in students if s["id"] in unassigned_ids)
            assign_form = ""
            if assign_opts:
                assign_form = (
                    f'<form method="post" action="/item/{iid}/groups/{g["id"]}/assign" '
                    f'style="margin-top:10px">{csrf_field(u)}'
                    f'<div class="mu" style="margin-bottom:6px">ជ្រើសសិស្សដែលមិនទាន់មានក្រុម៖</div>'
                    f'{assign_opts}<br><button class="sm">បន្ថែមសិស្សទៅក្រុមនេះ</button></form>')
            remove_btns = "".join(
                f'<form method="post" action="/item/{iid}/groups/{g["id"]}/remove" '
                f'style="display:inline;margin:2px">{csrf_field(u)}'
                f'<input type="hidden" name="student_id" value="{m["id"]}">'
                f'<button class="secondary sm">{E(m["name"])} &times;</button></form>'
                for m in members)
            groups_html += (
                f'<div class="box">'
                f'<div class="row" style="justify-content:space-between">'
                f'<b>👥 {E(g["name"])}</b>'
                f'<form method="post" action="/item/{iid}/groups/{g["id"]}/delete" '
                f'style="display:inline" onsubmit="return confirm(\'លុបក្រុមនេះ?\');">'
                f'{csrf_field(u)}<button class="danger sm">លុបក្រុម</button></form></div>'
                f'<div style="margin:8px 0"><b>សមាជិក៖</b> '
                f'{remove_btns or "<span class=mu>គ្មាន</span>"}</div>'
                f'{assign_form}</div>')

        if not students:
            groups_html = (f'<div class="box bad">ថ្នាក់នេះមិនទាន់មានសិស្សទេ។ '
                           f'<a href="/class/{it["class_id"]}/students">បញ្ចូលសិស្សក្នុងថ្នាក់</a> ជាមុន។</div>') + groups_html
        new_group_form = (
            f'<form class="box" method="post" action="/item/{iid}/groups/new">{csrf_field(u)}'
            f'<b>បង្កើតក្រុមថ្មី</b>'
            f'<label>ឈ្មោះក្រុម</label>'
            f'<input type="text" name="name" placeholder="ឧ. ក្រុមទី ១" required>'
            f'<button>បង្កើតក្រុម</button></form>')

        body = (
            f'<p><a href="/item/{iid}">&larr; ត្រឡប់ទៅធាតុ</a></p>'
            f'<h1>គ្រប់គ្រងក្រុម — {E(it["title"])}</h1>'
            + (f'<div class="box"><a href="/item/{iid}/present"><button type="button">📝 ដាក់ពិន្ទុក្រុម</button></a> '
               f'<span class="mu">ពិន្ទុរបស់សមាជិកម្នាក់ៗអាចខុសគ្នា។</span></div>'
               if it["kind"] == "present" else
               '<div class="box" style="border-left:4px solid var(--a)">'
               '<b>លក្ខខណ្ឌចូល៖</b> សិស្សត្រូវតែនៅក្នុងក្រុម ដើម្បីមើល/ផ្ញើកិច្ចការនេះ។ '
               'ការផ្ញើនិងពិន្ទុត្រូវបានចែករំលែកសម្រាប់សមាជិកទាំងអស់។</div>')
            +             f'{new_group_form}'
            f'{groups_html or "<p class=mu>មិនទាន់មានក្រុមទេ។ សូមបង្កើតក្រុមខាងលើ។</p>"}')
        self.send(200, page("គ្រប់គ្រងក្រុម", body, u, qs))

    def export_csv(self, u, iid):
        c = db()
        it = c.execute("select * from items where id=?", (iid,)).fetchone()
        if not it:
            c.close(); return self.err(u, "រកមិនឃើញ។", 404)
        if not can_manage_class(c, u, it["class_id"]):
            c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
        buf = io.StringIO()
        w = csv.writer(buf)
        if it["kind"] == "quiz":
            w.writerow(["Student", "Submitted At", "Score", "Max"])
            rows = c.execute(
                "select us.name,a.submitted_at,a.score,a.max_score from quiz_attempts a "
                "join users us on us.id=a.student_id where a.item_id=? and a.submitted_at<>'' "
                "order by us.name", (iid,)).fetchall()
            for r in rows:
                w.writerow([csv_safe(r["name"]), r["submitted_at"] or "",
                            f'{r["score"]:.1f}' if r["score"] is not None else "",
                            f'{r["max_score"]:.1f}' if r["max_score"] is not None else ""])
        elif it["kind"] == "present":
            w.writerow(["Student", "Group", "Score", "Max", "Absent", "Feedback"])
            for g, members in item_groups_list(c, iid):
                for m in members:
                    r = c.execute("select * from present_scores where item_id=? and student_id=?",
                                  (iid, m["id"])).fetchone()
                    w.writerow([csv_safe(m["name"]), csv_safe(g["name"]), r["total"] if r else "",
                                it["max_score"], "yes" if r and r["absent"] else "",
                                csv_safe(r["feedback"] if r else "")])
        elif it["is_group"]:
            w.writerow(["Group", "Members", "Submitted At", "Late", "File", "Score", "Feedback"])
            for g, members in item_groups_list(c, iid):
                sub = get_group_sub(c, iid, g["id"])
                mnames = "; ".join(m["name"] for m in members)
                if sub:
                    w.writerow([csv_safe(g["name"]), csv_safe(mnames),
                                sub["at"] or "", "yes" if sub["late"] else "",
                                csv_safe(sub["fname"] or ""),
                                csv_safe(sub["score"] or ""),
                                csv_safe(sub["feedback"] or "")])
                else:
                    w.writerow([csv_safe(g["name"]), csv_safe(mnames), "", "", "", "", ""])
        else:
            w.writerow(["Student", "Submitted At", "Late", "File", "Score", "Feedback"])
            rows = c.execute(
                "select us.name,s.at,s.late,s.fname,s.score,s.feedback from subs s "
                "join users us on us.id=s.student_id where s.item_id=? "
                "and (s.group_id is null or s.group_id=0) order by us.name", (iid,)).fetchall()
            for r in rows:
                w.writerow([csv_safe(r["name"]), r["at"] or "",
                            "yes" if r["late"] else "",
                            csv_safe(r["fname"] or ""),
                            csv_safe(r["score"] or ""),
                            csv_safe(r["feedback"] or "")])
        c.close()
        self.send(200, "\ufeff" + buf.getvalue(), "text/csv; charset=utf-8",
                  [("Content-Disposition", f'attachment; filename="item_{iid}.csv"')])

    def sendfile(self, u, kind, fid, inline=False):
        c = db()
        if kind == "item":
            r = c.execute(
                "select i.*,cl.id cid from items i join classes cl on cl.id=i.class_id "
                "where i.id=?", (fid,)).fetchone()
            if not r:
                c.close(); return self.err(u, "រកមិនឃើញឯកសារ។", 404)
            if not member(c, u, r["cid"]):
                c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
            fn, fname = r["file"], (r["fname"] or r["file"])
        else:
            r = c.execute(
                "select s.*,i.class_id cid,i.is_group from subs s join items i on i.id=s.item_id "
                "where s.id=?", (fid,)).fetchone()
            if not r:
                c.close(); return self.err(u, "រកមិនឃើញឯកសារ។", 404)
            T = can_manage_class(c, u, r["cid"])
            if r["is_group"] and r["group_id"]:
                grp = get_student_group(c, r["item_id"], u["id"])
                in_group = bool(grp and grp["id"] == r["group_id"])
                if not T and not in_group and u["id"] != r["student_id"]:
                    c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
            else:
                if not T and u["id"] != r["student_id"]:
                    c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
            fn, fname = r["file"], (r["fname"] or r["file"])
        c.close()
        p = os.path.join(UP, fn or "")
        if not fn or not os.path.isfile(p):
            return self.err(u, "រកមិនឃើញឯកសារ។", 404)
        with open(p, "rb") as fh:
            data = fh.read()
        ext = file_ext(fname)
        mime = MIME_TYPES.get(ext, "application/octet-stream")
        disp = "inline" if inline else "attachment"
        self.send(200, data, mime,
                  [("Content-Disposition", f"{disp}; filename*=UTF-8''{quote(fname, safe='')}")])

    def join_page(self, u, qs):
        body = (
            f'<h1>ចូលថ្នាក់ដោយប្រើកូដ</h1>'
            f'<form class="box" method="post" action="/join" style="max-width:420px">{csrf_field(u)}'
            f'<label>កូដថ្នាក់ (៦ តួអក្សរ)</label>'
            f'<input type="text" name="code" maxlength="6" required '
            f'style="text-transform:uppercase;letter-spacing:4px;font-size:1.4rem;text-align:center">'
            f'<button>ចូលថ្នាក់</button></form>')
        self.send(200, page("ចូលថ្នាក់", body, u, qs))

    def logs_page(self, u, qs):
        c = db()
        rows = c.execute(
            "select l.*,us.name uname from activity_log l "
            "left join users us on us.id=l.user_id order by l.id desc limit 300").fetchall()
        c.close()
        trs = "".join(
            f'<tr><td>{nice(r["at"])}</td>'
            f'<td>{E(r["uname"] or "ប្រព័ន្ធ")}</td>'
            f'<td><span class="tag">{E(r["action"])}</span></td>'
            f'<td>{E(r["detail"])}</td></tr>' for r in rows)
        body = (
            f'<h1>កំណត់ហេតុប្រព័ន្ធ</h1>'
            f'<div class="tbl"><table><thead><tr>'
            f'<th>ពេលវេលា</th><th>អ្នកប្រើ</th><th>សកម្មភាព</th>'
            f'<th>ព័ត៌មានលម្អិត</th></tr></thead>'
            f'<tbody>{trs or "<tr><td colspan=4 class=mu>គ្មានកំណត់ហេតុ</td></tr>"}</tbody></table></div>')
        self.send(200, page("កំណត់ហេតុ", body, u, qs))

    def backup_page(self, u, qs):
        c = db()
        tables = c.execute(
            "select name from sqlite_master where type='table' and name not like 'sqlite_%' "
            "order by name").fetchall()
        stats = []
        for t in tables:
            n = c.execute(f"select count(*) from {t['name']}").fetchone()[0]
            stats.append((t["name"], n))
        c.close()
        trs = "".join(f'<tr><td>{E(n)}</td><td>{cnt}</td></tr>' for n, cnt in stats)
        body = (
            f'<h1>បម្រុងទុក និងស្តារ</h1>'
            f'<div class="box"><p>ទាញយក ZIP ដែលមានទាំង database និងឯកសារ uploads។</p>'
            f'<p><a href="/backup/download.zip"><button class="secondary">ទាញយក Backup ZIP</button></a></p></div>'
            f'<form class="box" method="post" action="/backup/restore" enctype="multipart/form-data">{csrf_field(u)}'
            f'<b>ស្តារពី Backup ZIP</b><p class="bad">ទិន្នន័យបច្ចុប្បន្ននឹងត្រូវជំនួស ហើយគ្រប់គ្នាត្រូវចូលម្តងទៀត។</p>'
            f'<input type="file" name="file" accept=".zip" required>'
            f'<label>វាយពាក្យ RESTORE ដើម្បីបញ្ជាក់</label><input type="text" name="confirm" required>'
            f'<button class="danger">ស្តារទិន្នន័យ</button></form>'
            f'<h2>ស្ថិតិទិន្នន័យ</h2>'
            f'<div class="tbl"><table><thead><tr><th>តារាង</th>'
            f'<th>ចំនួនកំណត់ត្រា</th></tr></thead><tbody>{trs}</tbody></table></div>')
        self.send(200, page("បម្រុងទុក", body, u, qs))

    def download_backup_zip(self, u):
        buf = io.BytesIO()
        write_backup_zip(buf)
        self.send(200, buf.getvalue(), "application/zip",
                  [("Content-Disposition", 'attachment; filename="portal_backup.zip"')])

    def export_students_csv(self, u):
        c = db()
        rows = c.execute(
            "select u.name,u.username,group_concat(c.name,'; ') cls "
            "from users u left join enroll e on e.student_id=u.id "
            "left join classes c on c.id=e.class_id "
            "where u.role='student' group by u.id order by u.name").fetchall()
        c.close()
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["Name", "Username", "Classes"])
        for r in rows:
            w.writerow([csv_safe(r["name"]), csv_safe(r["username"]), csv_safe(r["cls"] or "")])
        self.send(200, "\ufeff" + buf.getvalue(), "text/csv; charset=utf-8",
                  [("Content-Disposition", 'attachment; filename="students.csv"')])

    # ==================== POST ====================
    def _do_POST(self):
        parsed = urlparse(self.path)
        p = parsed.path

        if p == "/login":
            n = to_int(self.headers.get("Content-Length", 0), 0)
            raw = self.rfile.read(max(0, n))
            f = {k: v[0] for k, v in parse_qs(raw.decode("utf-8", "replace"),
                                               keep_blank_values=True).items()}
            return self._login(f)

        u = self.user()
        if not u:
            return self.go("/login")

        big = MAX_RESTORE_MB if p == "/backup/restore" and is_admin(u) else None
        res = self.form(big)
        if res is None:
            return self.err(u, "ទំហំធំពេក។", 413)
        f, files = res
        if not self.valid_csrf(u, f):
            return self.err(u, "សំណើមិនត្រឹមត្រូវ (CSRF)។", 403)

        if p == "/backup/restore":
            if not is_admin(u):
                return self.err(u, "គ្មានសិទ្ធិ។", 403)
            if (_unlist(f.get("confirm")) or "").strip() != "RESTORE" or "file" not in files:
                return self.err(u, "សូមជ្រើសឯកសារ ZIP ហើយវាយ RESTORE។")
            try:
                restore_backup(files["file"][1])
            except ValueError as e:
                return self.err(u, str(e))
            return self.go("/login")

        # ---------- LOGOUT ----------
        if p == "/logout":
            c = db()
            c.execute("delete from sessions where tok=?", (u["_tok"],))
            c.commit(); c.close()
            return self.send(303, "",
                             extra=[("Location", "/login"),
                                    ("Set-Cookie",
                                     "t=; Max-Age=0; Path=/; HttpOnly; SameSite=Lax")])

        # ---------- PASSWORD ----------
        if p == "/password":
            cur = _unlist(f.get("current_pw", ""))
            new = _unlist(f.get("new_pw", ""))
            conf = _unlist(f.get("confirm_pw", ""))
            if len(new) < 8:
                return self.password_page(u, "ពាក្យសម្ងាត់ថ្មីត្រូវយ៉ាងតិច ៨ តួអក្សរ។")
            if new != conf:
                return self.password_page(u, "ពាក្យសម្ងាត់ថ្មីមិនដូចគ្នា។")
            c = db()
            r = c.execute("select pw from users where id=?", (u["id"],)).fetchone()
            if not r or not chk(cur, r["pw"]):
                c.close()
                return self.password_page(u, "ពាក្យសម្ងាត់បច្ចុប្បន្នខុស។")
            c.execute("update users set pw=? where id=?", (hp(new), u["id"]))
            log_act(c, u["id"], "password_change", "")
            c.commit(); c.close()
            return self.go("/", msg="បានប្តូរពាក្យសម្ងាត់រួចរាល់។")

        # ---------- CLASS create ----------
        if p == "/class/new":
            if not is_staff(u):
                return self.err(u, "គ្មានសិទ្ធិ។", 403)
            name = (_unlist(f.get("name")) or "").strip()
            if not name:
                return self.err(u, "សូមបញ្ចូលឈ្មោះថ្នាក់។")
            c = db()
            code = gen_join_code(c)
            tid = u["id"] if u["role"] == "teacher" else 0
            c.execute("insert into classes(name,teacher_id,join_code) values(?,?,?)",
                      (name, tid, code))
            cid = c.execute("select last_insert_rowid()").fetchone()[0]
            log_act(c, u["id"], "class_create", f"class_id={cid} name={name}")
            c.commit(); c.close()
            return self.go(f"/class/{cid}")

        m = re.fullmatch(r"/class/(\d+)/delete", p)
        if m:
            cid = int(m[1])
            c = db()
            if not can_manage_class(c, u, cid):
                c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
            for it in c.execute("select id from items where class_id=?", (cid,)).fetchall():
                delete_item_data(c, it["id"])
            c.execute("delete from enroll where class_id=?", (cid,))
            c.execute("delete from class_teachers where class_id=?", (cid,))
            c.execute("delete from class_timetable where class_id=?", (cid,))
            c.execute("delete from class_posts where class_id=?", (cid,))
            c.execute("delete from attendance where class_id=?", (cid,))
            c.execute("delete from announcements where class_id=?", (cid,))
            c.execute("delete from report_notes where class_id=?", (cid,))
            c.execute("delete from classes where id=?", (cid,))
            log_act(c, u["id"], "class_delete", f"class_id={cid}")
            c.commit(); c.close()
            return self.go("/", msg="បានលុបថ្នាក់រៀន។")

        m = re.fullmatch(r"/class/(\d+)/edit", p)
        if m:
            cid = int(m[1])
            c = db()
            if not can_manage_class(c, u, cid):
                c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
            name = (_unlist(f.get("name")) or "").strip()
            tid = to_int(f.get("teacher_id"), 0)
            if not name:
                c.close(); return self.err(u, "សូមបញ្ចូលឈ្មោះ។")
            c.execute("update classes set name=?,teacher_id=? where id=?", (name, tid, cid))
            c.commit(); c.close()
            return self.go(f"/class/{cid}", msg="បានរក្សាទុក។")

        m = re.fullmatch(r"/class/(\d+)/settings", p)
        if m:
            cid = int(m[1])
            c = db()
            if not can_manage_class(c, u, cid):
                c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
            name = (_unlist(f.get("name")) or "").strip()
            if name:
                c.execute("update classes set name=? where id=?", (name, cid))
            for k in ("w_homework", "w_quiz", "w_exam", "w_present", "pass_pct"):
                v = to_float(f.get(k), None)
                if v is not None and v >= 0:
                    c.execute(f"update classes set {k}=? where id=?", (v, cid))
            c.commit(); c.close()
            return self.go(f"/class/{cid}/settings", msg="បានរក្សាទុក។")

        m = re.fullmatch(r"/class/(\d+)/settings/regen", p)
        if m:
            cid = int(m[1])
            c = db()
            if not can_manage_class(c, u, cid):
                c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
            code = gen_join_code(c)
            c.execute("update classes set join_code=? where id=?", (code, cid))
            c.commit(); c.close()
            return self.go(f"/class/{cid}/settings", msg=f"កូដថ្មី៖ {code}")

        # ---------- ITEM create ----------
        m = re.fullmatch(r"/class/(\d+)/item", p)
        if m:
            cid = int(m[1])
            c = db()
            if not can_manage_class(c, u, cid):
                c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
            kind = _unlist(f.get("kind")) or "lesson"
            if kind not in KINDS:
                kind = "lesson"
            title = (_unlist(f.get("title")) or "").strip()
            if not title:
                c.close(); return self.err(u, "សូមបញ្ចូលចំណងជើង។")
            info = _unlist(f.get("info"))
            link = safe_external_url(f.get("link_url"))
            opens = _unlist(f.get("opens")) if valid_dt(f.get("opens")) else ""
            due = _unlist(f.get("due")) if valid_dt(f.get("due")) else ""
            ms = clean_score(f.get("max_score")) or ""
            dur = to_int(f.get("duration_min"), 30) or 30
            allow_re = 1 if f.get("allow_resubmit") else 0
            pinned = 1 if f.get("pinned") else 0
            is_group = 1 if f.get("is_group") else 0
            stored = ""
            fname = ""
            if "file" in files:
                fn, data = files["file"]
                stored = save(fn, data)
                if not stored:
                    c.close(); return self.err(u, "ឯកសារមិនត្រឹមត្រូវ ឬធំពេក។")
                fname = fn
            targets = [cid]
            for k, v in f.items():
                if k.startswith("extra_c") and v:
                    try:
                        tcid = int(k[7:])
                        if tcid != cid and can_manage_class(c, u, tcid):
                            targets.append(tcid)
                    except ValueError:
                        pass
            for tcid in targets:
                # each class gets its own copy, so deleting one item keeps the others
                f_stored = stored if tcid == cid else copy_stored_file(stored)
                c.execute(
                    "insert into items(class_id,kind,title,info,file,fname,opens,due,"
                    "max_score,allow_resubmit,submissions_open,link_url,duration_min,pinned,is_group) "
                    "values(?,?,?,?,?,?,?,?,?,?,1,?,?,?,?)",
                    (tcid, kind, title, info, f_stored, fname, opens, due, ms,
                     allow_re, link, dur, pinned, is_group))
            sync_present(c)
            c.commit(); c.close()
            return self.go(f"/class/{cid}", msg="បានបង្ហោះធាតុ។")

        # ---------- ITEM edit ----------
        m = re.fullmatch(r"/item/(\d+)/edit", p)
        if m:
            iid = int(m[1])
            c = db()
            it = c.execute("select * from items where id=?", (iid,)).fetchone()
            if not it:
                c.close(); return self.err(u, "រកមិនឃើញ។", 404)
            if not can_manage_class(c, u, it["class_id"]):
                c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
            kind = _unlist(f.get("kind")) or it["kind"]
            if kind not in KINDS:
                kind = it["kind"]
            title = (_unlist(f.get("title")) or "").strip() or it["title"]
            info = _unlist(f["info"]) if "info" in f else it["info"]
            link = safe_external_url(f.get("link_url"))
            opens = _unlist(f.get("opens")) if valid_dt(f.get("opens")) else ""
            due = _unlist(f.get("due")) if valid_dt(f.get("due")) else ""
            ms = clean_score(f.get("max_score")) or ""
            dur = to_int(f.get("duration_min"), it["duration_min"]) or 30
            allow_re = 1 if f.get("allow_resubmit") else 0
            sub_open = 1 if f.get("submissions_open") else 0
            pinned = 1 if f.get("pinned") else 0
            is_group = 1 if f.get("is_group") else 0
            stored, fname = it["file"], it["fname"]
            if "file" in files:
                fn, data = files["file"]
                new = save(fn, data)
                if not new:
                    c.close(); return self.err(u, "ឯកសារមិនត្រឹមត្រូវ ឬធំពេក។")
                rm_file(it["file"])
                stored, fname = new, fn
            c.execute(
                "update items set kind=?,title=?,info=?,file=?,fname=?,opens=?,due=?,"
                "max_score=?,allow_resubmit=?,submissions_open=?,link_url=?,"
                "duration_min=?,pinned=?,is_group=? where id=?",
                (kind, title, info, stored, fname, opens, due, ms, allow_re,
                 sub_open, link, dur, pinned, is_group, iid))
            sync_present(c)
            c.commit(); c.close()
            return self.go(f"/item/{iid}", msg="បានរក្សាទុក។")

        m = re.fullmatch(r"/item/(\d+)/delete", p)
        if m:
            iid = int(m[1])
            c = db()
            it = c.execute("select * from items where id=?", (iid,)).fetchone()
            if not it:
                c.close(); return self.err(u, "រកមិនឃើញ។", 404)
            if not can_manage_class(c, u, it["class_id"]):
                c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
            cid = it["class_id"]
            delete_item_data(c, iid)
            c.commit(); c.close()
            return self.go(f"/class/{cid}", msg="បានលុបធាតុ។")

        m = re.fullmatch(r"/item/(\d+)/toggle_open", p)
        if m:
            iid = int(m[1])
            c = db()
            it = c.execute("select * from items where id=?", (iid,)).fetchone()
            if not it:
                c.close(); return self.err(u, "រកមិនឃើញ។", 404)
            if not can_manage_class(c, u, it["class_id"]):
                c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
            new_v = 0 if it["submissions_open"] else 1
            c.execute("update items set submissions_open=? where id=?", (new_v, iid))
            c.commit(); c.close()
            return self.go(f"/item/{iid}")

        m = re.fullmatch(r"/item/(\d+)/pin", p)
        if m:
            iid = int(m[1])
            c = db()
            it = c.execute("select * from items where id=?", (iid,)).fetchone()
            if not it:
                c.close(); return self.err(u, "រកមិនឃើញ។", 404)
            if not can_manage_class(c, u, it["class_id"]):
                c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
            new_v = 0 if it["pinned"] else 1
            c.execute("update items set pinned=? where id=?", (new_v, iid))
            c.commit(); c.close()
            return self.go(f"/item/{iid}")

        # ---------- ITEM submit ----------
        m = re.fullmatch(r"/item/(\d+)/submit", p)
        if m:
            iid = int(m[1])
            c = db()
            it = c.execute("select * from items where id=?", (iid,)).fetchone()
            if not it or not member(c, u, it["class_id"]):
                c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
            if it["kind"] not in ("homework", "exam", "present"):
                c.close(); return self.err(u, "ធាតុនេះមិនអាចផ្ញើបាន។")
            if not it["submissions_open"]:
                c.close(); return self.err(u, "បិទការផ្ញើ។")
            if it["opens"] and now() < it["opens"]:
                c.close(); return self.err(u, "មិនទាន់ដល់ពេលផ្ញើ។")
            is_grp = bool(it["is_group"])
            grp = None
            if is_grp:
                grp = get_student_group(c, iid, u["id"])
                if not grp:
                    c.close()
                    return self.err(u, "អ្នកមិននៅក្នុងក្រុមទេ។ សូមទាក់ទងគ្រូ។")
                existing = get_group_sub(c, iid, grp["id"])
            else:
                existing = c.execute(
                    "select * from subs where item_id=? and student_id=? "
                    "and (group_id is null or group_id=0)", (iid, u["id"])).fetchone()
            if existing and not it["allow_resubmit"]:
                c.close(); return self.err(u, "បានផ្ញើរួចហើយ។")
            if "file" not in files:
                c.close(); return self.err(u, "សូមជ្រើសឯកសារ។")
            fn, data = files["file"]
            stored = save(fn, data)
            if not stored:
                c.close(); return self.err(u, "ឯកសារមិនត្រឹមត្រូវ ឬធំពេក។")
            now_s = now()
            late = 1 if (it["due"] and now_s > it["due"]) else 0
            if existing:
                rm_file(existing["file"])
                c.execute("update subs set file=?,fname=?,at=?,late=? where id=?",
                          (stored, fn, now_s, late, existing["id"]))
            else:
                gid_val = grp["id"] if is_grp else 0
                c.execute(
                    "insert into subs(item_id,student_id,group_id,file,fname,at,late) "
                    "values(?,?,?,?,?,?,?)", (iid, u["id"], gid_val, stored, fn, now_s, late))
            log_act(c, u["id"], "submit", f"item_id={iid} group={int(is_grp)}")
            c.commit(); c.close()
            return self.go(f"/item/{iid}", msg="បានផ្ញើកិច្ចការ។")

        # ---------- ITEM grade ----------
        m = re.fullmatch(r"/item/(\d+)/grade", p)
        if m:
            iid = int(m[1])
            c = db()
            it = c.execute("select * from items where id=?", (iid,)).fetchone()
            if not it:
                c.close(); return self.err(u, "រកមិនឃើញ។", 404)
            if not can_manage_class(c, u, it["class_id"]):
                c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
            subs = c.execute("select id from subs where item_id=?", (iid,)).fetchall()
            for s in subs:
                sc_key = f"sc_{s['id']}"
                fb_key = f"fb_{s['id']}"
                if sc_key in f:
                    sc = clean_score(f[sc_key], it["max_score"])
                    if sc is None:
                        continue
                    fb = _unlist(f.get(fb_key, ""))
                    c.execute("update subs set score=?,feedback=? where id=?",
                              (sc, fb, s["id"]))
            log_act(c, u["id"], "grade", f"item_id={iid}")
            c.commit(); c.close()
            return self.go(f"/item/{iid}", msg="បានរក្សាទុកពិន្ទុ។")

        # ---------- ITEM comment ----------
        m = re.fullmatch(r"/item/(\d+)/comment", p)
        if m:
            iid = int(m[1])
            body = (_unlist(f.get("body")) or "").strip()
            if not body:
                return self.err(u, "សូមបញ្ចូលមតិ។")
            if len(body) > MAX_COMMENT:
                body = body[:MAX_COMMENT]
            c = db()
            it = c.execute("select * from items where id=?", (iid,)).fetchone()
            if not it or not member(c, u, it["class_id"]):
                c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
            c.execute("insert into comments(item_id,user_id,body,at) values(?,?,?,?)",
                      (iid, u["id"], body, now()))
            c.commit(); c.close()
            return self.go(f"/item/{iid}")

        m = re.fullmatch(r"/comment/(\d+)/delete", p)
        if m:
            cmid = int(m[1])
            c = db()
            cm = c.execute("select * from comments where id=?", (cmid,)).fetchone()
            if not cm:
                c.close(); return self.err(u, "រកមិនឃើញ។", 404)
            it = c.execute("select * from items where id=?", (cm["item_id"],)).fetchone()
            T = it and can_manage_class(c, u, it["class_id"])
            if not T and cm["user_id"] != u["id"]:
                c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
            c.execute("delete from comments where id=?", (cmid,))
            c.commit(); c.close()
            return self.go(f"/item/{cm['item_id']}")

        # ---------- QUIZ start ----------
        m = re.fullmatch(r"/item/(\d+)/quiz_start", p)
        if m:
            iid = int(m[1])
            c = db()
            it = c.execute("select * from items where id=?", (iid,)).fetchone()
            if not it or it["kind"] != "quiz":
                c.close(); return self.err(u, "រកមិនឃើញ Quiz។", 404)
            if not member(c, u, it["class_id"]):
                c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
            existing = c.execute(
                "select * from quiz_attempts where item_id=? and student_id=?",
                (iid, u["id"])).fetchone()
            if existing and existing["submitted_at"]:
                c.close(); return self.go(f"/item/{iid}", msg="បានធ្វើរួចហើយ។")
            if not existing:
                t = now()
                if (not it["submissions_open"] or (it["opens"] and t < it["opens"])
                        or (it["due"] and t > it["due"])):
                    c.close(); return self.err(u, "Quiz នេះមិនទាន់បើក ឬបានបិទហើយ។")
                c.execute(
                    "insert into quiz_attempts(item_id,student_id,answers_json,score,"
                    "max_score,started_at) values(?,?,'{}',0,0,?)",
                    (iid, u["id"], now()))
                c.commit()
            c.close()
            return self.go(f"/item/{iid}/quiz_take")

        # ---------- QUIZ submit ----------
        m = re.fullmatch(r"/item/(\d+)/quiz_submit", p)
        if m:
            iid = int(m[1])
            c = db()
            it = c.execute("select * from items where id=?", (iid,)).fetchone()
            if not it or it["kind"] != "quiz":
                c.close(); return self.err(u, "រកមិនឃើញ Quiz។", 404)
            if not member(c, u, it["class_id"]):
                c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
            att = c.execute(
                "select * from quiz_attempts where item_id=? and student_id=?",
                (iid, u["id"])).fetchone()
            if not att or att["submitted_at"]:
                c.close(); return self.go(f"/item/{iid}")
            qs_rows = c.execute("select * from quiz_questions where item_id=? order by id",
                                (iid,)).fetchall()
            score = 0.0
            max_score = 0.0
            answers = {}
            late = 1 if quiz_seconds_left(it, att) < -QUIZ_GRACE_SEC else 0
            for q in qs_rows:
                max_score += q["points"]
                chosen = _unlist(f.get(f"q_{q['id']}"))
                if q["qtype"] == "short":
                    text = str(chosen)[:200]
                    answers[str(q["id"])] = text
                    if norm_answer(text) and norm_answer(text) in map(norm_answer, q["opt_a"].split("|")):
                        score += q["points"]
                elif chosen != "":
                    try:
                        chosen_idx = int(chosen)
                        answers[str(q["id"])] = chosen_idx
                        if chosen_idx == q["correct_idx"]:
                            score += q["points"]
                    except ValueError:
                        pass
            if late:
                score = 0.0
            c.execute(
                "update quiz_attempts set answers_json=?,score=?,max_score=?,submitted_at=?,late=? "
                "where id=?",
                (json.dumps(answers), score, max_score, now(), late, att["id"]))
            log_act(c, u["id"], "quiz_submit", f"item_id={iid} score={score}/{max_score}")
            c.commit(); c.close()
            if late:
                return self.go(f"/item/{iid}", msg="ផ្ញើហួសម៉ោង ពិន្ទុមិនត្រូវបានរាប់។ សូមទាក់ទងគ្រូ។")
            return self.go(f"/item/{iid}", msg=f"បានដាក់ស្នើ! ពិន្ទុ៖ {score:.1f} / {max_score:.1f}")

        # ---------- QUIZ questions add ----------
        m = re.fullmatch(r"/item/(\d+)/quiz_questions/add", p)
        if m:
            iid = int(m[1])
            c = db()
            it = c.execute("select * from items where id=?", (iid,)).fetchone()
            if not it or not can_manage_class(c, u, it["class_id"]):
                c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
            qtype = _unlist(f.get("qtype")) or "mc"
            key = {"tf": "correct_tf", "short": "correct_short"}.get(qtype, "correct_idx")
            row, error = parse_question(
                qtype, *[_unlist(f.get(k)) for k in ("q", "opt_a", "opt_b", "opt_c", "opt_d", key, "points")])
            if error:
                c.close(); return self.err(u, error)
            insert_question(c, iid, row)
            c.commit(); c.close()
            return self.go(f"/item/{iid}/quiz_edit", msg="បានបន្ថែមសំណួរ។")

        m = re.fullmatch(r"/item/(\d+)/(quiz_import|quiz_shuffle|quiz_reset)", p)
        if m:
            iid, action = int(m[1]), m[2]
            c = db()
            it = c.execute("select * from items where id=? and kind='quiz'", (iid,)).fetchone()
            if not it or not can_manage_class(c, u, it["class_id"]):
                c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
            back, msg = f"/item/{iid}/quiz_edit", "បានរក្សាទុក។"
            if action == "quiz_shuffle":
                c.execute("update items set shuffle=? where id=?", (1 if f.get("shuffle") else 0, iid))
            elif action == "quiz_reset":
                sid = to_int(f.get("student_id"), 0)
                c.execute("delete from quiz_attempts where item_id=? and student_id=?", (iid, sid))
                log_act(c, u["id"], "quiz_reset", f"item_id={iid} student_id={sid}")
                back, msg = f"/item/{iid}", "សិស្សអាចធ្វើម្តងទៀតបាន។"
            else:
                if "file" not in files:
                    c.close(); return self.err(u, "សូមជ្រើសឯកសារ CSV។")
                try:
                    lines = list(csv.reader(io.StringIO(files["file"][1].decode("utf-8-sig"), newline="")))
                except (UnicodeDecodeError, csv.Error):
                    c.close(); return self.err(u, "សូមរក្សាទុកឯកសារជា CSV UTF-8។")
                if not lines or [x.strip().lower() for x in lines[0]] != QUIZ_CSV_HEAD:
                    c.close(); return self.err(u, "ជួរទីមួយត្រូវតែជា៖ " + ",".join(QUIZ_CSV_HEAD))
                rows, errors = [], []
                for n, line in enumerate(lines[1:], 2):
                    if not any(x.strip() for x in line):
                        continue
                    row, error = parse_question(*(line + [""] * 8)[:8])
                    if error:
                        errors.append(f"ជួរ {n}: {error}")
                    else:
                        rows.append(row)
                if errors or not rows or len(rows) > 200:
                    c.close()
                    return self.err(u, "; ".join(errors[:5]) or "ត្រូវមានសំណួរពី ១ ដល់ ២០០។")
                for row in rows:
                    insert_question(c, iid, row)
                msg = f"បាន Import {len(rows)} សំណួរ។"
            c.commit(); c.close()
            return self.go(back, msg=msg)

        m = re.fullmatch(r"/quiz_questions/(\d+)/delete", p)
        if m:
            qid = int(m[1])
            c = db()
            q = c.execute("select * from quiz_questions where id=?", (qid,)).fetchone()
            if not q:
                c.close(); return self.err(u, "រកមិនឃើញ។", 404)
            it = c.execute("select * from items where id=?", (q["item_id"],)).fetchone()
            if not it or not can_manage_class(c, u, it["class_id"]):
                c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
            c.execute("delete from quiz_questions where id=?", (qid,))
            c.commit(); c.close()
            return self.go(f"/item/{it['id']}/quiz_edit")

        m = re.fullmatch(r"/item/(\d+)/present/(rubric|total|\d+)", p)
        if m:
            return self.present_save(u, int(m[1]), m[2], f)

        # ---------- GROUPS ----------
        m = re.fullmatch(r"/item/(\d+)/groups/new", p)
        if m:
            iid = int(m[1])
            c = db()
            it = c.execute("select * from items where id=?", (iid,)).fetchone()
            if not it or not can_manage_class(c, u, it["class_id"]):
                c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
            if not it["is_group"]:
                c.close(); return self.err(u, "ធាតុនេះមិនមែនជាកិច្ចការក្រុមទេ។")
            name = (_unlist(f.get("name")) or "").strip()[:100]
            if not name:
                c.close(); return self.err(u, "សូមបញ្ចូលឈ្មោះក្រុម។")
            try:
                c.execute("insert into item_groups(item_id,name,created_at) values(?,?,?)",
                          (iid, name, now()))
                c.commit()
            except sqlite3.IntegrityError:
                c.close(); return self.err(u, "ឈ្មោះក្រុមនេះមានរួចហើយ។")
            c.close()
            return self.go(f"/item/{iid}/groups", msg="បានបង្កើតក្រុម។")

        m = re.fullmatch(r"/item/(\d+)/groups/(\d+)/assign", p)
        if m:
            iid, gid = int(m[1]), int(m[2])
            c = db()
            it = c.execute("select * from items where id=?", (iid,)).fetchone()
            if not it or not can_manage_class(c, u, it["class_id"]):
                c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
            grp = c.execute("select * from item_groups where id=? and item_id=?",
                            (gid, iid)).fetchone()
            if not grp:
                c.close(); return self.err(u, "រកមិនឃើញក្រុម។", 404)
            ids = multi(f.get("student_id"))
            added = 0
            for sid_s in ids:
                sid = to_int(sid_s)
                if not sid:
                    continue
                # Must be enrolled in class
                if not c.execute("select 1 from enroll where student_id=? and class_id=?",
                                 (sid, it["class_id"])).fetchone():
                    continue
                # Remove from any other group on this item
                c.execute(
                    "delete from item_group_members where student_id=? and group_id in "
                    "(select id from item_groups where item_id=?)", (sid, iid))
                c.execute(
                    "insert or ignore into item_group_members(group_id,student_id) values(?,?)",
                    (gid, sid))
                added += 1
            c.commit(); c.close()
            back = "present" if _unlist(f.get("back")) == "present" else "groups"
            return self.go(f"/item/{iid}/{back}", msg=f"បានបន្ថែមសិស្ស {added} នាក់។")

        m = re.fullmatch(r"/item/(\d+)/groups/(\d+)/remove", p)
        if m:
            iid, gid = int(m[1]), int(m[2])
            sid = to_int(f.get("student_id"), 0)
            c = db()
            it = c.execute("select * from items where id=?", (iid,)).fetchone()
            if not it or not can_manage_class(c, u, it["class_id"]):
                c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
            c.execute("delete from item_group_members where group_id=? and student_id=?",
                      (gid, sid))
            c.commit(); c.close()
            return self.go(f"/item/{iid}/groups")

        m = re.fullmatch(r"/item/(\d+)/groups/(\d+)/delete", p)
        if m:
            iid, gid = int(m[1]), int(m[2])
            c = db()
            it = c.execute("select * from items where id=?", (iid,)).fetchone()
            if not it or not can_manage_class(c, u, it["class_id"]):
                c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
            sub = c.execute("select * from subs where item_id=? and group_id=?",
                            (iid, gid)).fetchone()
            if sub:
                rm_file(sub["file"])
                c.execute("delete from subs where id=?", (sub["id"],))
            c.execute("delete from item_group_members where group_id=?", (gid,))
            c.execute("delete from item_groups where id=? and item_id=?", (gid, iid))
            c.commit(); c.close()
            return self.go(f"/item/{iid}/groups", msg="បានលុបក្រុម។")

        # ---------- GRADEBOOK save ----------
        m = re.fullmatch(r"/class/(\d+)/gradebook/save", p)
        if m:
            cid = int(m[1])
            c = db()
            if not can_manage_class(c, u, cid):
                c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
            subs = c.execute(
                "select s.id,s.item_id,i.max_score from subs s join items i on i.id=s.item_id "
                "where i.class_id=? and (s.group_id is null or s.group_id=0)",
                (cid,)).fetchall()
            for s in subs:
                key = f"sc_{s['id']}"
                if key not in f:
                    continue
                sc = clean_score(f[key], s["max_score"])
                if sc is None:
                    continue
                c.execute("update subs set score=? where id=?", (sc, s["id"]))
            log_act(c, u["id"], "gradebook_save", f"class_id={cid}")
            c.commit(); c.close()
            return self.go(f"/class/{cid}/gradebook", msg="បានរក្សាទុកពិន្ទុ។")

        # ---------- ATTENDANCE save ----------
        m = re.fullmatch(r"/class/(\d+)/attendance", p)
        if m:
            cid = int(m[1])
            c = db()
            if not can_manage_class(c, u, cid):
                c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
            date_q = _unlist(f.get("date", today_iso()))
            if not valid_date(date_q):
                date_q = today_iso()
            students = c.execute(
                "select u.id from users u join enroll e on e.student_id=u.id "
                "where e.class_id=?", (cid,)).fetchall()
            valid_status = {"present", "absent", "late", "excused"}
            for st in students:
                sid = st["id"]
                stv = _unlist(f.get(f"st_{sid}", "present"))
                if stv not in valid_status:
                    stv = "present"
                note = (_unlist(f.get(f"note_{sid}", "")) or "")[:200]
                c.execute(
                    "insert or replace into attendance(class_id,student_id,date,status,note) "
                    "values(?,?,?,?,?)", (cid, sid, date_q, stv, note))
            c.commit(); c.close()
            return self.go(f"/class/{cid}/attendance?date={date_q}", msg="បានរក្សាទុកវត្តមាន។")

        # ---------- TIMETABLE ----------
        m = re.fullmatch(r"/class/(\d+)/timetable/add", p)
        if m:
            cid = int(m[1])
            c = db()
            if not can_manage_class(c, u, cid):
                c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
            day_idx = to_int(f.get("day_idx"), 0)
            if day_idx is None or day_idx < 0 or day_idx > 6:
                day_idx = 0
            st_t = (_unlist(f.get("start_time")) or "").strip()
            en_t = (_unlist(f.get("end_time")) or "").strip()
            if not valid_time(st_t) or not valid_time(en_t):
                c.close(); return self.err(u, "ម៉ោងមិនត្រឹមត្រូវ (HH:MM)។")
            subj = (_unlist(f.get("subject")) or "").strip()
            if not subj:
                c.close(); return self.err(u, "សូមបញ្ចូលមុខវិជ្ជា។")
            room = (_unlist(f.get("room")) or "").strip()[:100]
            c.execute(
                "insert into class_timetable(class_id,day_idx,start_time,end_time,subject,room) "
                "values(?,?,?,?,?,?)", (cid, day_idx, st_t, en_t, subj, room))
            c.commit(); c.close()
            return self.go(f"/class/{cid}/calendar", msg="បានបន្ថែមម៉ោងរៀន។")

        m = re.fullmatch(r"/class/(\d+)/timetable/(\d+)/delete", p)
        if m:
            cid, tid = int(m[1]), int(m[2])
            c = db()
            if not can_manage_class(c, u, cid):
                c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
            c.execute("delete from class_timetable where id=? and class_id=?", (tid, cid))
            c.commit(); c.close()
            return self.go(f"/class/{cid}/calendar")

        # ---------- DISCUSSION ----------
        m = re.fullmatch(r"/class/(\d+)/discussion/new", p)
        if m:
            cid = int(m[1])
            body = (_unlist(f.get("body")) or "").strip()
            if not body:
                return self.err(u, "សូមបញ្ចូលខ្លឹមសារ។")
            c = db()
            if not member(c, u, cid):
                c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
            c.execute("insert into class_posts(class_id,user_id,body,at) values(?,?,?,?)",
                      (cid, u["id"], body[:MAX_COMMENT], now()))
            c.commit(); c.close()
            return self.go(f"/class/{cid}/discussion")

        m = re.fullmatch(r"/class/(\d+)/discussion/(\d+)/reply", p)
        if m:
            cid, pid = int(m[1]), int(m[2])
            body = (_unlist(f.get("body")) or "").strip()
            if not body:
                return self.err(u, "សូមបញ្ចូលខ្លឹមសារ។")
            c = db()
            if not member(c, u, cid):
                c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
            p_row = c.execute("select * from class_posts where id=? and class_id=?",
                              (pid, cid)).fetchone()
            if not p_row:
                c.close(); return self.err(u, "រកមិនឃើញ។", 404)
            if p_row["locked"] and not can_manage_class(c, u, cid):
                c.close(); return self.err(u, "ប្រកាសនេះបានចាក់សោ។", 403)
            c.execute("insert into class_post_replies(post_id,user_id,body,at) values(?,?,?,?)",
                      (pid, u["id"], body[:MAX_COMMENT], now()))
            c.commit(); c.close()
            return self.go(f"/class/{cid}/discussion")

        m = re.fullmatch(r"/class/(\d+)/discussion/(\d+)/pin", p)
        if m:
            cid, pid = int(m[1]), int(m[2])
            c = db()
            if not can_manage_class(c, u, cid):
                c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
            p_row = c.execute("select * from class_posts where id=? and class_id=?",
                              (pid, cid)).fetchone()
            if p_row:
                c.execute("update class_posts set pinned=? where id=?",
                          (0 if p_row["pinned"] else 1, pid))
                c.commit()
            c.close()
            return self.go(f"/class/{cid}/discussion")

        m = re.fullmatch(r"/class/(\d+)/discussion/(\d+)/lock", p)
        if m:
            cid, pid = int(m[1]), int(m[2])
            c = db()
            if not can_manage_class(c, u, cid):
                c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
            p_row = c.execute("select * from class_posts where id=? and class_id=?",
                              (pid, cid)).fetchone()
            if p_row:
                c.execute("update class_posts set locked=? where id=?",
                          (0 if p_row["locked"] else 1, pid))
                c.commit()
            c.close()
            return self.go(f"/class/{cid}/discussion")

        m = re.fullmatch(r"/class/(\d+)/discussion/(\d+)/delete", p)
        if m:
            cid, pid = int(m[1]), int(m[2])
            c = db()
            if not member(c, u, cid):
                c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
            p_row = c.execute("select * from class_posts where id=? and class_id=?",
                              (pid, cid)).fetchone()
            if not p_row:
                c.close(); return self.err(u, "រកមិនឃើញ។", 404)
            if not can_manage_class(c, u, cid) and p_row["user_id"] != u["id"]:
                c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
            c.execute("delete from class_post_replies where post_id=?", (pid,))
            c.execute("delete from class_posts where id=?", (pid,))
            c.commit(); c.close()
            return self.go(f"/class/{cid}/discussion")

        # ---------- CLASS STUDENTS ----------
        m = re.fullmatch(r"/class/(\d+)/students/add", p)
        if m:
            cid = int(m[1])
            c = db()
            if not can_manage_class(c, u, cid):
                c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
            ids = multi(f.get("student_id"))
            added = 0
            for sid_s in ids:
                sid = to_int(sid_s)
                if not sid:
                    continue
                stu = c.execute("select id from users where id=? and role='student'",
                                (sid,)).fetchone()
                if stu:
                    try:
                        c.execute(
                            "insert or ignore into enroll(student_id,class_id) values(?,?)",
                            (sid, cid))
                        added += 1
                    except Exception:
                        pass
            c.commit(); c.close()
            return self.go(f"/class/{cid}/students", msg=f"បានបន្ថែមសិស្ស {added} នាក់។")

        m = re.fullmatch(r"/class/(\d+)/students/remove", p)
        if m:
            cid = int(m[1])
            c = db()
            if not can_manage_class(c, u, cid):
                c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
            sid = to_int(f.get("student_id"), 0)
            c.execute("delete from enroll where student_id=? and class_id=?", (sid, cid))
            c.commit(); c.close()
            return self.go(f"/class/{cid}/students", msg="បានដកសិស្ស។")

        m = re.fullmatch(r"/class/(\d+)/students/new", p)
        if m:
            cid = int(m[1])
            c = db()
            if not can_manage_class(c, u, cid):
                c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
            name = (_unlist(f.get("name")) or "").strip()
            un = (_unlist(f.get("username")) or "").strip()
            pw = _unlist(f.get("password"))
            if not name or not un or len(pw) < 8:
                c.close()
                return self.err(u, "សូមបំពេញឈ្មោះ, username និងពាក្យសម្ងាត់ (៨+ តួ)។")
            if c.execute("select 1 from users where username=?", (un,)).fetchone():
                c.close(); return self.err(u, "Username មានរួចហើយ។")
            c.execute("insert into users(name,role,username,pw) values(?,'student',?,?)",
                      (name, un, hp(pw)))
            sid = c.execute("select last_insert_rowid()").fetchone()[0]
            c.execute("insert into enroll(student_id,class_id) values(?,?)", (sid, cid))
            log_act(c, u["id"], "student_create", f"username={un} class_id={cid}")
            c.commit(); c.close()
            return self.go(f"/class/{cid}/students", msg=f"បានបង្កើតសិស្ស៖ {name} ({un})")

        m = re.fullmatch(r"/class/(\d+)/students/import", p)
        if m:
            cid = int(m[1])
            c = db()
            if not can_manage_class(c, u, cid):
                c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
            lines = (_unlist(f.get("bulk_lines")) or "").splitlines()
            added = skipped = 0
            for line in lines:
                line = line.strip()
                if not line:
                    continue
                parts = [p.strip() for p in line.split(",")]
                if len(parts) < 3:
                    skipped += 1; continue
                name, un, pw = parts[0], parts[1], parts[2]
                if len(pw) < 8 or c.execute("select 1 from users where username=?",
                                             (un,)).fetchone():
                    skipped += 1; continue
                try:
                    c.execute("insert into users(name,role,username,pw) values(?,'student',?,?)",
                              (name, un, hp(pw)))
                    sid = c.execute("select last_insert_rowid()").fetchone()[0]
                    c.execute(
                        "insert or ignore into enroll(student_id,class_id) values(?,?)",
                        (sid, cid))
                    added += 1
                except Exception:
                    skipped += 1
            c.commit(); c.close()
            return self.go(f"/class/{cid}/students",
                           msg=f"នាំចូលបាន {added} នាក់ · រំលង {skipped}។")

        # ---------- REPORT NOTE ----------
        m = re.fullmatch(r"/class/(\d+)/report/(\d+)/note", p)
        if m:
            cid, sid = int(m[1]), int(m[2])
            c = db()
            if not can_manage_class(c, u, cid):
                c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
            body = (_unlist(f.get("body")) or "").strip()[:2000]
            c.execute(
                "insert or replace into report_notes(class_id,student_id,body,at) "
                "values(?,?,?,?)", (cid, sid, body, now()))
            c.commit(); c.close()
            return self.go(f"/class/{cid}/report/{sid}", msg="បានរក្សាទុកមតិ។")

        # ---------- ANNOUNCEMENTS ----------
        if p == "/announcements":
            if not is_staff(u):
                return self.err(u, "គ្មានសិទ្ធិ។", 403)
            cid = to_int(f.get("class_id"), 0) or 0
            title = (_unlist(f.get("title")) or "").strip()
            body = (_unlist(f.get("body")) or "").strip()
            if not title or not body:
                return self.err(u, "សូមបំពេញចំណងជើង និងខ្លឹមសារ។")
            c = db()
            if cid and not is_admin(u) and not member(c, u, cid):
                c.close()
                return self.err(u, "គ្មានសិទ្ធិសម្រាប់ថ្នាក់នេះ។", 403)
            c.execute(
                "insert into announcements(class_id,title,body,author_id,at) values(?,?,?,?,?)",
                (cid, title, body, u["id"], now()))
            log_act(c, u["id"], "announcement", f"class_id={cid} title={title}")
            c.commit(); c.close()
            return self.go("/announcements", msg="បានផ្សព្វផ្សាយ។")

        m = re.fullmatch(r"/announcements/(\d+)/delete", p)
        if m:
            aid = int(m[1])
            c = db()
            if not is_staff(u):
                c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
            a = c.execute("select * from announcements where id=?", (aid,)).fetchone()
            if a and not is_admin(u) and a["class_id"] and not member(c, u, a["class_id"]):
                c.close(); return self.err(u, "គ្មានសិទ្ធិ។", 403)
            c.execute("delete from announcements where id=?", (aid,))
            c.commit(); c.close()
            return self.go("/announcements")

        # ---------- STUDENTS (admin/teacher) ----------
        if p == "/students":
            if not is_staff(u):
                return self.err(u, "គ្មានសិទ្ធិ។", 403)
            c = db()
            name = (_unlist(f.get("name")) or "").strip()
            un = (_unlist(f.get("username")) or "").strip()
            pw = _unlist(f.get("password"))
            if not un:
                c.close(); return self.err(u, "សូមបញ្ចូល username។")
            existing = c.execute("select * from users where username=?", (un,)).fetchone()
            if existing:
                if existing["role"] != "student":
                    c.close(); return self.err(u, "Username នេះជារបស់គ្រូ។")
                if name:
                    c.execute("update users set name=? where id=?", (name, existing["id"]))
                if pw:
                    if len(pw) < 8:
                        c.close(); return self.err(u, "ពាក្យសម្ងាត់ ៨+ តួ។")
                    c.execute("update users set pw=? where id=?", (hp(pw), existing["id"]))
                sid = existing["id"]
            else:
                if not name or len(pw) < 8:
                    c.close()
                    return self.err(u, "សូមបំពេញឈ្មោះ និងពាក្យសម្ងាត់ (៨+ តួ)។")
                c.execute("insert into users(name,role,username,pw) values(?,'student',?,?)",
                          (name, un, hp(pw)))
                sid = c.execute("select last_insert_rowid()").fetchone()[0]
            for k, v in f.items():
                if k.startswith("c") and v:
                    try:
                        cid = int(k[1:])
                    except ValueError:
                        continue
                    if cid:
                        c.execute(
                            "insert or ignore into enroll(student_id,class_id) values(?,?)",
                            (sid, cid))
            c.commit(); c.close()
            return self.go("/students", msg="បានរក្សាទុកសិស្ស។")

        if p == "/students/bulk":
            if not is_staff(u):
                return self.err(u, "គ្មានសិទ្ធិ។", 403)
            c = db()
            lines = (_unlist(f.get("bulk_lines")) or "").splitlines()
            cids = []
            for k, v in f.items():
                if k.startswith("c") and v:
                    try:
                        cids.append(int(k[1:]))
                    except ValueError:
                        pass
            added = skipped = 0
            for line in lines:
                line = line.strip()
                if not line:
                    continue
                parts = [x.strip() for x in line.split(",")]
                if len(parts) < 3:
                    skipped += 1; continue
                name, un, pw = parts[0], parts[1], parts[2]
                if len(pw) < 8 or c.execute("select 1 from users where username=?",
                                             (un,)).fetchone():
                    skipped += 1; continue
                try:
                    c.execute("insert into users(name,role,username,pw) values(?,'student',?,?)",
                              (name, un, hp(pw)))
                    sid = c.execute("select last_insert_rowid()").fetchone()[0]
                    for cid in cids:
                        c.execute(
                            "insert or ignore into enroll(student_id,class_id) values(?,?)",
                            (sid, cid))
                    added += 1
                except Exception:
                    skipped += 1
            c.commit(); c.close()
            return self.go("/students", msg=f"បន្ថែម {added} នាក់ · រំលង {skipped}។")

        if p == "/students/unenroll":
            if not is_staff(u):
                return self.err(u, "គ្មានសិទ្ធិ។", 403)
            sid = to_int(f.get("student_id"), 0)
            cid = to_int(f.get("class_id"), 0)
            c = db()
            c.execute("delete from enroll where student_id=? and class_id=?", (sid, cid))
            c.commit(); c.close()
            return self.go("/students")

        m = re.fullmatch(r"/students/(\d+)/delete", p)
        if m:
            sid = int(m[1])
            if not is_staff(u):
                return self.err(u, "គ្មានសិទ្ធិ។", 403)
            c = db()
            r = c.execute("select * from users where id=? and role='student'",
                          (sid,)).fetchone()
            if not r:
                c.close(); return self.err(u, "រកមិនឃើញសិស្ស។", 404)
            for s in c.execute("select file from subs where student_id=?", (sid,)).fetchall():
                rm_file(s["file"])
            c.execute("delete from subs where student_id=?", (sid,))
            c.execute("delete from quiz_attempts where student_id=?", (sid,))
            c.execute("delete from present_scores where student_id=?", (sid,))
            c.execute("delete from item_views where student_id=?", (sid,))
            c.execute("delete from enroll where student_id=?", (sid,))
            c.execute("delete from attendance where student_id=?", (sid,))
            c.execute("delete from report_notes where student_id=?", (sid,))
            c.execute("delete from item_group_members where student_id=?", (sid,))
            c.execute("delete from sessions where user_id=?", (sid,))
            c.execute("delete from users where id=?", (sid,))
            log_act(c, u["id"], "student_delete", f"id={sid}")
            c.commit(); c.close()
            return self.go("/students", msg="បានលុបសិស្ស។")

        # ---------- STUDENT EDIT (rename) ----------
        m = re.fullmatch(r"/students/(\d+)/edit", p)
        if m:
            sid = int(m[1])
            if not is_staff(u):
                return self.err(u, "គ្មានសិទ្ធិ។", 403)
            c = db()
            stu = c.execute("select * from users where id=? and role='student'",
                            (sid,)).fetchone()
            if not stu:
                c.close(); return self.err(u, "រកមិនឃើញសិស្ស។", 404)
            name = (_unlist(f.get("name")) or "").strip()
            pw = (_unlist(f.get("password")) or "").strip()
            if not name:
                c.close(); return self.err(u, "សូមបញ្ចូលឈ្មោះ។")
            c.execute("update users set name=? where id=?", (name, sid))
            if pw:
                if len(pw) < 8:
                    c.close(); return self.err(u, "ពាក្យសម្ងាត់ ៨+ តួ។")
                c.execute("update users set pw=? where id=?", (hp(pw), sid))
            c.execute("delete from enroll where student_id=?", (sid,))
            for k, v in f.items():
                if k.startswith("c") and v:
                    try:
                        cid = int(k[1:])
                    except ValueError:
                        continue
                    if cid:
                        c.execute(
                            "insert or ignore into enroll(student_id,class_id) values(?,?)",
                            (sid, cid))
            log_act(c, u["id"], "student_edit", f"id={sid} name={name}")
            c.commit(); c.close()
            back = _unlist(f.get("back")) or "/students"
            if not back.startswith("/"):
                back = "/students"
            return self.go(back, msg="បានកែប្រែសិស្ស។")

        # ---------- TEACHERS (admin) ----------
        if p == "/teachers":
            if not is_admin(u):
                return self.err(u, "គ្មានសិទ្ធិ។", 403)
            c = db()
            name = (_unlist(f.get("name")) or "").strip()
            un = (_unlist(f.get("username")) or "").strip()
            pw = _unlist(f.get("password"))
            role = _unlist(f.get("role")) or "teacher"
            if role not in ("teacher", "admin"):
                role = "teacher"
            if not name or not un or len(pw) < 8:
                c.close()
                return self.err(u, "សូមបំពេញឈ្មោះ, username, ពាក្យសម្ងាត់ (៨+ តួ)។")
            if c.execute("select 1 from users where username=?", (un,)).fetchone():
                c.close(); return self.err(u, "Username មានរួច។")
            c.execute("insert into users(name,role,username,pw) values(?,?,?,?)",
                      (name, role, un, hp(pw)))
            tid = c.execute("select last_insert_rowid()").fetchone()[0]
            for k, v in f.items():
                if k.startswith("c") and v:
                    try:
                        cid = int(k[1:])
                    except ValueError:
                        continue
                    if cid:
                        c.execute(
                            "insert or ignore into class_teachers(class_id,teacher_id) values(?,?)",
                            (cid, tid))
            log_act(c, u["id"], "teacher_create", f"username={un} role={role}")
            c.commit(); c.close()
            return self.go("/teachers", msg="បានបន្ថែមគ្រូ។")

        m = re.fullmatch(r"/teachers/(\d+)/delete", p)
        if m:
            tid = int(m[1])
            if not is_admin(u):
                return self.err(u, "គ្មានសិទ្ធិ។", 403)
            if tid == u["id"]:
                return self.err(u, "មិនអាចលុបខ្លួនឯងបានទេ។")
            c = db()
            c.execute("delete from class_teachers where teacher_id=?", (tid,))
            c.execute("update classes set teacher_id=0 where teacher_id=?", (tid,))
            c.execute("delete from sessions where user_id=?", (tid,))
            c.execute("delete from users where id=? and role in ('teacher','admin')", (tid,))
            log_act(c, u["id"], "teacher_delete", f"id={tid}")
            c.commit(); c.close()
            return self.go("/teachers", msg="បានលុបគ្រូ។")

        # ---------- SETTINGS (admin) ----------
        if p == "/settings":
            if not is_admin(u):
                return self.err(u, "គ្មានសិទ្ធិ។", 403)
            c = db()
            sn = (_unlist(f.get("school_name")) or "").strip()
            if sn:
                set_setting(c, "school_name", sn[:200])
            logo = safe_external_url(f.get("school_logo"))
            set_setting(c, "school_logo", logo[:500])
            days = to_int(f.get("session_days"), 30) or 30
            days = max(1, min(365, days))
            set_setting(c, "session_days", str(days))
            mmb = to_int(f.get("max_mb"), MAX_MB) or MAX_MB
            mmb = max(1, min(200, mmb))
            set_setting(c, "max_mb", str(mmb))
            log_act(c, u["id"], "settings_save", "")
            c.commit(); c.close()
            return self.go("/settings", msg="បានរក្សាទុកការកំណត់។")

        # ---------- JOIN CLASS ----------
        if p == "/join":
            code = (_unlist(f.get("code")) or "").strip().upper()
            if not code:
                return self.err(u, "សូមបញ្ចូលកូដ។")
            c = db()
            cl = c.execute("select * from classes where join_code=?", (code,)).fetchone()
            if not cl:
                c.close()
                return self.go("/join", msg="រកមិនឃើញកូដថ្នាក់នេះទេ។")
            c.execute("insert or ignore into enroll(student_id,class_id) values(?,?)",
                      (u["id"], cl["id"]))
            log_act(c, u["id"], "join_class", f"class_id={cl['id']} code={code}")
            c.commit(); c.close()
            return self.go(f"/class/{cl['id']}", msg=f"បានចូលថ្នាក់ {cl['name']}។")

        self.err(u, "សកម្មភាពនេះមិនត្រូវបានគាំទ្រទេ។", 404)

    def _login(self, f):
        username = (_unlist(f.get("username")) or "").strip()
        password = _unlist(f.get("password")) or ""
        if not username or not password:
            return self.send(200, login_page("សូមបញ្ចូលឈ្មោះ និងពាក្យសម្ងាត់។"))
        now_ts = time.time()
        fails = [t for t in FAILED_LOGINS.get(username, []) if now_ts - t < 900]
        if len(fails) >= 5:
            return self.send(200, login_page("ព្យាយាមច្រើនពេក។ សូមរង់ចាំ ១៥ នាទី។"))
        c = db()
        r = c.execute("select * from users where username=?", (username,)).fetchone()
        if not r or not chk(password, r["pw"]):
            c.close()
            fails.append(now_ts)
            FAILED_LOGINS[username] = fails
            return self.send(200, login_page("ឈ្មោះអ្នកប្រើ ឬពាក្យសម្ងាត់ខុស។"))
        tok = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(16)
        th = tok_hash(tok)
        c.execute("insert into sessions(tok,user_id,csrf,last_used) values(?,?,?,?)",
                  (th, r["id"], csrf, now()))
        log_act(c, r["id"], "login", "")
        c.commit(); c.close()
        FAILED_LOGINS.pop(username, None)
        cookie = f"t={tok}; HttpOnly; SameSite=Lax; Path=/"
        if HTTPS_MODE:
            cookie += "; Secure"
        self.send(303, "", extra=[("Location", "/"), ("Set-Cookie", cookie)])


# ============== Main ==============
def main():
    # hosts such as Render pass the port in the PORT environment variable
    port = to_int(os.environ.get("PORT"), 8000)
    if len(sys.argv) > 1:
        p = to_int(sys.argv[1])
        if p:
            port = p
    init()
    srv = ThreadingHTTPServer(("0.0.0.0", port), H)
    print(f"Student Portal running at http://0.0.0.0:{port}/", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down...", flush=True)
        srv.shutdown()


if __name__ == "__main__":
    main()
