#!/usr/bin/env python3
"""Student portal. Run: python3 app.py [port]   (Python 3.8+, nothing to install)"""
import os, re, sys, csv, io, json, base64, time, hmac, uuid, html, sqlite3, secrets, hashlib, zipfile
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
KINDS = {"lesson": "មេរៀន", "homework": "កិច្ចការផ្ទះ", "exam": "ប្រឡង"}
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


def to_int(val, default=None):
    try:
        s = ("" if val is None else str(val)).strip()
        if not s:
            return default
        return int(s)
    except (ValueError, TypeError):
        return default


def tok_hash(tok):
    return hashlib.sha256(tok.encode()).hexdigest()


def csv_safe(v):
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in "=+-@" else s


def valid_dt(s):
    return bool(re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}", s or ""))


def safe_external_url(u):
    s = (u or "").strip()
    if not s:
        return ""
    low = s.lower()
    if low.startswith("https://"):
        return s
    if low.startswith("http://"):
        if HTTPS_MODE:
            return ""
        return s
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


def hp(p, salt=None, iters=200000):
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
        # legacy format: salt$hash (100000 iters, 8-byte salt)
        salt = parts[0]
        return hmac.compare_digest(
            salt + "$" + hashlib.pbkdf2_hmac("sha256", p.encode(), salt.encode(), 100000).hex(), h)
    return False


def ensure_col(c, table, col, col_def):
    cols = [r["name"] for r in c.execute(f"pragma table_info({table})").fetchall()]
    if col not in cols:
        c.execute(f"alter table {table} add column {col} {col_def}")


def log_act(c, user_id, action, detail=""):
    try:
        c.execute("insert into activity_log(user_id,action,detail,at) values(?,?,?,?)",
                  (user_id, action, detail[:300], now()))
    except Exception:
        pass


def init():
    c = db()
    c.executescript("""
create table if not exists users(id integer primary key,name text,role text,username text unique,pw text);
create table if not exists classes(id integer primary key,name text);
create table if not exists enroll(student_id int,class_id int,primary key(student_id,class_id));
create table if not exists items(id integer primary key,class_id int,kind text,title text,info text,file text,fname text,opens text,due text,max_score text,allow_resubmit int default 0,submissions_open int default 1,link_url text default '');
create table if not exists subs(id integer primary key,item_id int,student_id int,file text,fname text,at text,late int,score text,feedback text,unique(item_id,student_id));
create table if not exists sessions(tok text primary key,user_id int,csrf text,last_used text default '');
create table if not exists item_views(item_id int,student_id int,viewed_at text,primary key(item_id,student_id));
create table if not exists comments(id integer primary key,item_id int,user_id int,body text,at text);
create table if not exists activity_log(id integer primary key,user_id int,action text,detail text,at text);
""")
    ensure_col(c, "items", "allow_resubmit", "int default 0")
    ensure_col(c, "items", "submissions_open", "int default 1")
    ensure_col(c, "items", "link_url", "text default ''")
    ensure_col(c, "sessions", "csrf", "text default ''")
    ensure_col(c, "sessions", "last_used", "text default ''")
    # prune sessions idle > 30 days
    try:
        cutoff = (datetime.now(TZ) - timedelta(days=30)).strftime("%Y-%m-%dT%H:%M")
        c.execute("delete from sessions where last_used<>'' and last_used<?", (cutoff,))
    except Exception:
        pass
    if not c.execute("select 1 from users").fetchone():
        pw = (os.environ.get("TEACHER_INIT_PW") or "").strip()
        if not pw:
            pw = secrets.token_urlsafe(10)
            print("\n" + "=" * 70, file=sys.stderr, flush=True)
            print("FIRST RUN: Teacher account created.", file=sys.stderr, flush=True)
            print("  Username: teacher", file=sys.stderr, flush=True)
            print(f"  Password: {pw}", file=sys.stderr, flush=True)
            print("  SAVE THIS NOW — it will not be shown again.", file=sys.stderr, flush=True)
            print("  To set your own: TEACHER_INIT_PW=yourpass python3 app.py", file=sys.stderr, flush=True)
            print("=" * 70 + "\n", file=sys.stderr, flush=True)
        c.execute("insert into users(name,role,username,pw) values('គ្រូបង្រៀន','teacher','teacher',?)", (hp(pw),))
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
            f'<b>មើលលើគេហទំព័រ (View on web)</b><div class="row">{size_btns}</div></div><div id="pv-wrap">{media}</div></div>')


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
.nav-links > .nav-theme{border:1px solid var(--ln);color:var(--a)}
.nav-links > .nav-logout{color:var(--bad)}
.nav-links > .nav-logout:hover{background:rgba(181,68,110,.08);border-color:rgba(181,68,110,.3);color:var(--bad)}
main{max-width:960px;margin:0 auto;padding:24px 16px 84px}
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
input[type=text],input[type=password],input[type=url],textarea,select{width:100%}textarea{min-height:84px}
input[type=checkbox]{width:auto;accent-color:var(--a)}
button{background:var(--a);color:#fff;border:0;cursor:pointer;padding:8px 16px;margin-top:10px;border-radius:6px}
button:hover{opacity:.92}button:disabled{opacity:.55;cursor:not-allowed}
button.danger{background:var(--bad)}button.warn{background:var(--warn);color:#fff}
button.secondary{background:transparent;color:var(--a);border:1px solid var(--ln)}
button.sm{padding:5px 10px;margin-top:0;font-size:.84rem}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}.row input[type=text]{flex:1;min-width:150px}.row button{margin:0}
table{width:100%;border-collapse:collapse;background:var(--s);border:1px solid var(--ln);border-radius:10px;overflow:hidden}
td,th{padding:9px 12px;border-top:1px solid var(--ln);text-align:left;vertical-align:top;font-size:.94rem}
th{color:var(--mu);font-weight:600;border-top:0;background:rgba(127,127,127,.04)}
.tbl{overflow-x:auto}
.tag{display:inline-block;font-size:.8rem;border:1px solid var(--ln);border-radius:999px;padding:1px 9px;color:var(--mu);background:var(--bg)}
.badge-new{display:inline-block;font-size:.76rem;padding:1px 8px;border-radius:999px;background:var(--a);color:#fff;margin-left:6px}
.ok{color:var(--ok)}.bad{color:var(--bad)}.warn-txt{color:var(--warn)}
td input[type=text]{width:auto;min-width:75px}
.comment-item{padding:10px 0;border-top:1px solid var(--ln)}.comment-item:first-child{border-top:0;padding-top:0}
.top-btn{position:fixed;right:18px;bottom:18px;z-index:25;border-radius:999px;padding:8px 14px;margin:0;box-shadow:0 4px 12px rgba(0,0,0,.15)}
:focus-visible{outline:3px solid var(--a);outline-offset:2px}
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


def page(title, body, u=None, qs=None):
         if u:
        extra_nav = ""
        if u["role"] == "teacher":
            extra_nav = (
                '<a href="/students">សិស្ស</a>'
                '<a href="/backup">បម្រុងទុក</a>'
                '<a href="/logs">កំណត់ហេតុ</a>'
            )
        who = (
            '<div class="nav-links">'
            f'<span class="nav-user">{E(u["name"])}</span>'
            '<span class="nav-divider"></span>'
            f'{extra_nav}'
            '<a href="/password">ប្តូរពាក្យសម្ងាត់</a>'
            '<button type="button" class="nav-theme" onclick="toggleTheme()">ពន្លឺ / ងងឹត</button>'
            '<a href="/logout" class="nav-logout">ចាកចេញ</a>'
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
            f'<meta name="viewport" content="width=device-width,initial-scale=1"><title>{E(title)}</title>'
            f'<link rel="stylesheet" href="/static/app.css">{THEME_BOOTSTRAP}</head><body>'
            f'<header><a class="brand" href="/">ប្រព័ន្ធគ្រប់គ្រងថ្នាក់រៀន</a>{who}</header>'
            f'<main>{bn}{body}</main>{top_btn}'
            f'<script src="/static/app.js"></script></body></html>')


def login_page(msg=""):
    m = f'<p class="bad">{E(msg)}</p>' if msg else ""
    return page("ចូលប្រើប្រាស់", f'<h1>ចូលប្រើប្រាស់</h1>{m}<form class="box" method="post" action="/login" style="max-width:380px">'
                '<label>ឈ្មោះអ្នកប្រើ (Username)</label><input type="text" name="username" autocomplete="username" required autofocus>'
                '<label>ពាក្យសម្ងាត់ (Password)</label><input type="password" name="password" autocomplete="current-password" required>'
                '<button>ចូលប្រើ</button></form>')


def member(c, u, cid):
    if u["role"] == "teacher":
        return bool(c.execute("select 1 from classes where id=?", (cid,)).fetchone())
    return bool(c.execute("select 1 from enroll where student_id=? and class_id=?", (u["id"], cid)).fetchone())


def fmt_score(score, max_score):
    sc = (score or "").strip()
    mx = (max_score or "").strip()
    if sc and mx:
        return f"{E(sc)} / {E(mx)}"
    if sc:
        return E(sc)
    return ""


def status(s, max_score=""):
    if not s or not s["id"]:
        return '<span class="mu">មិនទាន់ផ្ញើ</span>'
    t = '<span class="bad">ផ្ញើយឺតកំណត់</span>' if s["late"] else '<span class="ok">បានផ្ញើរួច</span>'
    sc = fmt_score(s["score"], max_score)
    if sc:
        t += f' &middot; ពិន្ទុ៖ <b>{sc}</b>'
    return t


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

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
        if self.close_connection:
            self.send_header("Connection", "close")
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
            if n <= 1024 * 1024 * 1024:
                while n > 0:
                    n -= len(self.rfile.read(min(n, 1024 * 1024)))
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

    # ---------- GET ----------
    def do_GET(self):
        parsed = urlparse(self.path)
        p = parsed.path
        qs = parse_qs(parsed.query)
        # static assets (no auth)
        if p == "/static/app.css":
            return self.send(200, CSS, "text/css; charset=utf-8",
                             [("Cache-Control", "public, max-age=86400")])
        if p == "/static/app.js":
            return self.send(200, UI_JS, "application/javascript; charset=utf-8",
                             [("Cache-Control", "public, max-age=86400")])
        if p == "/login":
            return self.send(200, login_page())
        if p == "/logout":
            ck = SimpleCookie(self.headers.get("Cookie", ""))
            if "t" in ck:
                c = db(); c.execute("delete from sessions where tok=?", (tok_hash(ck["t"].value),)); c.commit(); c.close()
            return self.go("/login", [("Set-Cookie", "t=; Max-Age=0; Path=/")])
        u = self.user()
        if not u:
            return self.go("/login")
        if p == "/":
            return self.home(u, qs)
        if p == "/password":
            return self.password_page(u, qs=qs)
        if p == "/students" and u["role"] == "teacher":
            return self.students(u, qs)
        if p == "/students/export.csv" and u["role"] == "teacher":
            return self.export_students_csv(u)
        if p == "/backup" and u["role"] == "teacher":
            return self.backup_page(u, qs)
        if p == "/backup/download.zip" and u["role"] == "teacher":
            return self.download_backup_zip(u)
        if p == "/logs" and u["role"] == "teacher":
            return self.logs_page(u, qs)
        m = re.fullmatch(r"/class/(\d+)", p)
        if m:
            return self.classpage(u, int(m[1]), qs)
        m = re.fullmatch(r"/class/(\d+)/edit", p)
        if m and u["role"] == "teacher":
            return self.edit_class_page(u, int(m[1]))
        m = re.fullmatch(r"/item/(\d+)", p)
        if m:
            return self.itempage(u, int(m[1]), qs)
        m = re.fullmatch(r"/item/(\d+)/edit", p)
        if m and u["role"] == "teacher":
            return self.editpage(u, int(m[1]))
        m = re.fullmatch(r"/item/(\d+)/export\.csv", p)
        if m and u["role"] == "teacher":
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
        if u["role"] == "teacher":
            n_cls = c.execute("select count(*) from classes").fetchone()[0]
            n_stu = c.execute("select count(*) from users where role='student'").fetchone()[0]
            n_itm = c.execute("select count(*) from items").fetchone()[0]
            n_ungraded = c.execute(
                "select count(*) from subs s join items i on i.id=s.item_id "
                "where (s.score is null or trim(s.score)='')").fetchone()[0]
            stats_html = (
                f'<div class="stats">'
                f'<div class="stat-card"><div class="mu">ថ្នាក់រៀនសរុប</div><div class="stat-num">{n_cls}</div></div>'
                f'<div class="stat-card"><div class="mu">សិស្សសរុប</div><div class="stat-num">{n_stu}</div></div>'
                f'<div class="stat-card"><div class="mu">មេរៀន / កិច្ចការ / ប្រឡង</div><div class="stat-num">{n_itm}</div></div>'
                f'<div class="stat-card"><div class="mu">រង់ចាំដាក់ពិន្ទុ</div><div class="stat-num">{n_ungraded}</div></div>'
                f'</div>'
            )
            rows = c.execute("select c.*,(select count(*) from enroll e where e.class_id=c.id) n,"
                             "(select count(*) from items i where i.class_id=c.id) k from classes c order by name").fetchall()
            cards = ""
            for r in rows:
                mgr = (f'<div class="row" style="margin-top:8px">'
                       f'<a href="/class/{r["id"]}/edit">កែឈ្មោះ</a>'
                       f'<form method="post" action="/class/{r["id"]}/delete" style="display:inline" '
                       f'onsubmit="return confirm(\'លុបថ្នាក់នេះ និងមេរៀន/កិច្ចការទាំងអស់ក្នុងថ្នាក់?\');">'
                       f'{csrf_field(u)}<button class="danger sm">លុប</button></form></div>')
                cards += (f'<div class="card"><a href="/class/{r["id"]}" style="text-decoration:none;color:inherit">'
                          f'<b>{E(r["name"])}</b><br><span>សិស្ស {r["n"]} នាក់ · ធាតុ {r["k"]}</span></a>{mgr}</div>')
            recent = c.execute(
                "select s.id sid,s.at,s.score,s.item_id,us.name sname,i.title,cl.name cname "
                "from subs s join users us on us.id=s.student_id join items i on i.id=s.item_id join classes cl on cl.id=i.class_id "
                "order by s.id desc limit 8").fetchall()
            rec_trs = ""
            for rc in recent:
                sc_st = f'<span class="ok">ពិន្ទុ៖ {E(rc["score"])}</span>' if (rc["score"] or "").strip() else '<span class="warn-txt">មិនទាន់ដាក់ពិន្ទុ</span>'
                rec_trs += (f'<tr><td>{E(rc["sname"])}</td><td><a href="/item/{rc["item_id"]}">{E(rc["title"])}</a> '
                            f'<span class="mu">({E(rc["cname"])})</span></td><td>{nice(rc["at"])}</td><td>{sc_st}</td></tr>')
            rec_sec = (f'<h2>ការផ្ញើកិច្ចការចុងក្រោយ</h2><div class="tbl"><table><thead><tr><th>សិស្ស</th><th>ធាតុ</th><th>ម៉ោងផ្ញើ</th><th>ស្ថានភាពពិន្ទុ</th></tr></thead><tbody>{rec_trs}</tbody></table></div>'
                       if rec_trs else "")
            body = ('<h1>ផ្ទាំងសង្ខេបគ្រូបង្រៀន</h1>' + stats_html +
                    (f'<div class="grid">{cards}</div>' if cards else '<p>មិនទាន់មានថ្នាក់រៀនទេ។ បន្ថែមថ្នាក់ដំបូងខាងក្រោម។</p>') +
                    f'<form class="box row" method="post" action="/class/new">{csrf_field(u)}'
                    '<input type="text" name="name" placeholder="ឈ្មោះថ្នាក់ថ្មី ឧទាហរណ៍ ថ្នាក់ទី ៧ក" required>'
                    '<button>បន្ថែមថ្នាក់</button></form>' + rec_sec)
        else:
            rows = c.execute(
                "select c.*,(select count(*) from items i where i.class_id=c.id and i.kind!='lesson' and (i.due='' or i.due>=?) "
                "and not exists(select 1 from subs s where s.item_id=i.id and s.student_id=?)) todo "
                "from classes c join enroll e on e.class_id=c.id where e.student_id=? order by c.name", (now(), u["id"], u["id"])).fetchall()
            cards = "".join(f'<a class="card" href="/class/{r["id"]}"><b>{E(r["name"])}</b>'
                            f'<span>កិច្ចការត្រូវធ្វើ៖ {r["todo"]}</span></a>' for r in rows)
            body = '<h1>ថ្នាក់រៀនរបស់ខ្ញុំ</h1>' + (f'<div class="grid">{cards}</div>' if cards else '<p>អ្នកមិនទាន់មានថ្នាក់រៀនទេ។ សូមសួរគ្រូរបស់អ្នក។</p>')
        c.close()
        self.send(200, page("ទំព័រដើម", body, u, qs))

    def edit_class_page(self, u, cid):
        c = db()
        cl = c.execute("select * from classes where id=?", (cid,)).fetchone()
        c.close()
        if not cl:
            return self.err(u, "រកមិនឃើញថ្នាក់រៀននេះទេ។", 404)
        body = (f'<p><a href="/">&larr; ត្រឡប់ទៅថ្នាក់ទាំងអស់</a></p><h1>កែឈ្មោះថ្នាក់រៀន</h1>'
                f'<form class="box" method="post" action="/class/{cid}/edit" style="max-width:440px">{csrf_field(u)}'
                f'<label>ឈ្មោះថ្នាក់</label><input type="text" name="name" value="{E(cl["name"])}" required>'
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
                            f'{csrf_field(u)}'
                            f'<input type="hidden" name="student_id" value="{r["id"]}">'
                            f'<input type="hidden" name="class_id" value="{E(cid_s)}">'
                            f'<button type="submit" aria-label="ដកសិស្សចេញពីថ្នាក់" title="ដកចេញពីថ្នាក់" style="background:none;color:var(--bad);padding:0 2px;margin:0;font-size:.85rem">&times;</button>'
                            f'</form></span>'
                        )
                unenroll_html = "".join(parts)
            del_btn = (f'<form method="post" action="/students/{r["id"]}/delete" style="display:inline" '
                       f'onsubmit="return confirm(\'លុបគណនីសិស្សនេះចេញ?\');">'
                       f'{csrf_field(u)}<button class="danger sm">លុប</button></form>')
            trs += f'<tr><td>{E(r["name"])}</td><td>{E(r["username"])}</td><td>{unenroll_html}</td><td>{del_btn}</td></tr>'
        body = ('<h1>គ្រប់គ្រងសិស្ស</h1>'
                f'<form class="box" method="post" action="/students">{csrf_field(u)}'
                '<b>បន្ថែមសិស្សម្នាក់ ឬកែឈ្មោះ/Reset ពាក្យសម្ងាត់/បញ្ចូលថ្នាក់ឱ្យសិស្សមានស្រាប់</b>'
                '<label>ឈ្មោះពេញ</label><input type="text" name="name">'
                '<label>ឈ្មោះអ្នកប្រើ (អក្សរ លេខ ចំណុច ឬ underscore)</label><input type="text" name="username" required>'
                '<label>ពាក្យសម្ងាត់ (យ៉ាងតិច ៨ តួអក្សរ؛ ទុកទទេបើមិនចង់ប្តូរ)</label><input type="text" name="password">'
                f'<label>ថ្នាក់រៀន</label>{boxes or "<span class=mu>សូមបង្កើតថ្នាក់រៀនជាមុនសិន។</span>"}<br>'
                '<button>រក្សាទុកសិស្ស</button></form>'
                f'<form class="box" method="post" action="/students/bulk">{csrf_field(u)}'
                '<b>បន្ថែមសិស្សជាក្រុម (មួយបន្ទាត់ម្នាក់៖ ឈ្មោះពេញ, ឈ្មោះអ្នកប្រើ, ពាក្យសម្ងាត់)</b>'
                '<textarea name="bulk_lines" placeholder="សុខ ចាន់ណា, chantha01, Pass123!\nលី សានា, sana02, Pass123!"></textarea>'
                f'<label>បញ្ចូលទៅថ្នាក់</label>{boxes or "<span class=mu>មិនមានថ្នាក់រៀន</span>"}<br>'
                '<button>បញ្ចូលសិស្សជាក្រុម</button></form>'
                '<div class="row" style="justify-content:space-between;margin:18px 0 8px">'
                '<input type="text" id="stu-search" placeholder="ស្វែងរកតាមឈ្មោះ ឈ្មោះអ្នកប្រើ ឬថ្នាក់..." oninput="filterTable(\'stu-search\',\'stu-table\')">'
                '<a href="/students/export.csv">ទាញយកបញ្ជីសិស្ស (CSV)</a></div>'
                f'<div class="tbl"><table id="stu-table"><thead><tr><th>ឈ្មោះ</th><th>ឈ្មោះអ្នកប្រើ</th><th>ថ្នាក់ដែលបានចុះឈ្មោះ</th><th>សកម្មភាព</th></tr></thead><tbody>{trs}</tbody></table></div>')
        self.send(200, page("គ្រប់គ្រងសិស្ស", body, u, qs))

    def classpage(self, u, cid, qs):
        c = db()
        if not member(c, u, cid):
            c.close(); return self.err(u, "រកមិនឃើញថ្នាក់រៀននេះទេ។", 404)
        cl = c.execute("select * from classes where id=?", (cid,)).fetchone()
        all_classes = c.execute("select * from classes order by name").fetchall()
        items = c.execute(
            "select i.*,s.id sid,s.late,s.score,(select count(*) from subs where item_id=i.id) nsub,"
            "(select 1 from item_views v where v.item_id=i.id and v.student_id=?) viewed "
            "from items i left join subs s on s.item_id=i.id and s.student_id=? where i.class_id=? order by i.id desc",
            (u["id"], u["id"], cid)).fetchall()
        n = c.execute("select count(*) from enroll where class_id=?", (cid,)).fetchone()[0]
        T = u["role"] == "teacher"
        trs = ""
        for i in items:
            dl = ("កំណត់៖ " if i["kind"] == "homework" else "បិទ៖ ") + nice(i["due"]) if i["due"] else ""
            lock_note = ' <span class="warn-txt">(បានបិទទទួល)</span>' if not i["submissions_open"] and i["kind"] != "lesson" else ""
            last = (f'ផ្ញើ {i["nsub"]} / {n} នាក់{lock_note}' if T and i["kind"] != "lesson"
                    else (status(i, i["max_score"]) + lock_note if i["kind"] != "lesson" else ""))
            new_badge = '<span class="badge-new">ថ្មី</span>' if (not T and not i["viewed"]) else ""
            actions = ""
            if T:
                toggle_lbl = "បិទផ្ញើ" if i["submissions_open"] else "បើកផ្ញើ"
                toggle_form = ""
                if i["kind"] != "lesson":
                    toggle_form = (f'<form method="post" action="/item/{i["id"]}/toggle_open" style="display:inline">'
                                   f'{csrf_field(u)}<button class="secondary sm">{toggle_lbl}</button></form>')
                actions = (f'<td><div class="row"><a href="/item/{i["id"]}/edit">កែប្រែ</a>'
                           f'<form method="post" action="/item/{i["id"]}/copy" style="display:inline">'
                           f'{csrf_field(u)}<button class="secondary sm">ចម្លង</button></form>'
                           f'{toggle_form}'
                           f'<form method="post" action="/item/{i["id"]}/delete" style="display:inline" '
                           f'onsubmit="return confirm(\'លុបធាតុនេះចេញ?\');">'
                           f'{csrf_field(u)}<button class="danger sm">លុប</button></form></div></td>')
            trs += (f'<tr><td><span class="tag">{KINDS[i["kind"]]}</span></td>'
                    f'<td><a href="/item/{i["id"]}">{E(i["title"])}</a>{new_badge}</td>'
                    f'<td>{dl}</td><td>{last}</td>{actions}</tr>')
        hdr_act = "<th>សកម្មភាព</th>" if T else ""
        body = f'<p><a href="/">&larr; ថ្នាក់ទាំងអស់</a></p><h1>{E(cl["name"])}</h1>'
        body += ('<div class="row" style="margin-bottom:10px">'
                 '<input type="text" id="item-search" placeholder="ស្វែងរកមេរៀន កិច្ចការ ឬប្រឡង..." oninput="filterTable(\'item-search\',\'item-table\')"></div>')
        body += (f'<div class="tbl"><table id="item-table"><thead><tr><th>ប្រភេទ</th><th>ចំណងជើង</th><th>កាលបរិច្ឆេទ</th><th>ស្ថានភាព</th>{hdr_act}</tr></thead><tbody>{trs}</tbody></table></div>'
                 if trs else '<p>មិនទាន់មានការបង្ហោះអ្វីនៅឡើយទេ។</p>')

        if not T:
            gradable = [x for x in items if x["kind"] != "lesson"]
            sum_trs = ""
            total_sc = 0.0
            total_mx = 0.0
            has_num = False
            for x in gradable:
                has_sub = bool(x["sid"])
                sc_disp = fmt_score(x["score"], x["max_score"]) or '<span class="mu">មិនទាន់ដាក់ពិន្ទុ</span>'
                st_disp = '<span class="bad">ផ្ញើយឺត</span>' if (has_sub and x["late"]) else ('<span class="ok">បានផ្ញើ</span>' if has_sub else '<span class="mu">មិនទាន់ផ្ញើ</span>')
                sum_trs += f'<tr><td><a href="/item/{x["id"]}">{E(x["title"])}</a></td><td>{st_disp}</td><td>{sc_disp}</td></tr>'
                try:
                    if has_sub and (x["score"] or "").strip():
                        total_sc += float(x["score"].strip())
                        has_num = True
                    if (x["max_score"] or "").strip():
                        total_mx += float(x["max_score"].strip())
                except ValueError:
                    pass
            if sum_trs:
                tot_txt = ""
                if has_num:
                    sc_fmt = f"{total_sc:g}"
                    mx_fmt = f" / {total_mx:g}" if total_mx > 0 else ""
                    tot_txt = f'<p class="box"><b>ពិន្ទុសរុបក្នុងថ្នាក់៖ {E(sc_fmt)}{E(mx_fmt)}</b></p>'
                body += (f'<h2>សង្ខេបកិច្ចការ និងពិន្ទុរបស់ខ្ញុំ</h2>{tot_txt}'
                         f'<div class="tbl"><table><thead><tr><th>កិច្ចការ / ប្រឡង</th><th>ស្ថានភាព</th><th>ពិន្ទុ</th></tr></thead><tbody>{sum_trs}</tbody></table></div>')

        if T:
            other_cls = "".join(
                f'<label style="display:inline-block;margin-right:12px"><input type="checkbox" name="extra_c{k["id"]}"'
                f'{" checked" if k["id"] == cid else ""}> {E(k["name"])}</label>' for k in all_classes)
            body += ('<h2>បង្ហោះមេរៀន / កិច្ចការ / ប្រឡងថ្មី</h2>'
                     f'<form class="box" method="post" enctype="multipart/form-data" action="/class/{cid}/item">{csrf_field(u)}'
                     '<label>ប្រភេទ</label><select name="kind"><option value="lesson">មេរៀន (Lesson)</option>'
                     '<option value="homework">កិច្ចការផ្ទះ (Homework)</option><option value="exam">ប្រឡង (Exam)</option></select>'
                     '<label>ចំណងជើង</label><input type="text" name="title" required>'
                     '<label>សេចក្តីណែនាំ (ជម្រើស)</label><textarea name="info"></textarea>'
                     '<label>តំណភ្ជាប់វីដេអូ / ស្លាយ / ឯកសារ (ជម្រើស https://...)</label><input type="url" name="link_url" placeholder="https://www.youtube.com/watch?v=... ឬ https://...">'
                     f'<label>ឯកសារភ្ជាប់ ({", ".join(sorted(ALLOWED))}; ធំបំផុត {MAX_MB} MB)</label><input type="file" name="file">'
                     '<label>ម៉ោងបើក (ជម្រើស សម្រាប់ប្រឡង ឬកំណត់ម៉ោងចេញ)</label><input type="datetime-local" name="opens">'
                     '<label>កាលបរិច្ឆេទកំណត់ផ្ញើ ឬបិទប្រឡង (ជម្រើស)</label><input type="datetime-local" name="due">'
                     '<label>ពិន្ទុអតិបរមា (ជម្រើស)</label><input type="text" name="max_score" style="width:140px">'
                     f'<label>ថ្នាក់ដែលត្រូវបង្ហោះ</label>{other_cls}'
                     '<label style="display:flex;align-items:center;gap:8px;margin-top:10px">'
                     '<input type="checkbox" name="allow_resubmit" value="1"> អនុញ្ញាតឱ្យសិស្សផ្ញើឯកសារឡើងវិញបាន ទោះបីមានពិន្ទុ ឬមតិយោបល់ហើយក៏ដោយ</label>'
                     '<br><button>បង្ហោះចូលថ្នាក់ដែលបានជ្រើស</button></form>')
        c.close()
        self.send(200, page(cl["name"], body, u, qs))

    def editpage(self, u, iid):
        c = db()
        i = c.execute("select * from items where id=?", (iid,)).fetchone()
        c.close()
        if not i:
            return self.err(u, "រកមិនឃើញទិន្នន័យនេះទេ។", 404)
        opts = "".join(f'<option value="{k}"{" selected" if i["kind"] == k else ""}>{v}</option>' for k, v in KINDS.items())
        cur_file = ""
        if i["file"]:
            sz = fmt_size(i["file"])
            sz_txt = f" ({sz})" if sz else ""
            cur_file = (f'<p class="mu">ឯកសារបច្ចុប្បន្ន៖ {E(i["fname"])}{E(sz_txt)} (ទុកទទេដើម្បីរក្សាទុក)</p>'
                        f'<label style="display:flex;align-items:center;gap:8px">'
                        f'<input type="checkbox" name="remove_file" value="1"> លុបឯកសារភ្ជាប់បច្ចុប្បន្នចេញ</label>')
        resub_chk = " checked" if i["allow_resubmit"] else ""
        open_sub_chk = " checked" if i["submissions_open"] else ""
        body = (f'<p><a href="/class/{i["class_id"]}">&larr; ត្រឡប់ទៅថ្នាក់រៀន</a></p><h1>កែប្រែធាតុ</h1>'
                f'<form class="box" method="post" enctype="multipart/form-data" action="/item/{iid}/edit">{csrf_field(u)}'
                f'<label>ប្រភេទ</label><select name="kind">{opts}</select>'
                f'<label>ចំណងជើង</label><input type="text" name="title" value="{E(i["title"])}" required>'
                f'<label>សេចក្តីណែនាំ (ជម្រើស)</label><textarea name="info">{E(i["info"])}</textarea>'
                f'<label>តំណភ្ជាប់វីដេអូ / ស្លាយ / ឯកសារ (ជម្រើស https://...)</label><input type="url" name="link_url" value="{E(i["link_url"])}">'
                f'{cur_file}<label>ជំនួសឯកសារថ្មី ({", ".join(sorted(ALLOWED))}; ធំបំផុត {MAX_MB} MB)</label><input type="file" name="file">'
                f'<label>ម៉ោងបើក (ជម្រើស)</label><input type="datetime-local" name="opens" value="{E(i["opens"])}">'
                f'<label>កាលបរិច្ឆេទកំណត់ផ្ញើ ឬបិទប្រឡង (ជម្រើស)</label><input type="datetime-local" name="due" value="{E(i["due"])}">'
                f'<label>ពិន្ទុអតិបរមា (ជម្រើស)</label><input type="text" name="max_score" value="{E(i["max_score"])}" style="width:140px">'
                f'<label style="display:flex;align-items:center;gap:8px;margin-top:10px">'
                f'<input type="checkbox" name="submissions_open" value="1"{open_sub_chk}> បើកទទួលការផ្ញើកិច្ចការរបស់សិស្ស</label>'
                f'<label style="display:flex;align-items:center;gap:8px;margin-top:8px">'
                f'<input type="checkbox" name="allow_resubmit" value="1"{resub_chk}> អនុញ្ញាតឱ្យសិស្សផ្ញើឯកសារឡើងវិញបាន</label>'
                f'<br><button>រក្សាទុកការកែប្រែ</button></form>')
        self.send(200, page("កែប្រែធាតុ", body, u))

    def itempage(self, u, iid, qs):
        c = db()
        i = c.execute("select * from items where id=?", (iid,)).fetchone()
        if not i or not member(c, u, i["class_id"]):
            c.close(); return self.err(u, "រកមិនឃើញទិន្នន័យនេះទេ។", 404)
        T = u["role"] == "teacher"
        is_locked_by_time = (not T and i["opens"] and now() < i["opens"])
        if not T and not is_locked_by_time:
            c.execute("insert or ignore into item_views(item_id,student_id,viewed_at) values(?,?,?)", (iid, u["id"], now()))
            c.commit()

        other_classes = c.execute("select id,name from classes where id<>? order by name", (i["class_id"],)).fetchall()
        body = f'<p><a href="/class/{i["class_id"]}">&larr; ត្រឡប់ទៅថ្នាក់រៀន</a></p><h1>{E(i["title"])}</h1><p><span class="tag">{KINDS[i["kind"]]}</span></p>'
        if T:
            toggle_lbl = "បិទការផ្ញើ" if i["submissions_open"] else "បើកការផ្ញើ"
            toggle_html = ""
            if i["kind"] != "lesson":
                toggle_html = (f'<form method="post" action="/item/{iid}/toggle_open" style="display:inline">'
                               f'{csrf_field(u)}<button class="secondary sm">{toggle_lbl}</button></form>')
            copy_opts = "".join(f'<option value="{oc["id"]}">{E(oc["name"])}</option>' for oc in other_classes)
            copy_form = (f'<form method="post" action="/item/{iid}/copy" class="row" style="display:inline-flex">'
                         f'{csrf_field(u)}<select name="target_cid" style="width:auto">{copy_opts}</select>'
                         f'<button class="secondary sm">ចម្លងទៅថ្នាក់នេះ</button></form>' if copy_opts else "")
            body += (f'<div class="row" style="margin-bottom:12px"><a href="/item/{iid}/edit">កែប្រែធាតុ</a>'
                     f'{toggle_html}{copy_form}'
                     f'<form method="post" action="/item/{iid}/delete" style="display:inline" '
                     f'onsubmit="return confirm(\'លុបធាតុនេះចេញ?\');">'
                     f'{csrf_field(u)}<button class="danger sm">លុបធាតុ</button></form></div>')
        if is_locked_by_time:
            c.close()
            return self.send(200, page(i["title"], body + f'<p>មាតិកានេះនឹងបើកនៅថ្ងៃទី/ម៉ោង {nice(i["opens"])}។</p>', u, qs))
        if i["info"]:
            body += f'<div class="box">{E(i["info"]).replace(chr(10), "<br>")}</div>'
        safe_lk = safe_external_url(i["link_url"])
        if safe_lk:
            body += f'<p><a href="{E(safe_lk)}" target="_blank" rel="noopener noreferrer">បើកតំណភ្ជាប់ខាងក្រៅ៖ {E(safe_lk)}</a></p>'
            yt_emb = youtube_embed_url(safe_lk)
            if yt_emb:
                body += (f'<div class="box"><b>វីដេអូ YouTube</b><div style="margin-top:10px">'
                         f'<iframe id="pv-frame" src="{E(yt_emb)}" title="YouTube" allowfullscreen '
                         f'style="width:100%;height:420px;border:0;border-radius:8px"></iframe></div></div>')
        if i["file"]:
            ext = file_ext(i["fname"])
            sz = fmt_size(i["file"])
            sz_txt = f" ({E(sz)})" if sz else ""
            dl_url = f"/file/item/{iid}"
            vw_url = f"/file/item/{iid}?view=1"
            if ext in INLINE_EXTS:
                body += f'<p><a href="{vw_url}" target="_blank" rel="noopener">បើកក្នុង Tab ថ្មី</a> &middot; <a href="{dl_url}">ទាញយក៖ {E(i["fname"])}{sz_txt}</a></p>'
                body += web_viewer_html(vw_url, i["fname"])
            else:
                body += f'<p><a href="{dl_url}">ទាញយក៖ {E(i["fname"])}{sz_txt}</a> <span class="mu">(មិនមាន Preview លើ Web សម្រាប់ .{E(ext)} ទេ؛ សូមទាញយកដើម្បីមើល)</span></p>'
        if i["opens"]:
            body += f'<p class="mu">ម៉ោងបើក៖ {nice(i["opens"])}</p>'
        if i["due"]:
            body += f'<p class="mu">{"កំណត់ផ្ញើ៖ " if i["kind"] == "homework" else "បិទប្រឡង៖ "} {nice(i["due"])}</p>'
        if i["max_score"]:
            body += f'<p class="mu">ពិន្ទុអតិបរមា៖ {E(i["max_score"])}</p>'
        if not T and i["kind"] == "lesson":
            body += (f'<form method="post" action="/item/{iid}/mark_read" style="margin-bottom:12px">'
                     f'{csrf_field(u)}<button type="submit" class="secondary sm">&#10003; បានអានមេរៀនរួច</button></form>')

        if i["kind"] != "lesson":
            if T:
                mx_ph = E(i["max_score"]) if i["max_score"] else "ពិន្ទុលំនាំដើម"
                body += (f'<div class="row" style="justify-content:space-between;margin-bottom:8px">'
                         f'<a href="/item/{iid}/export.csv">ទាញយករបាយការណ៍ពិន្ទុ (CSV)</a>'
                         f'<form method="post" action="/item/{iid}/batch_grade" class="row" style="margin:0">'
                         f'{csrf_field(u)}'
                         f'<input type="text" name="default_score" placeholder="{mx_ph}" style="width:140px">'
                         f'<input type="text" name="default_feedback" placeholder="មតិយោបល់លំនាំដើម" style="width:180px">'
                         f'<button type="submit" class="secondary sm">បំពេញអ្នកមិនទាន់មានពិន្ទុ</button></form></div>')
                rows = c.execute("select u.name,s.id sid,s.file sfile,s.fname,s.at,s.late,s.score,s.feedback from users u join enroll e on e.student_id=u.id "
                                 "left join subs s on s.item_id=? and s.student_id=u.id where e.class_id=? order by u.name", (iid, i["class_id"])).fetchall()
                trs = ""
                for r in rows:
                    if r["sid"]:
                        mx_hint = f" / {E(i['max_score'])}" if i["max_score"] else ""
                        g = (f'<form method="post" action="/grade/{r["sid"]}" class="row">{csrf_field(u)}'
                             f'<input type="text" name="score" value="{E(r["score"])}" placeholder="ពិន្ទុ{mx_hint}">'
                             f'<input type="text" name="feedback" value="{E(r["feedback"])}" placeholder="មតិយោបល់">'
                             f'<button class="sm">រក្សាទុក</button></form>')
                        sub_dl = f"/file/sub/{r['sid']}"
                        sub_vw = f"/file/sub/{r['sid']}?view=1"
                        sub_sz = fmt_size(r["sfile"])
                        sub_sz_txt = f" ({E(sub_sz)})" if sub_sz else ""
                        vw_link = f' &middot; <a href="{sub_vw}" target="_blank" rel="noopener">មើល</a>' if file_ext(r["fname"]) in INLINE_EXTS else ""
                        tx = (f'<a href="{sub_dl}">{E(r["fname"])}</a>{sub_sz_txt}{vw_link}<br>'
                              f'<span class="mu">{nice(r["at"])}</span>{" <span class=bad>(យឺត)</span>" if r["late"] else ""}')
                    else:
                        g, tx = "", '<span class="mu">មិនទាន់ផ្ញើ</span>'
                    trs += f'<tr><td>{E(r["name"])}</td><td>{tx}</td><td>{g}</td></tr>'
                body += f'<h2>ការផ្ញើកិច្ចការរបស់សិស្ស</h2><div class="tbl"><table><thead><tr><th>សិស្ស</th><th>ឯកសារផ្ញើ</th><th>ដាក់ពិន្ទុ និងមតិយោបល់</th></tr></thead><tbody>{trs}</tbody></table></div>'
            else:
                s = c.execute("select * from subs where item_id=? and student_id=?", (iid, u["id"])).fetchone()
                body += "<h2>កិច្ចការរបស់អ្នក</h2>"
                if s:
                    sub_dl = f"/file/sub/{s['id']}"
                    sub_vw = f"/file/sub/{s['id']}?view=1"
                    sub_sz = fmt_size(s["file"])
                    sub_sz_txt = f" ({E(sub_sz)})" if sub_sz else ""
                    vw_link = f' &middot; <a href="{sub_vw}" target="_blank" rel="noopener">មើលលើ Web</a>' if file_ext(s["fname"]) in INLINE_EXTS else ""
                    body += f'<div class="box">{status(s, i["max_score"])}<br>ឯកសារ៖ <a href="{sub_dl}">{E(s["fname"])}</a>{sub_sz_txt}{vw_link} <span class="mu">({nice(s["at"])})</span>'
                    if s["feedback"]:
                        body += f'<br>មតិយោបល់គ្រូ៖ {E(s["feedback"])}'
                    body += "</div>"
                closed_by_due = bool(i["due"] and now() > i["due"] and i["kind"] == "exam")
                closed_by_manual = not bool(i["submissions_open"])
                locked = bool(s and (i["kind"] == "exam" or ((s["score"] or s["feedback"]) and not i["allow_resubmit"])))
                if closed_by_due or closed_by_manual:
                    body += '<p class="bad">ការទទួលកិច្ចការ / ប្រឡងនេះត្រូវបានបិទហើយ។</p>'
                elif locked:
                    body += '<p class="mu">កិច្ចការរបស់អ្នកមិនអាចកែប្រែបានទៀតទេ។</p>'
                else:
                    body += (f'<form class="box" method="post" enctype="multipart/form-data" action="/item/{iid}/submit">{csrf_field(u)}'
                             f'<label>{"ជំនួសឯកសារថ្មី" if s else "ជ្រើសរើសឯកសារ"} ({", ".join(sorted(ALLOWED))}; ធំបំផុត {MAX_MB} MB)</label>'
                             f'<input type="file" name="file" required><br><button>ផ្ញើឯកសារ</button>'
                             f'{"<p class=mu>ការប្រឡងអាចផ្ញើបានតែម្តងគត់។</p>" if i["kind"] == "exam" else ""}</form>')

        cmt_rows = c.execute(
            "select cm.body,cm.at,us.name,us.role from comments cm join users us on us.id=cm.user_id "
            "where cm.item_id=? order by cm.id asc", (iid,)).fetchall()
        cmt_html = ""
        for cm in cmt_rows:
            role_tag = '<span class="tag" style="margin-left:6px">គ្រូបង្រៀន</span>' if cm["role"] == "teacher" else ""
            cmt_html += (f'<div class="comment-item"><b>{E(cm["name"])}</b>{role_tag} '
                         f'<span class="mu">({nice(cm["at"])})</span>'
                         f'<div style="margin-top:4px">{E(cm["body"]).replace(chr(10), "<br>")}</div></div>')
        body += (f'<h2>សំណួរ-ចម្លើយ និងមតិយោបល់</h2><div class="box">'
                 f'{cmt_html or "<p class=mu>មិនទាន់មានសំណួរ ឬមតិយោបល់នៅឡើយទេ។</p>"}'
                 f'<form method="post" action="/item/{iid}/comment" style="margin-top:12px">{csrf_field(u)}'
                 f'<textarea name="body" placeholder="សរសេរសំណួរ ឬមតិយោបល់របស់អ្នក..." required></textarea>'
                 f'<button type="submit">ផ្ញើមតិយោបល់</button></form></div>')
        c.close()
        self.send(200, page(i["title"], body, u, qs))

    def backup_page(self, u, qs):
        body = (
            '<h1>Backup និង Restore ទិន្នន័យ</h1>'
            '<p class="mu">ទាញយកឯកសារ Backup (.zip) ដែលរួមមានទិន្នន័យ Database និងឯកសារក្នុង uploads/ ឬ Restore ត្រឡប់មកវិញ។</p>'
            '<div class="box"><b>ទាញយកឯកសារ Backup</b><br>'
            '<a href="/backup/download.zip" style="display:inline-block;margin-top:10px">ទាញយក portal_backup.zip</a></div>'
            f'<form class="box" method="post" enctype="multipart/form-data" action="/backup/restore" '
            f'onsubmit="return confirm(\'Restore នឹងជំនួសទិន្នន័យបច្ចុប្បន្ន ហើយអ្នកនឹងត្រូវចូលម្តងទៀត។ បន្តឬ?\');">{csrf_field(u)}'
            '<b>Restore ពីឯកសារ Backup (.zip ឬ .json)</b>'
            '<label>ជ្រើសរើសឯកសារ</label><input type="file" name="backup_file" accept=".zip,.json,application/zip,application/json" required><br>'
            '<button type="submit" class="warn">Restore ទិន្នន័យ</button></form>'
        )
        self.send(200, page("Backup & Restore", body, u, qs))

    def download_backup_zip(self, u):
        c = db()
        tables = {}
        for t in ("users", "classes", "enroll", "items", "subs", "comments", "activity_log"):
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
        self.send(200, buf.getvalue(), "application/zip",
                  [("Content-Disposition", f'attachment; filename="portal_backup_{ts}.zip"')])

    def logs_page(self, u, qs):
        c = db()
        rows = c.execute(
            "select a.action,a.detail,a.at,us.name from activity_log a "
            "left join users us on us.id=a.user_id order by a.id desc limit 100").fetchall()
        c.close()
        trs = "".join(
            f'<tr><td>{nice(r["at"])}</td><td>{E(r["name"] or "ប្រព័ន្ធ")}</td><td><b>{E(r["action"])}</b></td><td>{E(r["detail"])}</td></tr>'
            for r in rows)
        body = (f'<h1>កំណត់ហេតុសកម្មភាព (Activity Log)</h1>'
                f'<div class="tbl"><table><thead><tr><th>ម៉ោង</th><th>អ្នកប្រើ</th><th>សកម្មភាព</th><th>ព័ត៌មានលម្អិត</th></tr></thead>'
                f'<tbody>{trs or "<tr><td colspan=4 class=mu>មិនទាន់មានកំណត់ហេតុទេ។</td></tr>"}</tbody></table></div>')
        self.send(200, page("កំណត់ហេតុសកម្មភាព", body, u, qs))

    def export_students_csv(self, u):
        c = db()
        rows = c.execute(
            "select u.name,u.username,group_concat(c.name, ', ') cl from users u "
            "left join enroll e on e.student_id=u.id left join classes c on c.id=e.class_id "
            "where u.role='student' group by u.id order by u.name").fetchall()
        c.close()
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["Student Name", "Username", "Enrolled Classes"])
        for r in rows:
            w.writerow([csv_safe(r["name"]), csv_safe(r["username"]), csv_safe(r["cl"] or "")])
        out = "\ufeff" + buf.getvalue()
        self.send(200, out, "text/csv; charset=utf-8", [("Content-Disposition", 'attachment; filename="students.csv"')])

    def export_csv(self, u, iid):
        c = db()
        i = c.execute("select * from items where id=?", (iid,)).fetchone()
        if not i:
            c.close(); return self.err(u, "រកមិនឃើញទិន្នន័យនេះទេ។", 404)
        rows = c.execute("select u.name,u.username,s.fname,s.at,s.late,s.score,s.feedback from users u join enroll e on e.student_id=u.id "
                         "left join subs s on s.item_id=? and s.student_id=u.id where e.class_id=? order by u.name", (iid, i["class_id"])).fetchall()
        c.close()
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["Student Name", "Username", "Status", "Submitted At", "Late", "Score", "Max Score", "Feedback", "File"])
        for r in rows:
            st = "Submitted" if r["at"] else "Not submitted"
            w.writerow([csv_safe(r["name"]), csv_safe(r["username"]), st, r["at"] or "", "Yes" if r["late"] else "No",
                        csv_safe(r["score"] or ""), csv_safe(i["max_score"] or ""), csv_safe(r["feedback"] or ""), csv_safe(r["fname"] or "")])
        out = "\ufeff" + buf.getvalue()
        safe_fn = re.sub(r"[^A-Za-z0-9._-]+", "_", i["title"] or f"item_{iid}") + ".csv"
        self.send(200, out, "text/csv; charset=utf-8", [("Content-Disposition", f'attachment; filename="{safe_fn}"')])

    def sendfile(self, u, kind, rid, inline=False):
        c = db()
        if kind == "item":
            r = c.execute("select * from items where id=?", (rid,)).fetchone()
            ok = r and member(c, u, r["class_id"]) and (u["role"] == "teacher" or not r["opens"] or now() >= r["opens"])
        else:
            r = c.execute("select s.*,i.class_id from subs s join items i on i.id=s.item_id where s.id=?", (rid,)).fetchone()
            ok = r and (u["role"] == "teacher" or r["student_id"] == u["id"])
        c.close()
        if not ok or not r["file"]:
            return self.err(u, "រកមិនឃើញឯកសារទេ។", 404)
        fp = os.path.join(UP, r["file"])
        if not os.path.isfile(fp):
            return self.err(u, "រកមិនឃើញឯកសារទេ។", 404)
        total_sz = os.path.getsize(fp)
        ext = file_ext(r["fname"])
        if inline and ext in INLINE_EXTS:
            ctype = MIME_TYPES.get(ext, "application/octet-stream")
            disp = "inline"
        else:
            ctype = "application/octet-stream"
            disp = "attachment"
        rng = self.headers.get("Range", "").strip()
        if rng.startswith("bytes="):
            spec = rng[6:].split(",", 1)[0].strip()
            start_s, end_s = (spec.split("-", 1) + [""])[:2]
            start = to_int(start_s, 0)
            end = to_int(end_s, total_sz - 1)
            if start is not None and start >= 0 and end is not None and start <= end < total_sz:
                length = end - start + 1
                with open(fp, "rb") as fh:
                    fh.seek(start)
                    chunk = fh.read(length)
                self.send_response(206)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(chunk)))
                self.send_header("Content-Range", f"bytes {start}-{end}/{total_sz}")
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Content-Disposition", f"{disp}; filename*=UTF-8''" + quote(r["fname"]))
                self.send_header("X-Content-Type-Options", "nosniff")
                if inline and ext == "pdf":
                    self.send_header("Content-Security-Policy", "sandbox")
                self.end_headers()
                self.wfile.write(chunk)
                return
        with open(fp, "rb") as fh:
            data = fh.read()
        extra = [("Content-Disposition", f"{disp}; filename*=UTF-8''" + quote(r["fname"])), ("Accept-Ranges", "bytes")]
        if inline and ext == "pdf":
            extra.append(("Content-Security-Policy", "sandbox"))
        self.send(200, data, ctype, extra)

    # ---------- POST ----------
    def do_POST(self):
        p = urlparse(self.path).path
        r = self.form()
        if r is None:
            self.close_connection = True
            return self.err(self.user(), f"ឯកសារមានទំហំធំជាង {MAX_MB} MB។", 413)
        f, files = r
        if p == "/login":
            un_key = f.get("username", "").strip().lower()
            ip = self.client_address[0] if self.client_address else "?"
            key = f"{ip}|{un_key}"
            now_ts = time.time()
            rec = FAILED_LOGINS.get(key)
            if rec and rec[0] >= 5 and now_ts < rec[1]:
                wait_s = int(rec[1] - now_ts) + 1
                return self.send(200, login_page(f"ព្យាយាមចូលខុសច្រើនដងពេក។ សូមរង់ចាំ {wait_s} វិនាទី។"))
            c = db()
            row = c.execute("select * from users where username=?", (un_key,)).fetchone()
            if row and chk(f.get("password", ""), row["pw"]):
                FAILED_LOGINS.pop(key, None)
                # migrate old hash format to new format
                if row["pw"].count("$") == 1:
                    c.execute("update users set pw=? where id=?", (hp(f.get("password", "")), row["id"]))
                tok = secrets.token_urlsafe(24)
                tok_h = tok_hash(tok)
                csrf_tok = secrets.token_urlsafe(16)
                c.execute("insert into sessions(tok,user_id,csrf,last_used) values(?,?,?,?)",
                          (tok_h, row["id"], csrf_tok, now()))
                log_act(c, row["id"], "ចូលប្រើប្រាស់", f"username={un_key}")
                c.commit(); c.close()
                secure = "; Secure" if HTTPS_MODE else ""
                return self.go("/", [("Set-Cookie", f"t={tok}; HttpOnly; SameSite=Lax; Path=/; Max-Age=2592000{secure}")])
            cnt = (rec[0] + 1) if rec else 1
            lock_until = now_ts + 30 if cnt >= 5 else 0
            FAILED_LOGINS[key] = (cnt, lock_until)
            c.close()
            time.sleep(0.1 + secrets.randbelow(400) / 1000.0)
            return self.send(200, login_page("ឈ្មោះអ្នកប្រើ ឬពាក្យសម្ងាត់មិនត្រឹមត្រូវទេ។"))
        u = self.user()
        if not u:
            return self.go("/login")
        if not self.valid_csrf(u, f):
            return self.err(u, "សំណើមិនត្រឹមត្រូវ (CSRF token)។ សូម Refresh ទំព័រហើយព្យាយាមម្តងទៀត។", 403)
        T = u["role"] == "teacher"
        c = db()
        try:
            if p == "/password":
                cur_pw = f.get("current_pw", "")
                new_pw = f.get("new_pw", "")
                cfm_pw = f.get("confirm_pw", "")
                row = c.execute("select pw from users where id=?", (u["id"],)).fetchone()
                if not row or not chk(cur_pw, row["pw"]):
                    return self.password_page(u, "ពាក្យសម្ងាត់បច្ចុប្បន្នមិនត្រឹមត្រូវទេ។")
                if len(new_pw) < 8:
                    return self.password_page(u, "ពាក្យសម្ងាត់ថ្មីត្រូវមានយ៉ាងតិច ៨ តួអក្សរ។")
                if new_pw != cfm_pw:
                    return self.password_page(u, "ការបញ្ជាក់ពាក្យសម្ងាត់ថ្មីមិនដូចគ្នាទេ។")
                c.execute("update users set pw=? where id=?", (hp(new_pw), u["id"]))
                c.execute("delete from sessions where user_id=? and tok<>?", (u["id"], u["_tok"]))
                log_act(c, u["id"], "ប្តូរពាក្យសម្ងាត់", u["username"])
                c.commit()
                return self.password_page(u, "បានប្តូរពាក្យសម្ងាត់ដោយជោគជ័យ។", ok=True)

            if p == "/backup/restore" and T:
                if "backup_file" not in files:
                    return self.err(u, "សូមជ្រើសរើសឯកសារ .zip ឬ .json។")
                raw = files["backup_file"][1]
                if not raw:
                    return self.err(u, "ឯកសារទទេ។")
                try:
                    if raw[:2] == b"PK":
                        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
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
                                try:
                                    uploads[base_fn] = base64.b64decode(b64)
                                except Exception:
                                    pass
                    tbls = pkg["tables"]
                    for req_t in ("users", "classes", "enroll", "items", "subs", "comments"):
                        if req_t not in tbls:
                            raise ValueError("Missing table")
                except Exception:
                    return self.err(u, "ឯកសារ Backup មិនត្រឹមត្រូវទេ។")
                c.execute("delete from comments")
                c.execute("delete from item_views")
                c.execute("delete from subs")
                c.execute("delete from items")
                c.execute("delete from enroll")
                c.execute("delete from classes")
                c.execute("delete from users")
                c.execute("delete from activity_log")
                c.execute("delete from sessions")
                for r in tbls["users"]:
                    c.execute("insert or replace into users(id,name,role,username,pw) values(?,?,?,?,?)",
                              (r["id"], r["name"], r["role"], r["username"], r["pw"]))
                for r in tbls["classes"]:
                    c.execute("insert or replace into classes(id,name) values(?,?)", (r["id"], r["name"]))
                for r in tbls["enroll"]:
                    c.execute("insert or replace into enroll(student_id,class_id) values(?,?)", (r["student_id"], r["class_id"]))
                for r in tbls["items"]:
                    c.execute("insert or replace into items(id,class_id,kind,title,info,file,fname,opens,due,max_score,allow_resubmit,submissions_open,link_url) values(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                              (r["id"], r["class_id"], r["kind"], r["title"], r["info"], r["file"], r["fname"],
                               r["opens"], r["due"], r["max_score"], r.get("allow_resubmit", 0),
                               r.get("submissions_open", 1), r.get("link_url", "")))
                for r in tbls["subs"]:
                    c.execute("insert or replace into subs(id,item_id,student_id,file,fname,at,late,score,feedback) values(?,?,?,?,?,?,?,?,?)",
                              (r["id"], r["item_id"], r["student_id"], r["file"], r["fname"], r["at"], r["late"], r["score"], r["feedback"]))
                for r in tbls["comments"]:
                    c.execute("insert or replace into comments(id,item_id,user_id,body,at) values(?,?,?,?,?)",
                              (r["id"], r["item_id"], r["user_id"], r["body"], r["at"]))
                for r in tbls.get("activity_log", []):
                    c.execute("insert or replace into activity_log(id,user_id,action,detail,at) values(?,?,?,?,?)",
                              (r["id"], r.get("user_id"), r["action"], r.get("detail", ""), r["at"]))
                for fn, data in uploads.items():
                    try:
                        with open(os.path.join(UP, fn), "wb") as fh:
                            fh.write(data)
                    except OSError:
                        pass
                c.commit()
                return self.go("/login", msg="បាន Restore ទិន្នន័យដោយជោគជ័យ។ សូមចូលម្តងទៀត។")

            if p == "/class/new" and T:
                if f.get("name", "").strip():
                    nm = f["name"].strip()
                    c.execute("insert into classes(name) values(?)", (nm,))
                    log_act(c, u["id"], "បង្កើតថ្នាក់ថ្មី", nm)
                    c.commit()
                    return self.go("/", msg="បានបង្កើតថ្នាក់រៀនថ្មីដោយជោគជ័យ។")
                return self.go("/")
            m = re.fullmatch(r"/class/(\d+)/edit", p)
            if m and T:
                cid = int(m[1])
                nm = f.get("name", "").strip()
                if not nm:
                    return self.err(u, "សូមបញ្ចូលឈ្មោះថ្នាក់។")
                c.execute("update classes set name=? where id=?", (nm, cid))
                log_act(c, u["id"], "កែឈ្មោះថ្នាក់", f"id={cid} -> {nm}")
                c.commit()
                return self.go("/", msg="បានកែឈ្មោះថ្នាក់រៀនរួចរាល់។")
            m = re.fullmatch(r"/class/(\d+)/delete", p)
            if m and T:
                cid = int(m[1])
                for it in c.execute("select id from items where class_id=?", (cid,)).fetchall():
                    delete_item_data(c, it["id"])
                c.execute("delete from enroll where class_id=?", (cid,))
                c.execute("delete from classes where id=?", (cid,))
                log_act(c, u["id"], "លុបថ្នាក់រៀន", f"id={cid}")
                c.commit()
                return self.go("/", msg="បានលុបថ្នាក់រៀនចេញរួចរាល់។")
            if p == "/students" and T:
                un, nm, pw = f.get("username", "").strip().lower(), f.get("name", "").strip(), f.get("password", "")
                if not re.fullmatch(r"[a-z0-9_.]{2,30}", un):
                    return self.err(u, "ឈ្មោះអ្នកប្រើប្រើបានតែអក្សរ លេខ ចំណុច និង underscore ប៉ុណ្ណោះ។")
                row = c.execute("select * from users where username=?", (un,)).fetchone()
                if row and row["role"] != "student":
                    return self.err(u, "ឈ្មោះអ្នកប្រើនេះមិនមែនជាគណនីសិស្សទេ។")
                if not row:
                    if not nm or len(pw) < 8:
                        return self.err(u, "សិស្សថ្មីត្រូវការឈ្មោះពេញ និងពាក្យសម្ងាត់យ៉ាងតិច ៨ តួអក្សរ។")
                    c.execute("insert into users(name,role,username,pw) values(?,?,?,?)", (nm, "student", un, hp(pw)))
                    sid = c.execute("select id from users where username=?", (un,)).fetchone()[0]
                    log_act(c, u["id"], "បន្ថែមសិស្សថ្មី", f"{nm} ({un})")
                else:
                    sid = row["id"]
                    if nm:
                        c.execute("update users set name=? where id=?", (nm, sid))
                    if pw:
                        if len(pw) < 8:
                            return self.err(u, "ពាក្យសម្ងាត់ត្រូវមានយ៉ាងតិច ៨ តួអក្សរ។")
                        c.execute("update users set pw=? where id=?", (hp(pw), sid))
                    log_act(c, u["id"], "កែទិន្នន័យសិស្ស", un)
                for k in f:
                    m_c = re.fullmatch(r"c(\d+)", k)
                    if m_c:
                        c.execute("insert or ignore into enroll values(?,?)", (sid, int(m_c[1])))
                c.commit()
                return self.go("/students", msg="បានរក្សាទុកទិន្នន័យសិស្សដោយជោគជ័យ។")
            if p == "/students/bulk" and T:
                lines = [ln.strip() for ln in (f.get("bulk_lines", "") or "").splitlines() if ln.strip()]
                selected_cids = [int(m_c[1]) for k in f if (m_c := re.fullmatch(r"c(\d+)", k))]
                added_cnt = 0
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
                        added_cnt += 1
                    for cid in selected_cids:
                        c.execute("insert or ignore into enroll values(?,?)", (sid, cid))
                log_act(c, u["id"], "បញ្ចូលសិស្សជាក្រុម", f"added={added_cnt}")
                c.commit()
                return self.go("/students", msg=f"បានដំណើរការបញ្ចូលសិស្សជាក្រុម (បន្ថែមគណនីថ្មី {added_cnt} នាក់)។")
            if p == "/students/unenroll" and T:
                sid = to_int(f.get("student_id"))
                cid = to_int(f.get("class_id"))
                if not sid or not cid:
                    return self.err(u, "ទិន្នន័យមិនត្រឹមត្រូវ។")
                c.execute("delete from enroll where student_id=? and class_id=?", (sid, cid))
                log_act(c, u["id"], "ដកសិស្សចេញពីថ្នាក់", f"sid={sid}, cid={cid}")
                c.commit()
                return self.go("/students", msg="បានដកសិស្សចេញពីថ្នាក់រួចរាល់។")
            m = re.fullmatch(r"/students/(\d+)/delete", p)
            if m and T:
                sid = int(m[1])
                for sr in c.execute("select file from subs where student_id=?", (sid,)).fetchall():
                    rm_file(sr["file"])
                c.execute("delete from subs where student_id=?", (sid,))
                c.execute("delete from enroll where student_id=?", (sid,))
                c.execute("delete from sessions where user_id=?", (sid,))
                c.execute("delete from item_views where student_id=?", (sid,))
                c.execute("delete from users where id=? and role='student'", (sid,))
                log_act(c, u["id"], "លុបគណនីសិស្ស", f"sid={sid}")
                c.commit()
                return self.go("/students", msg="បានលុបគណនីសិស្សចេញរួចរាល់។")
            m = re.fullmatch(r"/class/(\d+)/item", p)
            if m and T:
                saved_fn = ""
                try:
                    base_cid = int(m[1])
                    kind = (f.get("kind") or "").strip()
                    title = (f.get("title") or "").strip()
                    if kind not in KINDS or not title:
                        return self.err(u, "សូមជ្រើសរើសប្រភេទ និងបញ្ចូលចំណងជើង។")
                    fn = fname = ""
                    if "file" in files and files["file"][0] and files["file"][1]:
                        fname = files["file"][0]
                        fn = save(*files["file"])
                        if not fn:
                            return self.err(u, f"ប្រភេទឯកសារនេះមិនត្រូវបានអនុញ្ញាត ឬមានទំហំធំជាង {MAX_MB} MB។")
                        saved_fn = fn
                    resub = 1 if f.get("allow_resubmit") == "1" else 0
                    lk = safe_external_url(f.get("link_url", ""))
                    opens_v = f.get("opens", "") if valid_dt(f.get("opens", "")) else ""
                    due_v = f.get("due", "") if valid_dt(f.get("due", "")) else ""
                    target_cids = []
                    for k in f:
                        m_ex = re.fullmatch(r"extra_c(\d+)", k)
                        if m_ex:
                            tc = to_int(m_ex[1])
                            if tc and c.execute("select 1 from classes where id=?", (tc,)).fetchone() and tc not in target_cids:
                                target_cids.append(tc)
                    if base_cid not in target_cids:
                        target_cids.insert(0, base_cid)
                    for idx, tcid in enumerate(target_cids):
                        if idx == 0:
                            use_fn = fn or ""
                        else:
                            use_fn = copy_stored_file(fn) if (fn and os.path.isfile(os.path.join(UP, fn))) else ""
                        use_fname = fname if use_fn else ""
                        c.execute("insert into items(class_id,kind,title,info,file,fname,opens,due,max_score,allow_resubmit,submissions_open,link_url) values(?,?,?,?,?,?,?,?,?,?,1,?)",
                                  (tcid, kind, title, f.get("info", "")[:MAX_COMMENT * 4], use_fn, use_fname,
                                   opens_v, due_v, (f.get("max_score") or "").strip(), resub, lk))
                    log_act(c, u["id"], "បង្ហោះធាតុថ្មី", f"{title} ({len(target_cids)} ថ្នាក់)")
                    c.commit()
                    return self.go(f"/class/{base_cid}", msg=f"បានបង្ហោះទៅកាន់ថ្នាក់ចំនួន {len(target_cids)} ដោយជោគជ័យ។")
                except Exception as exc:
                    c.rollback()
                    if saved_fn:
                        rm_file(saved_fn)
                    return self.err(u, f"មិនអាចបង្ហោះធាតុបានទេ៖ {exc}", 500)
            m = re.fullmatch(r"/item/(\d+)/edit", p)
            if m and T:
                iid = int(m[1])
                cur = c.execute("select * from items where id=?", (iid,)).fetchone()
                if not cur:
                    return self.err(u, "រកមិនឃើញទិន្នន័យនេះទេ។", 404)
                if f.get("kind") not in KINDS or not f.get("title", "").strip():
                    return self.err(u, "សូមជ្រើសរើសប្រភេទ និងបញ្ចូលចំណងជើង។")
                fn, fname = cur["file"], cur["fname"]
                if f.get("remove_file") == "1":
                    rm_file(cur["file"])
                    fn = fname = ""
                if "file" in files and files["file"][0] and files["file"][1]:
                    new_fname = files["file"][0]
                    new_fn = save(*files["file"])
                    if not new_fn:
                        return self.err(u, f"ប្រភេទឯកសារនេះមិនត្រូវបានអនុញ្ញាត ឬមានទំហំធំជាង {MAX_MB} MB។")
                    rm_file(fn)
                    fn, fname = new_fn, new_fname
                resub = 1 if f.get("allow_resubmit") == "1" else 0
                sub_open = 1 if f.get("submissions_open") == "1" else 0
                lk = safe_external_url(f.get("link_url", ""))
                opens_v = f.get("opens", "") if valid_dt(f.get("opens", "")) else ""
                due_v = f.get("due", "") if valid_dt(f.get("due", "")) else ""
                c.execute("update items set kind=?,title=?,info=?,file=?,fname=?,opens=?,due=?,max_score=?,allow_resubmit=?,submissions_open=?,link_url=? where id=?",
                          (f["kind"], f["title"].strip(), f.get("info", "")[:MAX_COMMENT * 4], fn, fname,
                           opens_v, due_v, f.get("max_score", "").strip(), resub, sub_open, lk, iid))
                log_act(c, u["id"], "កែប្រែធាតុ", f"id={iid} -> {f['title'].strip()}")
                c.commit()
                return self.go(f"/item/{iid}", msg="បានរក្សាទុកការកែប្រែធាតុរួចរាល់។")
            m = re.fullmatch(r"/item/(\d+)/copy", p)
            if m and T:
                iid = int(m[1])
                cur = c.execute("select * from items where id=?", (iid,)).fetchone()
                if not cur:
                    return self.err(u, "រកមិនឃើញទិន្នន័យនេះទេ។", 404)
                tcid = to_int(f.get("target_cid"))
                if not tcid:
                    return self.err(u, "ថ្នាក់គោលដៅមិនត្រឹមត្រូវ។")
                if not c.execute("select 1 from classes where id=?", (tcid,)).fetchone():
                    return self.err(u, "រកមិនឃើញថ្នាក់គោលដៅទេ។", 404)
                copied_fn = copy_stored_file(cur["file"])
                c.execute("insert into items(class_id,kind,title,info,file,fname,opens,due,max_score,allow_resubmit,submissions_open,link_url) values(?,?,?,?,?,?,?,?,?,?,?,?)",
                          (tcid, cur["kind"], cur["title"], cur["info"], copied_fn, cur["fname"] if copied_fn else "",
                           cur["opens"], cur["due"], cur["max_score"], cur["allow_resubmit"], cur["submissions_open"], cur["link_url"]))
                log_act(c, u["id"], "ចម្លងធាតុ", f"item={iid} -> class={tcid}")
                c.commit()
                return self.go(f"/class/{tcid}", msg="បានចម្លងធាតុចូលថ្នាក់ថ្មីដោយជោគជ័យ។")
            m = re.fullmatch(r"/item/(\d+)/toggle_open", p)
            if m and T:
                iid = int(m[1])
                cur = c.execute("select id,submissions_open from items where id=?", (iid,)).fetchone()
                if not cur:
                    return self.err(u, "រកមិនឃើញទិន្នន័យនេះទេ។", 404)
                nxt = 0 if cur["submissions_open"] else 1
                c.execute("update items set submissions_open=? where id=?", (nxt, iid))
                log_act(c, u["id"], "ប្តូរស្ថានភាពផ្ញើ", f"item={iid} -> open={nxt}")
                c.commit()
                msg = "បានបើកការទទួលផ្ញើកិច្ចការវិញ។" if nxt else "បានបិទការទទួលផ្ញើកិច្ចការបណ្តោះអាសន្ន។"
                return self.go(f"/item/{iid}", msg=msg)
            m = re.fullmatch(r"/item/(\d+)/delete", p)
            if m and T:
                iid = int(m[1])
                cur = delete_item_data(c, iid)
                if not cur:
                    return self.err(u, "រកមិនឃើញទិន្នន័យនេះទេ។", 404)
                log_act(c, u["id"], "លុបធាតុ", f"id={iid}")
                c.commit()
                return self.go(f"/class/{cur['class_id']}", msg="បានលុបធាតុចេញរួចរាល់។")
            m = re.fullmatch(r"/item/(\d+)/batch_grade", p)
            if m and T:
                iid = int(m[1])
                it = c.execute("select id from items where id=?", (iid,)).fetchone()
                if not it:
                    return self.err(u, "រកមិនឃើញទិន្នន័យនេះទេ។", 404)
                def_sc = (f.get("default_score", "") or "").strip()
                def_fb = (f.get("default_feedback", "") or "").strip()
                if not def_sc and not def_fb:
                    return self.go(f"/item/{iid}", msg="សូមបញ្ចូលពិន្ទុ ឬមតិយោបល់លំនាំដើមជាមុនសិន។")
                ungraded = c.execute("select id,score,feedback from subs where item_id=?", (iid,)).fetchall()
                upd_cnt = 0
                for s in ungraded:
                    if not (s["score"] or "").strip():
                        new_fb = (s["feedback"] or "").strip() or def_fb
                        c.execute("update subs set score=?,feedback=? where id=?", (def_sc or s["score"], new_fb, s["id"]))
                        upd_cnt += 1
                log_act(c, u["id"], "ដាក់ពិន្ទុជាក្រុម", f"item={iid}, updated={upd_cnt}")
                c.commit()
                return self.go(f"/item/{iid}", msg=f"បានបំពេញពិន្ទុសម្រាប់សិស្សចំនួន {upd_cnt} នាក់។")
            m = re.fullmatch(r"/item/(\d+)/mark_read", p)
            if m and not T:
                iid = int(m[1])
                i = c.execute("select * from items where id=?", (iid,)).fetchone()
                if not i or not member(c, u, i["class_id"]):
                    return self.err(u, "រកមិនឃើញទិន្នន័យនេះទេ។", 404)
                c.execute("insert or replace into item_views(item_id,student_id,viewed_at) values(?,?,?)", (iid, u["id"], now()))
                c.commit()
                return self.go(f"/item/{iid}", msg="បានសម្គាល់ថាមើលមេរៀនរួចរាល់។")
            m = re.fullmatch(r"/item/(\d+)/comment", p)
            if m:
                iid = int(m[1])
                i = c.execute("select * from items where id=?", (iid,)).fetchone()
                if not i or not member(c, u, i["class_id"]):
                    return self.err(u, "រកមិនឃើញទិន្នន័យនេះទេ។", 404)
                txt = (f.get("body", "") or "").strip()
                if not txt:
                    return self.err(u, "សូមសរសេរមតិយោបល់ ឬសំណួរជាមុនសិន។")
                if len(txt) > MAX_COMMENT:
                    return self.err(u, f"មតិយោបល់វែងពេក (អតិបរមា {MAX_COMMENT} តួអក្សរ)។")
                c.execute("insert into comments(item_id,user_id,body,at) values(?,?,?,?)", (iid, u["id"], txt, now()))
                c.commit()
                return self.go(f"/item/{iid}", msg="បានផ្ញើមតិយោបល់ដោយជោគជ័យ។")
            m = re.fullmatch(r"/item/(\d+)/submit", p)
            if m and not T:
                i = c.execute("select * from items where id=?", (int(m[1]),)).fetchone()
                if not i or i["kind"] == "lesson" or not member(c, u, i["class_id"]):
                    return self.err(u, "រកមិនឃើញទិន្នន័យនេះទេ។", 404)
                if not i["submissions_open"]:
                    return self.err(u, "ការទទួលកិច្ចការនេះត្រូវបានបិទហើយ។")
                t = now()
                if i["opens"] and t < i["opens"]:
                    return self.err(u, "មិនទាន់ដល់ម៉ោងបើកទេ។")
                if i["kind"] == "exam" and i["due"] and t > i["due"]:
                    return self.err(u, "ការប្រឡងនេះបានបិទហើយ។")
                if "file" not in files:
                    return self.err(u, "សូមជ្រើសរើសឯកសារជាមុនសិន។")
                old = c.execute("select * from subs where item_id=? and student_id=?", (i["id"], u["id"])).fetchone()
                if old and (i["kind"] == "exam" or ((old["score"] or old["feedback"]) and not i["allow_resubmit"])):
                    return self.err(u, "កិច្ចការរបស់អ្នកមិនអាចកែប្រែបានទៀតទេ។")
                fn = save(*files["file"])
                if not fn:
                    return self.err(u, f"ប្រភេទឯកសារនេះមិនត្រូវបានអនុញ្ញាត ឬមានទំហំធំជាង {MAX_MB} MB។")
                try:
                    late = 1 if (i["due"] and t > i["due"]) else 0
                    if old:
                        rm_file(old["file"])
                        c.execute("update subs set file=?,fname=?,at=?,late=? where id=?", (fn, files["file"][0], t, late, old["id"]))
                    else:
                        c.execute("insert into subs(item_id,student_id,file,fname,at,late) values(?,?,?,?,?,?)", (i["id"], u["id"], fn, files["file"][0], t, late))
                    log_act(c, u["id"], "ផ្ញើកិច្ចការ", f"item={i['id']}, file={files['file'][0]}")
                    c.commit()
                except Exception:
                    c.rollback()
                    rm_file(fn)
                    return self.err(u, "មិនអាចផ្ញើកិច្ចការបានទេ។ សូមព្យាយាមម្តងទៀត។", 500)
                return self.go(f"/item/{i['id']}", msg="បានផ្ញើឯកសារកិច្ចការដោយជោគជ័យ។")
            m = re.fullmatch(r"/grade/(\d+)", p)
            if m and T:
                s = c.execute("select item_id from subs where id=?", (int(m[1]),)).fetchone()
                if not s:
                    return self.err(u, "រកមិនឃើញទិន្នន័យនេះទេ។", 404)
                fb = f.get("feedback", "").strip()
                if len(fb) > MAX_COMMENT:
                    return self.err(u, f"មតិយោបល់វែងពេក (អតិបរមា {MAX_COMMENT} តួអក្សរ)។")
                c.execute("update subs set score=?,feedback=? where id=?", (f.get("score", "").strip(), fb, int(m[1])))
                log_act(c, u["id"], "ដាក់ពិន្ទុ", f"sub={m[1]} -> score={f.get('score', '').strip()}")
                c.commit()
                return self.go(f"/item/{s['item_id']}", msg="បានរក្សាទុកពិន្ទុ និងមតិយោបល់រួចរាល់។")
            self.err(u, "មិនត្រូវបានអនុញ្ញាតទេ។", 403)
        finally:
            c.close()


if __name__ == "__main__":
    init()
    port = to_int(os.environ.get("PORT")) or to_int(sys.argv[1] if len(sys.argv) > 1 else None, 8000)
    print(f"Portal running. Open http://localhost:{port}  (stop with Ctrl+C)", flush=True)
    ThreadingHTTPServer(("0.0.0.0", port), H).serve_forever()
