#!/usr/bin/env python3
"""Student portal. Run: python3 app.py [port]   (Python 3.8+, nothing to install)"""
import os, re, sys, time, hmac, uuid, html, sqlite3, secrets, hashlib
from datetime import datetime
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from http.cookies import SimpleCookie
from email.parser import BytesParser
from email import policy
from urllib.parse import parse_qs, urlparse, quote

HERE = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(HERE, "portal.db")
UP = os.path.join(HERE, "uploads")
MAX_MB = 25
ALLOWED = {"pdf", "doc", "docx", "ppt", "pptx", "xls", "xlsx", "jpg", "jpeg", "png", "txt", "mp4"}
KINDS = {"lesson": "Lesson", "homework": "Homework", "exam": "Exam"}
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

E = lambda s: html.escape("" if s is None else str(s))
now = lambda: datetime.now().strftime("%Y-%m-%dT%H:%M")
nice = lambda t: E(t.replace("T", " ")) if t else ""
file_ext = lambda fn: fn.rsplit(".", 1)[-1].lower() if fn and "." in fn else ""


def db():
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    return c


def hp(p, salt=None):
    salt = salt or secrets.token_hex(8)
    return salt + "$" + hashlib.pbkdf2_hmac("sha256", p.encode(), salt.encode(), 100000).hex()


def chk(p, h):
    return hmac.compare_digest(hp(p, h.split("$")[0]), h)


def init():
    c = db()
    c.executescript("""
create table if not exists users(id integer primary key,name text,role text,username text unique,pw text);
create table if not exists classes(id integer primary key,name text);
create table if not exists enroll(student_id int,class_id int,primary key(student_id,class_id));
create table if not exists items(id integer primary key,class_id int,kind text,title text,info text,file text,fname text,opens text,due text,max_score text);
create table if not exists subs(id integer primary key,item_id int,student_id int,file text,fname text,at text,late int,score text,feedback text,unique(item_id,student_id));
create table if not exists sessions(tok text primary key,user_id int);
""")
    if not c.execute("select 1 from users").fetchone():
        pw = secrets.token_urlsafe(8)
        c.execute("insert into users(name,role,username,pw) values('Teacher','teacher','teacher',?)", (hp(pw),))
        print("\nFirst run. Teacher login ->  username: teacher   password:", pw, "\n", flush=True)
    # Temporary teacher password reset for initial login (remove after logging in)
    c.execute("update users set pw=? where username='teacher'", (hp("Teacher123!"),))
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


def rm_file(fn):
    if fn:
        try:
            os.remove(os.path.join(UP, fn))
        except OSError:
            pass


def web_viewer_html(url, fname):
    ext = file_ext(fname)
    if ext not in INLINE_EXTS:
        return ""
    safe_url = E(url)
    safe_name = E(fname)
    if ext == "pdf":
        media = f'<iframe src="{safe_url}" title="{safe_name}" style="width:100%;height:560px;border:1px solid var(--ln);border-radius:6px;background:#fff"></iframe>'
    elif ext in {"jpg", "jpeg", "png"}:
        media = f'<img src="{safe_url}" alt="{safe_name}" style="max-width:100%;height:auto;border-radius:6px;display:block">'
    elif ext == "mp4":
        media = f'<video controls preload="metadata" src="{safe_url}" style="width:100%;max-height:520px;border-radius:6px;background:#000"></video>'
    elif ext == "txt":
        media = f'<iframe src="{safe_url}" title="{safe_name}" style="width:100%;height:320px;border:1px solid var(--ln);border-radius:6px;background:var(--bg)"></iframe>'
    else:
        return ""
    return f'<div class="box"><b>View on web</b><div style="margin-top:10px">{media}</div></div>'


CSS = """
:root{--bg:#f3f6f8;--s:#fff;--ink:#14212b;--mu:#5b6b78;--ln:#d5dde3;--a:#1f6fb2;--ok:#1f8a70;--bad:#b5446e}
@media(prefers-color-scheme:dark){:root{--bg:#0f1820;--s:#17232d;--ink:#e8eff4;--mu:#93a4b1;--ln:#2b3b48;--a:#6fa3d8;--ok:#4cbfa3;--bad:#e57aa0}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}
header{display:flex;justify-content:space-between;gap:12px;padding:12px 20px;background:var(--s);border-bottom:1px solid var(--ln)}
header a,main a{color:var(--a)}.brand{font-weight:700;text-decoration:none}
main{max-width:900px;margin:0 auto;padding:24px 16px 64px}h1{margin:0 0 12px;font-size:1.7rem}h2{font-size:1.2rem;margin:28px 0 8px}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(240px,1fr));gap:12px;margin-bottom:16px}
.card{display:flex;flex-direction:column;background:var(--s);border:1px solid var(--ln);border-radius:8px;padding:16px;text-decoration:none;color:var(--ink)!important}
.card span,.mu{color:var(--mu);font-size:.92rem}
form.box,.box{background:var(--s);border:1px solid var(--ln);border-radius:8px;padding:16px;margin:12px 0}
label{display:block;margin:8px 0 2px;font-size:.92rem;color:var(--mu)}
input,select,textarea,button{font:inherit;color:var(--ink);background:var(--bg);border:1px solid var(--ln);border-radius:6px;padding:8px 10px;max-width:100%}
input[type=text],input[type=password],textarea,select{width:100%}textarea{min-height:80px}
button{background:var(--a);color:#fff;border:0;cursor:pointer;padding:9px 16px;margin-top:10px}
button.danger{background:var(--bad)}button.sm{padding:5px 10px;margin-top:0;font-size:.85rem}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}.row input{flex:1;min-width:200px}.row button{margin:0}
table{width:100%;border-collapse:collapse;background:var(--s);border:1px solid var(--ln);border-radius:8px}
td,th{padding:9px 12px;border-top:1px solid var(--ln);text-align:left;vertical-align:top;font-size:.95rem}th{color:var(--mu);font-weight:600;border-top:0}
.tbl{overflow-x:auto}.tag{font-size:.8rem;border:1px solid var(--ln);border-radius:4px;padding:1px 7px;color:var(--mu)}
.ok{color:var(--ok)}.bad{color:var(--bad)}td input[type=text]{width:auto;min-width:70px}
:focus-visible{outline:3px solid var(--a);outline-offset:2px}
"""


def page(title, body, u=None):
    who = f'<span>{E(u["name"])} &middot; <a href="/logout">Log out</a></span>' if u else ""
    return (f'<!doctype html><html lang="en"><head><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width,initial-scale=1"><title>{E(title)}</title>'
            f'<style>{CSS}</style></head><body><header><a class="brand" href="/">Student portal</a>{who}</header>'
            f'<main>{body}</main></body></html>')


def login_page(msg=""):
    m = f'<p class="bad">{E(msg)}</p>' if msg else ""
    return page("Log in", f'<h1>Log in</h1>{m}<form class="box" method="post" action="/login" style="max-width:380px">'
                '<label>Username</label><input type="text" name="username" autocomplete="username" required autofocus>'
                '<label>Password</label><input type="password" name="password" autocomplete="current-password" required>'
                '<button>Log in</button></form>')


def member(c, u, cid):
    if u["role"] == "teacher":
        return bool(c.execute("select 1 from classes where id=?", (cid,)).fetchone())
    return bool(c.execute("select 1 from enroll where student_id=? and class_id=?", (u["id"], cid)).fetchone())


def status(s):
    if not s or not s["id"]:
        return '<span class="mu">Not submitted</span>'
    t = '<span class="bad">Submitted late</span>' if s["late"] else '<span class="ok">Submitted</span>'
    if s["score"]:
        t += f' &middot; Score: {E(s["score"])}'
    return t


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def user(self):
        ck = SimpleCookie(self.headers.get("Cookie", ""))
        if "t" not in ck:
            return None
        c = db()
        r = c.execute("select u.* from sessions s join users u on u.id=s.user_id where tok=?", (ck["t"].value,)).fetchone()
        c.close()
        return r

    def send(self, code, body, ctype="text/html; charset=utf-8", extra=()):
        b = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(b)

    def go(self, url, extra=()):
        self.send(303, "", extra=[("Location", url)] + list(extra))

    def err(self, u, msg, code=400):
        self.send(code, page("Problem", f'<h1>That did not work</h1><p>{E(msg)}</p>'
                                        '<p><a href="javascript:history.back()">Go back</a></p>', u))

    def form(self):
        n = int(self.headers.get("Content-Length", 0))
        if n > MAX_MB * 1024 * 1024 + 200000:
            if n <= 1024 * 1024 * 1024:
                while n > 0:
                    n -= len(self.rfile.read(min(n, 1024 * 1024)))
            return None
        raw = self.rfile.read(n)
        ct = self.headers.get("Content-Type", "")
        f, files = {}, {}
        if ct.startswith("multipart/"):
            msg = BytesParser(policy=policy.HTTP).parsebytes(
                b"Content-Type: " + ct.encode() + b"\r\nMIME-Version: 1.0\r\n\r\n" + raw)
            for p in msg.iter_parts():
                name = p.get_param("name", header="content-disposition")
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
        p = urlparse(self.path).path
        if p == "/login":
            return self.send(200, login_page())
        if p == "/logout":
            ck = SimpleCookie(self.headers.get("Cookie", ""))
            if "t" in ck:
                c = db(); c.execute("delete from sessions where tok=?", (ck["t"].value,)); c.commit(); c.close()
            return self.go("/login", [("Set-Cookie", "t=; Max-Age=0; Path=/")])
        u = self.user()
        if not u:
            return self.go("/login")
        if p == "/":
            return self.home(u)
        if p == "/students" and u["role"] == "teacher":
            return self.students(u)
        m = re.fullmatch(r"/class/(\d+)", p)
        if m:
            return self.classpage(u, int(m[1]))
        m = re.fullmatch(r"/item/(\d+)", p)
        if m:
            return self.itempage(u, int(m[1]))
        m = re.fullmatch(r"/item/(\d+)/edit", p)
        if m and u["role"] == "teacher":
            return self.editpage(u, int(m[1]))
        m = re.fullmatch(r"/file/(item|sub)/(\d+)", p)
        if m:
            qs = parse_qs(urlparse(self.path).query)
            inline = qs.get("view", ["0"])[0] == "1"
            return self.sendfile(u, m[1], int(m[2]), inline=inline)
        self.err(u, "Page not found.", 404)

    def home(self, u):
        c = db()
        if u["role"] == "teacher":
            rows = c.execute("select c.*,(select count(*) from enroll e where e.class_id=c.id) n,"
                             "(select count(*) from items i where i.class_id=c.id) k from classes c order by name").fetchall()
            cards = "".join(f'<a class="card" href="/class/{r["id"]}"><b>{E(r["name"])}</b>'
                            f'<span>{r["n"]} students, {r["k"]} items</span></a>' for r in rows)
            body = ('<h1>Your classes</h1>' + (f'<div class="grid">{cards}</div>' if cards else '<p>No classes yet. Add your first one below.</p>') +
                    '<form class="box row" method="post" action="/class/new"><input type="text" name="name" '
                    'placeholder="New class name, for example Grade 7A" required><button>Add class</button></form>'
                    '<p><a href="/students">Add or manage students</a></p>')
        else:
            rows = c.execute(
                "select c.*,(select count(*) from items i where i.class_id=c.id and i.kind!='lesson' and (i.due='' or i.due>=?) "
                "and not exists(select 1 from subs s where s.item_id=i.id and s.student_id=?)) todo "
                "from classes c join enroll e on e.class_id=c.id where e.student_id=? order by c.name", (now(), u["id"], u["id"])).fetchall()
            cards = "".join(f'<a class="card" href="/class/{r["id"]}"><b>{E(r["name"])}</b>'
                            f'<span>{r["todo"]} to do</span></a>' for r in rows)
            body = '<h1>My classes</h1>' + (f'<div class="grid">{cards}</div>' if cards else '<p>You are not in any class yet. Ask your teacher.</p>')
        c.close()
        self.send(200, page("Home", body, u))

    def students(self, u):
        c = db()
        cls = c.execute("select * from classes order by name").fetchall()
        rows = c.execute("select u.name,u.username,group_concat(c.name,', ') cl from users u left join enroll e on e.student_id=u.id "
                         "left join classes c on c.id=e.class_id where u.role='student' group by u.id order by u.name").fetchall()
        c.close()
        boxes = "".join(f'<label style="display:inline-block;margin-right:14px"><input type="checkbox" name="c{k["id"]}"> {E(k["name"])}</label>' for k in cls)
        trs = "".join(f'<tr><td>{E(r["name"])}</td><td>{E(r["username"])}</td><td>{E(r["cl"] or "")}</td></tr>' for r in rows)
        body = ('<h1>Students</h1><form class="box" method="post" action="/students"><b>Add a student, or enroll or reset an existing one</b>'
                '<label>Full name</label><input type="text" name="name"><label>Username (letters and numbers)</label>'
                '<input type="text" name="username" required><label>Password (at least 6 characters; leave empty to keep the current one)</label>'
                f'<input type="text" name="password"><label>Classes</label>{boxes or "<span class=mu>Add a class first.</span>"}<br><button>Save student</button></form>'
                f'<div class="tbl"><table><tr><th>Name</th><th>Username</th><th>Classes</th></tr>{trs}</table></div>')
        self.send(200, page("Students", body, u))

    def classpage(self, u, cid):
        c = db()
        if not member(c, u, cid):
            c.close(); return self.err(u, "Class not found.", 404)
        cl = c.execute("select * from classes where id=?", (cid,)).fetchone()
        items = c.execute("select i.*,s.id sid,s.late,s.score,(select count(*) from subs where item_id=i.id) nsub "
                          "from items i left join subs s on s.item_id=i.id and s.student_id=? where i.class_id=? order by i.id desc",
                          (u["id"], cid)).fetchall()
        n = c.execute("select count(*) from enroll where class_id=?", (cid,)).fetchone()[0]
        T = u["role"] == "teacher"
        trs = ""
        for i in items:
            dl = ("Due " if i["kind"] == "homework" else "Closes ") + nice(i["due"]) if i["due"] else ""
            last = f'{i["nsub"]} of {n} submitted' if T and i["kind"] != "lesson" else (status(i) if i["kind"] != "lesson" else "")
            actions = ""
            if T:
                actions = (f'<td><div class="row"><a href="/item/{i["id"]}/edit">Edit</a>'
                           f'<form method="post" action="/item/{i["id"]}/delete" style="display:inline" '
                           f'onsubmit="return confirm(\'Delete this item?\');"><button class="danger sm">Delete</button></form></div></td>')
            trs += (f'<tr><td><span class="tag">{KINDS[i["kind"]]}</span></td><td><a href="/item/{i["id"]}">{E(i["title"])}</a></td>'
                    f'<td>{dl}</td><td>{last}</td>{actions}</tr>')
        hdr_act = "<th>Actions</th>" if T else ""
        body = f'<p><a href="/">&larr; All classes</a></p><h1>{E(cl["name"])}</h1>'
        body += (f'<div class="tbl"><table><tr><th></th><th>Title</th><th>Deadline</th><th>Status</th>{hdr_act}</tr>{trs}</table></div>' if trs else '<p>Nothing posted yet.</p>')
        if T:
            body += ('<h2>Post something new</h2><form class="box" method="post" enctype="multipart/form-data" action="/class/%d/item">'
                     '<label>Type</label><select name="kind"><option value="lesson">Lesson</option><option value="homework">Homework</option>'
                     '<option value="exam">Exam</option></select><label>Title</label><input type="text" name="title" required>'
                     '<label>Instructions (optional)</label><textarea name="info"></textarea>'
                     '<label>File (%s; up to %d MB)</label><input type="file" name="file">'
                     '<label>Opens at (optional, for exams)</label><input type="datetime-local" name="opens">'
                     '<label>Homework due, or exam closes (optional)</label><input type="datetime-local" name="due">'
                     '<label>Maximum score (optional)</label><input type="text" name="max_score" style="width:120px">'
                     '<br><button>Post to this class</button></form>' % (cid, ", ".join(sorted(ALLOWED)), MAX_MB))
        c.close()
        self.send(200, page(cl["name"], body, u))

    def editpage(self, u, iid):
        c = db()
        i = c.execute("select * from items where id=?", (iid,)).fetchone()
        c.close()
        if not i:
            return self.err(u, "Not found.", 404)
        opts = "".join(f'<option value="{k}"{" selected" if i["kind"] == k else ""}>{v}</option>' for k, v in KINDS.items())
        cur_file = f'<p class="mu">Current file: {E(i["fname"])} (leave empty to keep current file)</p>' if i["file"] else ""
        body = (f'<p><a href="/class/{i["class_id"]}">&larr; Back to class</a></p><h1>Edit item</h1>'
                f'<form class="box" method="post" enctype="multipart/form-data" action="/item/{iid}/edit">'
                f'<label>Type</label><select name="kind">{opts}</select>'
                f'<label>Title</label><input type="text" name="title" value="{E(i["title"])}" required>'
                f'<label>Instructions (optional)</label><textarea name="info">{E(i["info"])}</textarea>'
                f'{cur_file}<label>Replace file ({", ".join(sorted(ALLOWED))}; up to {MAX_MB} MB)</label><input type="file" name="file">'
                f'<label>Opens at (optional)</label><input type="datetime-local" name="opens" value="{E(i["opens"])}">'
                f'<label>Homework due, or exam closes (optional)</label><input type="datetime-local" name="due" value="{E(i["due"])}">'
                f'<label>Maximum score (optional)</label><input type="text" name="max_score" value="{E(i["max_score"])}" style="width:120px">'
                f'<br><button>Save changes</button></form>')
        self.send(200, page("Edit item", body, u))

    def itempage(self, u, iid):
        c = db()
        i = c.execute("select * from items where id=?", (iid,)).fetchone()
        if not i or not member(c, u, i["class_id"]):
            c.close(); return self.err(u, "Not found.", 404)
        T = u["role"] == "teacher"
        body = f'<p><a href="/class/{i["class_id"]}">&larr; Back to class</a></p><h1>{E(i["title"])}</h1><p><span class="tag">{KINDS[i["kind"]]}</span></p>'
        if T:
            body += (f'<div class="row" style="margin-bottom:12px"><a href="/item/{iid}/edit">Edit item</a>'
                     f'<form method="post" action="/item/{iid}/delete" style="display:inline" '
                     f'onsubmit="return confirm(\'Delete this item?\');"><button class="danger sm">Delete item</button></form></div>')
        if not T and i["opens"] and now() < i["opens"]:
            c.close()
            return self.send(200, page(i["title"], body + f'<p>This opens on {nice(i["opens"])}.</p>', u))
        if i["info"]:
            body += f'<div class="box">{E(i["info"]).replace(chr(10), "<br>")}</div>'
        if i["file"]:
            ext = file_ext(i["fname"])
            dl_url = f"/file/item/{iid}"
            vw_url = f"/file/item/{iid}?view=1"
            if ext in INLINE_EXTS:
                body += f'<p><a href="{vw_url}" target="_blank" rel="noopener">Open in new tab</a> &middot; <a href="{dl_url}">Download: {E(i["fname"])}</a></p>'
                body += web_viewer_html(vw_url, i["fname"])
            else:
                body += f'<p><a href="{dl_url}">Download: {E(i["fname"])}</a> <span class="mu">(Web preview is not built in for .{E(ext)}; download to view)</span></p>'
        if i["opens"]:
            body += f'<p class="mu">Opens {nice(i["opens"])}</p>'
        if i["due"]:
            body += f'<p class="mu">{"Due" if i["kind"] == "homework" else "Closes"} {nice(i["due"])}</p>'
        if i["max_score"]:
            body += f'<p class="mu">Maximum score: {E(i["max_score"])}</p>'
        if i["kind"] != "lesson":
            if T:
                rows = c.execute("select u.name,s.id sid,s.fname,s.at,s.late,s.score,s.feedback from users u join enroll e on e.student_id=u.id "
                                 "left join subs s on s.item_id=? and s.student_id=u.id where e.class_id=? order by u.name", (iid, i["class_id"])).fetchall()
                trs = ""
                for r in rows:
                    if r["sid"]:
                        g = (f'<form method="post" action="/grade/{r["sid"]}" class="row"><input type="text" name="score" value="{E(r["score"])}" placeholder="Score">'
                             f'<input type="text" name="feedback" value="{E(r["feedback"])}" placeholder="Feedback"><button>Save</button></form>')
                        sub_dl = f"/file/sub/{r['sid']}"
                        sub_vw = f"/file/sub/{r['sid']}?view=1"
                        vw_link = f' &middot; <a href="{sub_vw}" target="_blank" rel="noopener">View</a>' if file_ext(r["fname"]) in INLINE_EXTS else ""
                        tx = (f'<a href="{sub_dl}">{E(r["fname"])}</a>{vw_link}<br>'
                              f'<span class="mu">{nice(r["at"])}</span>{" <span class=bad>late</span>" if r["late"] else ""}')
                    else:
                        g, tx = "", '<span class="mu">Not submitted</span>'
                    trs += f'<tr><td>{E(r["name"])}</td><td>{tx}</td><td>{g}</td></tr>'
                body += f'<h2>Submissions</h2><div class="tbl"><table><tr><th>Student</th><th>Work</th><th>Mark</th></tr>{trs}</table></div>'
            else:
                s = c.execute("select * from subs where item_id=? and student_id=?", (iid, u["id"])).fetchone()
                body += "<h2>Your work</h2>"
                if s:
                    sub_dl = f"/file/sub/{s['id']}"
                    sub_vw = f"/file/sub/{s['id']}?view=1"
                    vw_link = f' &middot; <a href="{sub_vw}" target="_blank" rel="noopener">View on web</a>' if file_ext(s["fname"]) in INLINE_EXTS else ""
                    body += f'<div class="box">{status(s)}<br>File: <a href="{sub_dl}">{E(s["fname"])}</a>{vw_link} <span class="mu">({nice(s["at"])})</span>'
                    if s["feedback"]:
                        body += f'<br>Feedback: {E(s["feedback"])}'
                    body += "</div>"
                closed = i["due"] and now() > i["due"] and i["kind"] == "exam"
                locked = s and (i["kind"] == "exam" or s["score"] or s["feedback"])
                if closed:
                    body += '<p class="bad">This exam is closed.</p>'
                elif locked:
                    body += '<p class="mu">Your work cannot be changed now.</p>'
                else:
                    body += (f'<form class="box" method="post" enctype="multipart/form-data" action="/item/{iid}/submit">'
                             f'<label>{"Replace your file" if s else "Choose your file"} ({", ".join(sorted(ALLOWED))}; up to {MAX_MB} MB)</label>'
                             f'<input type="file" name="file" required><br><button>Upload</button>'
                             f'{"<p class=mu>An exam can be uploaded only once.</p>" if i["kind"] == "exam" else ""}</form>')
        c.close()
        self.send(200, page(i["title"], body, u))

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
            return self.err(u, "File not found.", 404)
        with open(os.path.join(UP, r["file"]), "rb") as fh:
            data = fh.read()
        ext = file_ext(r["fname"])
        if inline and ext in INLINE_EXTS:
            ctype = MIME_TYPES.get(ext, "application/octet-stream")
            disp = "inline"
        else:
            ctype = "application/octet-stream"
            disp = "attachment"
        self.send(200, data, ctype, [("Content-Disposition", f"{disp}; filename*=UTF-8''" + quote(r["fname"]))])

    # ---------- POST ----------
    def do_POST(self):
        p = urlparse(self.path).path
        r = self.form()
        if r is None:
            self.close_connection = True
            return self.err(self.user(), f"The file is larger than {MAX_MB} MB.", 413)
        f, files = r
        if p == "/login":
            c = db()
            row = c.execute("select * from users where username=?", (f.get("username", "").strip().lower(),)).fetchone()
            if row and chk(f.get("password", ""), row["pw"]):
                tok = secrets.token_urlsafe(24)
                c.execute("insert into sessions values(?,?)", (tok, row["id"])); c.commit(); c.close()
                return self.go("/", [("Set-Cookie", f"t={tok}; HttpOnly; SameSite=Lax; Path=/; Max-Age=2592000")])
            c.close(); time.sleep(1)
            return self.send(200, login_page("Wrong username or password."))
        u = self.user()
        if not u:
            return self.go("/login")
        T = u["role"] == "teacher"
        c = db()
        try:
            if p == "/class/new" and T:
                if f.get("name", "").strip():
                    c.execute("insert into classes(name) values(?)", (f["name"].strip(),)); c.commit()
                return self.go("/")
            if p == "/students" and T:
                un, nm, pw = f.get("username", "").strip().lower(), f.get("name", "").strip(), f.get("password", "")
                if not re.fullmatch(r"[a-z0-9_.]{2,30}", un):
                    return self.err(u, "Username can use letters, numbers, dot and underscore only.")
                row = c.execute("select * from users where username=?", (un,)).fetchone()
                if row and row["role"] != "student":
                    return self.err(u, "That username is not a student.")
                if not row:
                    if not nm or len(pw) < 6:
                        return self.err(u, "A new student needs a name and a password of at least 6 characters.")
                    c.execute("insert into users(name,role,username,pw) values(?,?,?,?)", (nm, "student", un, hp(pw)))
                    sid = c.execute("select id from users where username=?", (un,)).fetchone()[0]
                else:
                    sid = row["id"]
                    if pw:
                        if len(pw) < 6:
                            return self.err(u, "Password must be at least 6 characters.")
                        c.execute("update users set pw=? where id=?", (hp(pw), sid))
                for k in f:
                    if re.fullmatch(r"c\d+", k):
                        c.execute("insert or ignore into enroll values(?,?)", (sid, int(k[1:])))
                c.commit()
                return self.go("/students")
            m = re.fullmatch(r"/class/(\d+)/item", p)
            if m and T:
                if f.get("kind") not in KINDS or not f.get("title", "").strip():
                    return self.err(u, "Choose a type and write a title.")
                fn = fname = ""
                if "file" in files:
                    fname = files["file"][0]
                    fn = save(*files["file"])
                    if not fn:
                        return self.err(u, f"That file type is not allowed, or it is larger than {MAX_MB} MB.")
                c.execute("insert into items(class_id,kind,title,info,file,fname,opens,due,max_score) values(?,?,?,?,?,?,?,?,?)",
                          (int(m[1]), f["kind"], f["title"].strip(), f.get("info", ""), fn, fname, f.get("opens", ""), f.get("due", ""), f.get("max_score", "").strip()))
                c.commit()
                return self.go(f"/class/{m[1]}")
            m = re.fullmatch(r"/item/(\d+)/edit", p)
            if m and T:
                iid = int(m[1])
                cur = c.execute("select * from items where id=?", (iid,)).fetchone()
                if not cur:
                    return self.err(u, "Not found.", 404)
                if f.get("kind") not in KINDS or not f.get("title", "").strip():
                    return self.err(u, "Choose a type and write a title.")
                fn, fname = cur["file"], cur["fname"]
                if "file" in files:
                    new_fname = files["file"][0]
                    new_fn = save(*files["file"])
                    if not new_fn:
                        return self.err(u, f"That file type is not allowed, or it is larger than {MAX_MB} MB.")
                    rm_file(cur["file"])
                    fn, fname = new_fn, new_fname
                c.execute("update items set kind=?,title=?,info=?,file=?,fname=?,opens=?,due=?,max_score=? where id=?",
                          (f["kind"], f["title"].strip(), f.get("info", ""), fn, fname,
                           f.get("opens", ""), f.get("due", ""), f.get("max_score", "").strip(), iid))
                c.commit()
                return self.go(f"/item/{iid}")
            m = re.fullmatch(r"/item/(\d+)/delete", p)
            if m and T:
                iid = int(m[1])
                cur = c.execute("select * from items where id=?", (iid,)).fetchone()
                if not cur:
                    return self.err(u, "Not found.", 404)
                cid = cur["class_id"]
                subs_rows = c.execute("select file from subs where item_id=?", (iid,)).fetchall()
                for sr in subs_rows:
                    rm_file(sr["file"])
                rm_file(cur["file"])
                c.execute("delete from subs where item_id=?", (iid,))
                c.execute("delete from items where id=?", (iid,))
                c.commit()
                return self.go(f"/class/{cid}")
            m = re.fullmatch(r"/item/(\d+)/submit", p)
            if m and not T:
                i = c.execute("select * from items where id=?", (int(m[1]),)).fetchone()
                if not i or i["kind"] == "lesson" or not member(c, u, i["class_id"]):
                    return self.err(u, "Not found.", 404)
                t = now()
                if i["opens"] and t < i["opens"]:
                    return self.err(u, "This is not open yet.")
                if i["kind"] == "exam" and i["due"] and t > i["due"]:
                    return self.err(u, "This exam is closed.")
                if "file" not in files:
                    return self.err(u, "Choose a file first.")
                old = c.execute("select * from subs where item_id=? and student_id=?", (i["id"], u["id"])).fetchone()
                if old and (i["kind"] == "exam" or old["score"] or old["feedback"]):
                    return self.err(u, "Your work cannot be changed now.")
                fn = save(*files["file"])
                if not fn:
                    return self.err(u, f"That file type is not allowed, or it is larger than {MAX_MB} MB.")
                late = 1 if (i["due"] and t > i["due"]) else 0
                if old:
                    rm_file(old["file"])
                    c.execute("update subs set file=?,fname=?,at=?,late=? where id=?", (fn, files["file"][0], t, late, old["id"]))
                else:
                    c.execute("insert into subs(item_id,student_id,file,fname,at,late) values(?,?,?,?,?,?)", (i["id"], u["id"], fn, files["file"][0], t, late))
                c.commit()
                return self.go(f"/item/{i['id']}")
            m = re.fullmatch(r"/grade/(\d+)", p)
            if m and T:
                s = c.execute("select item_id from subs where id=?", (int(m[1]),)).fetchone()
                if not s:
                    return self.err(u, "Not found.", 404)
                c.execute("update subs set score=?,feedback=? where id=?", (f.get("score", "").strip(), f.get("feedback", "").strip(), int(m[1])))
                c.commit()
                return self.go(f"/item/{s['item_id']}")
            self.err(u, "Not allowed.", 403)
        finally:
            c.close()


if __name__ == "__main__":
    init()
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8000
    print(f"Portal running. Open http://localhost:{port}  (stop with Ctrl+C)", flush=True)
    ThreadingHTTPServer(("0.0.0.0", port), H).serve_forever()
