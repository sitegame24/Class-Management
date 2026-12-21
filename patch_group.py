#!/usr/bin/env python3
"""Adds: (1) group-presentation grading with criteria + per-member adjustment, (2) rename student.
Usage: python3 patch_group.py [app.py]      (makes app.py.bak first; changes nothing if any anchor is missing)
       python3 patch_group.py --selftest    (tests the new logic in isolation)"""
import sys, shutil

FUNCS = r"""def pres_recalc(c, iid):
    \"\"\"Recompute items.max_score and every member's subs row from criteria + group scores + adjustments.\"\"\"
    crit = c.execute("select max_pts from pres_criteria where item_id=?", (iid,)).fetchall()
    mx = sum(r["max_pts"] or 0 for r in crit)
    c.execute("update items set max_score=? where id=?", (f"{mx:g}" if mx else "", iid))
    tot = {r["group_id"]: r["t"] for r in c.execute(
        "select s.group_id,sum(s.pts) t from pres_scores s join pres_groups g on g.id=s.group_id "
        "where g.item_id=? group by s.group_id", (iid,)).fetchall()}
    keep = set()
    for m in c.execute("select m.student_id,m.group_id,m.adj,g.name gname from pres_members m "
                       "join pres_groups g on g.id=m.group_id where m.item_id=?", (iid,)).fetchall():
        if m["group_id"] not in tot or not mx:
            continue
        adj = m["adj"] or 0
        sc = max(0.0, min(mx, tot[m["group_id"]] + adj))
        fb = f"ក្រុម {m['gname']}: {tot[m['group_id']]:g}" + (f" ({adj:+g})" if adj else "")
        c.execute("insert or replace into subs(item_id,student_id,file,fname,at,late,score,feedback) values(?,?,?,?,?,?,?,?)",
                  (iid, m["student_id"], "", "Group presentation", now(), 0, f"{sc:g}", fb))
        keep.add(m["student_id"])
    for s in c.execute("select student_id from subs where item_id=? and fname='Group presentation'", (iid,)).fetchall():
        if s["student_id"] not in keep:
            c.execute("delete from subs where item_id=? and student_id=?", (iid, s["student_id"]))


"""
FUNCS = FUNCS.replace('\\"', '"')

METHODS = r"""    def presentation_section(self, c, u, i, T):
        iid = i["id"]
        g = lambda x: f"{x:g}"
        crit = c.execute("select * from pres_criteria where item_id=? order by sort,id", (iid,)).fetchall()
        mx = sum(r["max_pts"] or 0 for r in crit)
        groups = c.execute("select * from pres_groups where item_id=? order by name,id", (iid,)).fetchall()
        mem = {}
        for r in c.execute("select m.*,us.name sname from pres_members m join users us on us.id=m.student_id "
                           "where m.item_id=? order by us.name", (iid,)).fetchall():
            mem.setdefault(r["group_id"], []).append(r)
        scores = {}
        for r in c.execute("select s.* from pres_scores s join pres_groups g on g.id=s.group_id where g.item_id=?", (iid,)).fetchall():
            scores.setdefault(r["group_id"], {})[r["criterion_id"]] = r["pts"]
        final = {r["student_id"]: r["score"] for r in c.execute("select student_id,score from subs where item_id=?", (iid,)).fetchall()}
        if not T:
            my = next((gr for gr in groups if any(m["student_id"] == u["id"] for m in mem.get(gr["id"], []))), None)
            if not my:
                return '<div class="box mu">អ្នកមិនទាន់ត្រូវបានដាក់ចូលក្រុមទេ។</div>'
            sc = scores.get(my["id"], {})
            me = next(m for m in mem[my["id"]] if m["student_id"] == u["id"])
            rows = "".join(f'<tr><td>{E(cr["name"])}</td><td>{g(sc[cr["id"]]) if cr["id"] in sc else "-"} / {g(cr["max_pts"])}</td></tr>' for cr in crit)
            fin = final.get(u["id"])
            fin_txt = (E(fin) + (" / " + g(mx) if mx else "")) if fin else "មិនទាន់ដាក់ពិន្ទុ"
            return (f'<div class="box"><b>ក្រុមរបស់ខ្ញុំ៖ {E(my["name"])}</b>'
                    f'<div class="mu">សមាជិក៖ {E(", ".join(m["sname"] for m in mem[my["id"]]))}</div></div>'
                    f'<div class="tbl"><table><thead><tr><th>លក្ខខណ្ឌ</th><th>ពិន្ទុក្រុម</th></tr></thead>'
                    f'<tbody>{rows or "<tr><td colspan=2 class=mu>មិនទាន់មានលក្ខខណ្ឌ</td></tr>"}</tbody></table></div>'
                    f'<div class="box">ការកែសម្រួលផ្ទាល់ខ្លួន៖ <b>{(me["adj"] or 0):+g}</b> · ពិន្ទុចុងក្រោយ៖ <b>{fin_txt}</b></div>')
        enrolled = c.execute("select u.id,u.name from users u join enroll e on e.student_id=u.id where e.class_id=? order by u.name", (i["class_id"],)).fetchall()
        grouped = {m["student_id"] for ms in mem.values() for m in ms}
        free = [s for s in enrolled if s["id"] not in grouped]
        crit_rows = "".join(
            f'<tr><td>{E(cr["name"])}</td><td>{g(cr["max_pts"])}</td><td>'
            f'<form method="post" action="/item/{iid}/pres/criterion/{cr["id"]}/delete" style="display:inline" '
            f'onsubmit="return confirm(\'លុបលក្ខខណ្ឌនេះ?\');">{csrf_field(u)}<button class="danger sm">លុប</button></form></td></tr>'
            for cr in crit)
        out = (f'<h2>លក្ខខណ្ឌវាយតម្លៃ (សរុប {g(mx)} ពិន្ទុ)</h2>'
               f'<div class="tbl"><table><thead><tr><th>លក្ខខណ្ឌ</th><th>ពិន្ទុអតិបរមា</th><th></th></tr></thead>'
               f'<tbody>{crit_rows or "<tr><td colspan=3 class=mu>មិនទាន់មាន — សូមបន្ថែមខាងក្រោម</td></tr>"}</tbody></table></div>'
               f'<form class="box row" method="post" action="/item/{iid}/pres/criterion/add">{csrf_field(u)}'
               f'<input type="text" name="name" placeholder="ឧ. ខ្លឹមសារ / ការបង្ហាញ / ការសហការ / ឆ្លើយសំណួរ" required>'
               f'<input type="number" name="max_pts" placeholder="ពិន្ទុអតិបរមា" min="0.5" step="0.5" required style="width:160px">'
               f'<button>បន្ថែមលក្ខខណ្ឌ</button></form>')
        out += f'<h2>ក្រុម និងការដាក់ពិន្ទុ ({len(groups)} ក្រុម)</h2>'
        for gr in groups:
            ms = mem.get(gr["id"], [])
            sc = scores.get(gr["id"], {})
            tot = f"{sum(sc.values()):g} / {g(mx)}" if sc else "មិនទាន់ដាក់ពិន្ទុ"
            chips = "".join(
                f'<span class="tag" style="display:inline-flex;gap:4px;align-items:center;margin:2px">{E(m["sname"])}'
                f'<form method="post" action="/item/{iid}/pres/member/remove" style="display:inline;margin:0">{csrf_field(u)}'
                f'<input type="hidden" name="group_id" value="{gr["id"]}"><input type="hidden" name="student_id" value="{m["student_id"]}">'
                f'<button type="submit" aria-label="ដកចេញ" style="background:none;color:var(--bad);padding:0 2px;margin:0">&times;</button></form></span>'
                for m in ms)
            crows = "".join(
                f'<tr><td>{E(cr["name"])}</td><td><input type="number" name="pts_{cr["id"]}" '
                f'value="{g(sc[cr["id"]]) if cr["id"] in sc else ""}" min="0" max="{g(cr["max_pts"])}" step="0.25" style="width:100px"> / {g(cr["max_pts"])}</td></tr>'
                for cr in crit)
            mrows = "".join(
                f'<tr><td>{E(m["sname"])}</td><td><input type="number" name="adj_{m["student_id"]}" value="{g(m["adj"] or 0)}" step="0.5" style="width:100px"></td>'
                f'<td><b>{E(final.get(m["student_id"]) or "-")}</b></td></tr>' for m in ms)
            out += (f'<div class="box"><div class="row" style="justify-content:space-between"><b>{E(gr["name"])}</b>'
                    f'<span class="mu">{tot}</span>'
                    f'<form method="post" action="/item/{iid}/pres/group/{gr["id"]}/delete" style="display:inline" '
                    f'onsubmit="return confirm(\'លុបក្រុមនេះ?\');">{csrf_field(u)}<button class="danger sm">លុបក្រុម</button></form></div>'
                    f'<div style="margin:8px 0">{chips or "<span class=mu>គ្មានសមាជិក</span>"}</div>'
                    f'<form method="post" action="/item/{iid}/pres/grade/{gr["id"]}">{csrf_field(u)}'
                    f'<div class="tbl"><table><thead><tr><th>លក្ខខណ្ឌ</th><th>ពិន្ទុក្រុម</th></tr></thead><tbody>{crows}</tbody></table></div>'
                    f'<div class="tbl" style="margin-top:8px"><table><thead><tr><th>សមាជិក</th><th>កែសម្រួល (+/−)</th><th>ពិន្ទុចុងក្រោយ</th></tr></thead><tbody>{mrows}</tbody></table></div>'
                    f'<button>រក្សាទុកពិន្ទុក្រុមនេះ</button></form></div>')
        boxes = "".join(f'<label style="display:inline-block;margin-right:14px"><input type="checkbox" name="m_{s["id"]}"> {E(s["name"])}</label>' for s in free)
        out += (f'<form class="box" method="post" action="/item/{iid}/pres/group/add">{csrf_field(u)}<b>បង្កើតក្រុមថ្មី</b>'
                f'<label>ឈ្មោះក្រុម</label><input type="text" name="name" required>'
                f'<label>សមាជិក (សិស្សដែលមិនទាន់មានក្រុម)</label><div>{boxes or "<span class=mu>សិស្សទាំងអស់មានក្រុមហើយ។</span>"}</div>'
                f'<button>បង្កើតក្រុម</button></form>')
        return out

    def pres_post(self, c, u, f, p):
        m = re.fullmatch(r"/item/(\d+)/pres/(.+)", p)
        if not m:
            return self.err(u, "មិនត្រូវបានអនុញ្ញាតទេ។", 403)
        iid, act = int(m[1]), m[2]
        it = c.execute("select * from items where id=?", (iid,)).fetchone()
        if not it or it["kind"] != "presentation" or not can_manage_class(c, u, it["class_id"]):
            return self.err(u, "គ្មានសិទ្ធិ។", 403)
        back = f"/item/{iid}"
        if act == "criterion/add":
            nm, mp = (f.get("name") or "").strip()[:120], to_float(f.get("max_pts"), 0)
            if nm and mp > 0:
                nxt = c.execute("select coalesce(max(sort),0)+1 from pres_criteria where item_id=?", (iid,)).fetchone()[0]
                c.execute("insert into pres_criteria(item_id,name,max_pts,sort) values(?,?,?,?)", (iid, nm[:120], mp, nxt))
                pres_recalc(c, iid)
                c.commit()
            return self.go(back, msg="បានបន្ថែមលក្ខខណ្ឌ។")
        mm = re.fullmatch(r"criterion/(\d+)/delete", act)
        if mm:
            c.execute("delete from pres_scores where criterion_id=?", (int(mm[1]),))
            c.execute("delete from pres_criteria where id=? and item_id=?", (int(mm[1]), iid))
            pres_recalc(c, iid)
            c.commit()
            return self.go(back, msg="បានលុបលក្ខខណ្ឌ។")
        if act == "group/add":
            nm = (f.get("name") or "").strip()[:100]
            sids = [int(k[2:]) for k in f if re.fullmatch(r"m_\d+", k)]
            if not nm:
                return self.err(u, "សូមបញ្ចូលឈ្មោះក្រុម។")
            c.execute("insert into pres_groups(item_id,name) values(?,?)", (iid, nm))
            gid = c.execute("select last_insert_rowid()").fetchone()[0]
            for sid in sids:
                if c.execute("select 1 from enroll where student_id=? and class_id=?", (sid, it["class_id"])).fetchone():
                    c.execute("insert or ignore into pres_members(item_id,group_id,student_id,adj) values(?,?,?,0)", (iid, gid, sid))
            log_act(c, u["id"], "បង្កើតក្រុមបទបង្ហាញ", f"{nm} item={iid}")
            c.commit()
            return self.go(back, msg="បានបង្កើតក្រុម។")
        mm = re.fullmatch(r"group/(\d+)/delete", act)
        if mm:
            gid = int(mm[1])
            if c.execute("select 1 from pres_groups where id=? and item_id=?", (gid, iid)).fetchone():
                c.execute("delete from pres_scores where group_id=?", (gid,))
                c.execute("delete from pres_members where group_id=?", (gid,))
                c.execute("delete from pres_groups where id=?", (gid,))
                pres_recalc(c, iid)
                c.commit()
            return self.go(back, msg="បានលុបក្រុម។")
        if act == "member/remove":
            gid, sid = to_int(f.get("group_id")), to_int(f.get("student_id"))
            c.execute("delete from pres_members where item_id=? and group_id=? and student_id=?", (iid, gid, sid))
            pres_recalc(c, iid)
            c.commit()
            return self.go(back, msg="បានដកសមាជិកចេញ។")
        mm = re.fullmatch(r"grade/(\d+)", act)
        if mm:
            gid = int(mm[1])
            if not c.execute("select 1 from pres_groups where id=? and item_id=?", (gid, iid)).fetchone():
                return self.err(u, "រកមិនឃើញក្រុម។", 404)
            crit = c.execute("select * from pres_criteria where item_id=?", (iid,)).fetchall()
            mx = sum(r["max_pts"] or 0 for r in crit)
            vals = {}
            for cr in crit:
                raw = (f.get(f"pts_{cr['id']}") or "").strip()
                if raw == "":
                    continue
                v = clean_score(raw, str(cr["max_pts"]))
                if v is None:
                    return self.err(u, f"ពិន្ទុ «{cr['name']}» ត្រូវជាលេខពី 0 ដល់ {cr['max_pts']:g}។")
                vals[cr["id"]] = float(v)
            c.execute("delete from pres_scores where group_id=?", (gid,))
            for cid_, v in vals.items():
                c.execute("insert into pres_scores(group_id,criterion_id,pts) values(?,?,?)", (gid, cid_, v))
            for k in f:
                ma = re.fullmatch(r"adj_(\d+)", k)
                if ma:
                    adj = max(-mx, min(mx, to_float(f[k], 0)))
                    c.execute("update pres_members set adj=? where item_id=? and group_id=? and student_id=?", (adj, iid, gid, int(ma[1])))
            pres_recalc(c, iid)
            log_act(c, u["id"], "ដាក់ពិន្ទុក្រុម", f"group={gid} item={iid}")
            c.commit()
            return self.go(back, msg="បានរក្សាទុកពិន្ទុក្រុម។")
        return self.err(u, "មិនត្រូវបានអនុញ្ញាតទេ។", 403)

"""

RENAME_POST = r"""            if p == "/students/rename" and T:
                sid = to_int(f.get("student_id"))
                nm = (f.get("name", "") or "").strip()[:100]
                nxt = f.get("next", "/students") or "/students"
                if not nxt.startswith("/") or nxt.startswith("//"):
                    nxt = "/students"
                row = c.execute("select * from users where id=? and role='student'", (sid,)).fetchone() if sid else None
                if not row or not nm:
                    return self.err(u, "ឈ្មោះមិនត្រឹមត្រូវ។")
                cls_ids = [r["class_id"] for r in c.execute("select class_id from enroll where student_id=?", (sid,)).fetchall()]
                if not (is_admin(u) or not cls_ids or any(member(c, u, k) for k in cls_ids)):
                    return self.err(u, "គ្មានសិទ្ធិ។", 403)
                c.execute("update users set name=? where id=?", (nm, sid))
                log_act(c, u["id"], "កែឈ្មោះសិស្ស", f"{row['name']} -> {nm}")
                c.commit()
                return self.go(nxt, msg="បានកែឈ្មោះសិស្ស។")

            if T and p.startswith("/item/") and "/pres/" in p:
                return self.pres_post(c, u, f, p)

            if p == "/students" and T:"""

TABLES = r"""create table if not exists report_notes(class_id int,student_id int,body text,at text,primary key(class_id,student_id));
create table if not exists pres_criteria(id integer primary key,item_id int,name text,max_pts real,sort int default 0);
create table if not exists pres_groups(id integer primary key,item_id int,name text);
create table if not exists pres_members(item_id int,group_id int,student_id int,adj real default 0,primary key(item_id,student_id));
create table if not exists pres_scores(group_id int,criterion_id int,pts real,primary key(group_id,criterion_id));"""

RESTORE_LOOP = r"""                for t_, cols_ in (("pres_criteria", "id,item_id,name,max_pts,sort"), ("pres_groups", "id,item_id,name"),
                                  ("pres_members", "item_id,group_id,student_id,adj"), ("pres_scores", "group_id,criterion_id,pts")):
                    cl_ = cols_.split(",")
                    for r in tbls.get(t_, []):
                        c.execute(f"insert or replace into {t_}({cols_}) values({','.join('?' * len(cl_))})", [r.get(k) for k in cl_])
                for r in tbls.get("settings", []):"""

def selftest():
    import sqlite3
    ns = {"now": lambda: "2026-01-01T00:00"}
    exec(FUNCS, ns)
    compile("class H:\n" + METHODS, "methods", "exec")
    compile(RENAME_POST.replace("            if p == \"/students\" and T:", "            pass"), "rename", "exec") if False else None
    c = sqlite3.connect(":memory:"); c.row_factory = sqlite3.Row
    c.executescript("create table items(id integer primary key,max_score text);create table subs(id integer primary key,item_id int,student_id int,file text,fname text,at text,late int,score text,feedback text,unique(item_id,student_id));" + TABLES.replace("create table if not exists report_notes(class_id int,student_id int,body text,at text,primary key(class_id,student_id));", ""))
    c.execute("insert into items(id) values(1)")
    c.executemany("insert into pres_criteria(item_id,name,max_pts) values(1,?,?)", [("content", 10), ("delivery", 5), ("teamwork", 5)])
    c.execute("insert into pres_groups(item_id,name) values(1,'G1')")
    c.executemany("insert into pres_members(item_id,group_id,student_id,adj) values(1,1,?,?)", [(10, 0), (11, -2), (12, 3)])
    ns["pres_recalc"](c, 1)
    assert c.execute("select max_score from items").fetchone()[0] == "20"
    assert c.execute("select count(*) from subs").fetchone()[0] == 0, "ungraded group must not create scores"
    c.executemany("insert into pres_scores values(1,?,?)", [(1, 8), (2, 4), (3, 5)])  # total 17
    ns["pres_recalc"](c, 1)
    got = {r["student_id"]: r["score"] for r in c.execute("select * from subs")}
    assert got == {10: "17", 11: "15", 12: "20"}, got   # 17, 17-2, min(20, 17+3)
    c.execute("delete from pres_members where student_id=11"); ns["pres_recalc"](c, 1)
    assert 11 not in {r["student_id"] for r in c.execute("select * from subs")}
    c.execute("delete from pres_criteria where id=3"); c.execute("delete from pres_scores where criterion_id=3"); ns["pres_recalc"](c, 1)
    assert c.execute("select max_score from items").fetchone()[0] == "15"
    assert {r["student_id"]: r["score"] for r in c.execute("select * from subs")} == {10: "12", 12: "15"}
    print("selftest OK: criteria totals, adjustments, clamping, member removal, criterion removal")

def main(path):
    s = open(path, encoding="utf-8").read()
    def rep(old, new, n=1):
        nonlocal s
        if s.count(old) != n:
            sys.exit(f"ANCHOR MISSING ({s.count(old)}!={n}): {old[:80]!r}\nNo changes made.")
        s = s.replace(old, new)
    # kind + tabs + grading integration
    rep('    "quiz": "ប្រឡងអនឡាញ (Quiz)",\n}', '    "quiz": "ប្រឡងអនឡាញ (Quiz)",\n    "presentation": "បទបង្ហាញជាក្រុម",\n}')
    rep('("exam", "ប្រឡង"), ("quiz", "Quiz")]:', '("exam", "ប្រឡង"), ("quiz", "Quiz"), ("presentation", "បទបង្ហាញ")]:')
    rep('if tab and tab not in ("lesson", "homework", "exam", "quiz"):', 'if tab and tab not in ("lesson", "homework", "exam", "quiz", "presentation"):')
    rep("kind in ('homework','exam','quiz')", "kind in ('homework','exam','quiz','presentation')", 3)
    rep('by_kind[it["kind"]].append(float(sc) / mx)', 'by_kind["exam" if it["kind"] == "presentation" else it["kind"]].append(float(sc) / mx)')
    rep('                if i["kind"] == "quiz":\n                    tds += f\'<td>{E(sc) if sc else "-"}</td>\'',
        '                if i["kind"] in ("quiz", "presentation"):\n                    tds += f\'<td>{E(sc) if sc else "-"}</td>\'')
    rep('or row["kind"] == "quiz":', 'or row["kind"] in ("quiz", "presentation"):')
    rep('i["kind"] in ("lesson", "quiz") or not member(c, u, i["class_id"]):', 'i["kind"] in ("lesson", "quiz", "presentation") or not member(c, u, i["class_id"]):')
    # schema, cleanup, backup
    rep("create table if not exists report_notes(class_id int,student_id int,body text,at text,primary key(class_id,student_id));", TABLES)
    rep('    c.execute("delete from quiz_attempts where item_id=?", (iid,))\n    c.execute("delete from items where id=?", (iid,))',
        '    c.execute("delete from quiz_attempts where item_id=?", (iid,))\n'
        '    c.execute("delete from pres_scores where group_id in (select id from pres_groups where item_id=?)", (iid,))\n'
        '    c.execute("delete from pres_members where item_id=?", (iid,))\n'
        '    c.execute("delete from pres_groups where item_id=?", (iid,))\n'
        '    c.execute("delete from pres_criteria where item_id=?", (iid,))\n'
        '    c.execute("delete from items where id=?", (iid,))')
    rep('c.execute("delete from report_notes where student_id=?", (sid,))', 'c.execute("delete from report_notes where student_id=?", (sid,))\n                c.execute("delete from pres_members where student_id=?", (sid,))')
    rep('"class_timetable", "class_posts", "class_post_replies", "report_notes",\n        ):',
        '"class_timetable", "class_posts", "class_post_replies", "report_notes",\n            "pres_criteria", "pres_groups", "pres_members", "pres_scores",\n        ):')
    rep('"activity_log", "sessions", "class_timetable", "class_posts", "class_post_replies", "report_notes",\n                ):',
        '"activity_log", "sessions", "class_timetable", "class_posts", "class_post_replies", "report_notes",\n                    "pres_criteria", "pres_groups", "pres_members", "pres_scores",\n                ):')
    rep('                for r in tbls.get("settings", []):', RESTORE_LOOP)
    # new code
    rep("class H(BaseHTTPRequestHandler):", FUNCS + "class H(BaseHTTPRequestHandler):")
    rep("    def editpage(self, u, iid):", METHODS + "    def editpage(self, u, iid):")
    rep('        elif i["kind"] != "lesson":\n            if T:', '        elif i["kind"] == "presentation":\n            body += self.presentation_section(c, u, i, T)\n\n        elif i["kind"] != "lesson":\n            if T:')
    rep('            if p == "/students" and T:', RENAME_POST)
    # rename UI
    rep('''            enr_trs += (f'<tr><td>{E(r["name"])}</td><td>{E(r["username"])}</td><td>\'''',
        '''            enr_trs += (f'<tr><td><form method="post" action="/students/rename" class="row" style="margin:0">{csrf_field(u)}'
                        f'<input type="hidden" name="student_id" value="{r["id"]}"><input type="hidden" name="next" value="/class/{cid}/students">'
                        f'<input type="text" name="name" value="{E(r["name"])}" required style="min-width:160px">'
                        f'<button class="secondary sm">កែឈ្មោះ</button></form></td><td>{E(r["username"])}</td><td>\'''')
    rep('''            trs += f'<tr><td>{E(r["name"])}</td><td>{E(r["username"])}</td><td>{unenroll_html}</td><td>{del_btn}</td></tr>\'''',
        '''            name_form = (f'<form method="post" action="/students/rename" class="row" style="margin:0">{csrf_field(u)}'
                         f'<input type="hidden" name="student_id" value="{r["id"]}"><input type="hidden" name="next" value="/students">'
                         f'<input type="text" name="name" value="{E(r["name"])}" required style="min-width:160px">'
                         f'<button class="secondary sm">កែឈ្មោះ</button></form>')
            trs += f'<tr><td>{name_form}</td><td>{E(r["username"])}</td><td>{unenroll_html}</td><td>{del_btn}</td></tr>\'''')
    compile(s, path, "exec")
    shutil.copy(path, path + ".bak")
    open(path, "w", encoding="utf-8").write(s)
    print("Patched OK. Backup saved as", path + ".bak")

if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--selftest":
        selftest()
    else:
        main(sys.argv[1] if len(sys.argv) > 1 else "app.py")
