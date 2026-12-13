import base64, collections, csv, hashlib, io, json, math, os, re, secrets, smtplib, sqlite3, time, uuid, urllib.parse, urllib.request
from email.message import EmailMessage
from pathlib import Path
from dotenv import load_dotenv
load_dotenv(override=True); os.environ.pop("ANTHROPIC_AUTH_TOKEN", None)
from fastapi import FastAPI, File, Form, HTTPException, Request, Response, UploadFile
from fastapi.responses import FileResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from PIL import Image
import anthropic, detector, privacy

BASE = Path(__file__).parent; UP = BASE / "uploads"; UP.mkdir(exist_ok=True)
MODEL = os.getenv("ANTHROPIC_MODEL", "claude-sonnet-5-5"); STAFF_CODE = os.getenv("STAFF_CODE", "staff-secret")
CATS = {"Pothole": "Roads & Highways", "Road crack / damage": "Roads & Highways", "Open manhole": "Water & Sewerage",
        "Waterlogging / flooding": "Drainage", "Garbage / dumping": "Sanitation", "Broken streetlight": "Electrical",
        "Damaged signage": "Traffic", "Other": "General"}
ST = ["Reported", "In Progress", "Resolved"]
db = sqlite3.connect(BASE / "v3.db", check_same_thread=False); db.row_factory = sqlite3.Row
db.executescript("""
CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY, email TEXT UNIQUE, pw BLOB, salt BLOB, role TEXT, phone TEXT);
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, uid TEXT);
CREATE TABLE IF NOT EXISTS reports(id TEXT PRIMARY KEY, uid TEXT, category TEXT, dept TEXT, severity INT, description TEXT, lat REAL, lng REAL,
  photo TEXT, after_photo TEXT, phash TEXT, status TEXT, count INT DEFAULT 1, created REAL, updated REAL, resolved REAL);
CREATE TABLE IF NOT EXISTS notes(id INTEGER PRIMARY KEY AUTOINCREMENT, uid TEXT, msg TEXT, created REAL);""")
app = FastAPI(title="CivicWatch AI")

HITS = collections.defaultdict(list)
def limit(req, key, n, per=60):                      # simple per-IP rate limiting
    k = (req.client.host, key); now = time.time(); HITS[k] = [t for t in HITS[k] if now - t < per]
    if len(HITS[k]) >= n: raise HTTPException(429, "Too many requests, please slow down")
    HITS[k].append(now)
def hpw(pw, salt): return hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, 200_000)
def user(req, need=None):
    t = req.cookies.get("cw") or req.headers.get("authorization", "").replace("Bearer ", "")
    r = db.execute("SELECT u.* FROM sessions s JOIN users u ON u.id=s.uid WHERE s.token=?", (t,)).fetchone()
    if not r: raise HTTPException(401, "Please log in")
    if need and r["role"] != need: raise HTTPException(403, "Staff only")
    return r
def start_session(resp, uid):
    t = secrets.token_hex(24); db.execute("INSERT INTO sessions VALUES(?,?)", (t, uid)); db.commit()
    resp.set_cookie("cw", t, httponly=True, samesite="lax", max_age=7 * 86400)
def sms(to, msg):
    sid, tok, frm = os.getenv("TWILIO_SID"), os.getenv("TWILIO_TOKEN"), os.getenv("TWILIO_FROM")
    if not (sid and tok and frm and to): return
    try:
        rq = urllib.request.Request(f"https://api.twilio.com/2010-04-01/Accounts/{sid}/Messages.json",
                                    urllib.parse.urlencode({"To": to, "From": frm, "Body": msg}).encode())
        rq.add_header("Authorization", "Basic " + base64.b64encode(f"{sid}:{tok}".encode()).decode()); urllib.request.urlopen(rq, timeout=10)
    except Exception as e: print("sms failed:", e)
def notify(uid, msg):
    db.execute("INSERT INTO notes(uid,msg,created) VALUES(?,?,?)", (uid, msg, time.time())); db.commit()
    u = db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    if not u: return
    sms(u["phone"], msg)
    if os.getenv("SMTP_HOST"):
        try:
            m = EmailMessage(); m["Subject"] = "CivicWatch update"; m["From"] = os.getenv("SMTP_USER"); m["To"] = u["email"]; m.set_content(msg)
            with smtplib.SMTP(os.getenv("SMTP_HOST"), int(os.getenv("SMTP_PORT", 587))) as s:
                s.starttls(); s.login(os.getenv("SMTP_USER"), os.getenv("SMTP_PASS")); s.send_message(m)
        except Exception as e: print("email failed:", e)
def prep(raw):
    i = Image.open(io.BytesIO(raw)).convert("RGB"); i.thumbnail((1024, 1024)); i = privacy.blur(i)
    o = io.BytesIO(); i.save(o, "JPEG", quality=80); return o.getvalue()
def meters(a, b, c, d):
    k = math.pi / 180; return 6371000 * math.hypot((c - a) * k, (d - b) * k * math.cos(a * k))
def priority(r): return min(5, r["severity"] + (r["count"] >= 3) + (r["count"] >= 6))

# ---------- pages ----------
@app.get("/")
def home(): return FileResponse(BASE / "static" / "citizen.html")
@app.get("/sw.js")
def sw(): return FileResponse(BASE / "static" / "sw.js", media_type="application/javascript")
@app.get("/admin/login")
def admin_login(): return FileResponse(BASE / "static" / "admin-login.html")
@app.get("/admin")
def admin(req: Request):                              # admin UI is only ever sent to logged-in staff
    try: user(req, "staff")
    except HTTPException: return RedirectResponse("/admin/login")
    return FileResponse(BASE / "private" / "admin.html")

# ---------- auth ----------
def make_user(email, password, role, phone=""):
    if len(password) < 6: raise HTTPException(400, "Password needs 6+ characters")
    salt = secrets.token_bytes(16); uid = uuid.uuid4().hex[:10]
    try: db.execute("INSERT INTO users VALUES(?,?,?,?,?,?)", (uid, email.lower().strip(), hpw(password, salt), salt, role, phone.strip())); db.commit()
    except sqlite3.IntegrityError: raise HTTPException(400, "Email already registered")
    return uid
@app.post("/api/register")
def register(req: Request, resp: Response, email: str = Form(...), password: str = Form(...), phone: str = Form("")):
    limit(req, "auth", 10); start_session(resp, make_user(email, password, "citizen", phone)); return {"role": "citizen"}
@app.post("/api/staff/register")
def staff_register(req: Request, resp: Response, email: str = Form(...), password: str = Form(...), staff_code: str = Form(...)):
    limit(req, "auth", 10)
    if not secrets.compare_digest(staff_code, STAFF_CODE): raise HTTPException(403, "Wrong staff code")
    start_session(resp, make_user(email, password, "staff")); return {"role": "staff"}
@app.post("/api/login")
def login(req: Request, resp: Response, email: str = Form(...), password: str = Form(...)):
    limit(req, "auth", 10); u = db.execute("SELECT * FROM users WHERE email=?", (email.lower().strip(),)).fetchone()
    if not u or not secrets.compare_digest(u["pw"], hpw(password, u["salt"])): raise HTTPException(401, "Wrong email or password")
    start_session(resp, u["id"]); return {"role": u["role"]}
@app.post("/api/logout")
def logout(req: Request, resp: Response):
    db.execute("DELETE FROM sessions WHERE token=?", (req.cookies.get("cw", ""),)); db.commit(); resp.delete_cookie("cw"); return {"ok": True}
@app.get("/api/me")
def me(req: Request):
    u = user(req); return {"id": u["id"], "email": u["email"], "role": u["role"]}

# ---------- reports ----------
@app.post("/api/analyze")
async def analyze(req: Request, photo: UploadFile = File(...)):
    user(req); limit(req, "ai", 15); raw = prep(await photo.read()); out = detector.detect(raw)
    if out is None:
        if not os.getenv("ANTHROPIC_API_KEY"): raise HTTPException(503, "ANTHROPIC_API_KEY not set")
        prompt = ("You are a municipal inspector. Reply ONLY with JSON: "
                  f'{{"is_hazard": false for selfies/screenshots/unrelated photos, "category": one of {json.dumps(list(CATS))}, '
                  '"severity": 1-5 (5 = immediate danger), "description": two objective sentences for a repair crew, "confident": bool}')
        try:
            m = anthropic.Anthropic(api_key=os.getenv("ANTHROPIC_API_KEY")).messages.create(model=MODEL, max_tokens=400, messages=[{"role": "user", "content": [
                {"type": "image", "source": {"type": "base64", "media_type": "image/jpeg", "data": base64.b64encode(raw).decode()}},
                {"type": "text", "text": prompt}]}])
            out = json.loads(re.search(r"\{.*\}", "".join(b.text for b in m.content if b.type == "text"), re.S).group(0))
        except Exception as e: raise HTTPException(502, f"AI analysis failed: {e}")
    if out.get("is_hazard") is False: raise HTTPException(422, "This photo does not show a civic hazard")
    if out.get("category") not in CATS: out["category"] = "Other"
    out["severity"] = max(1, min(5, int(out.get("severity", 3)))); out["dept"] = CATS[out["category"]]; return out

@app.post("/api/reports")
async def create(req: Request, photo: UploadFile = File(...), category: str = Form(...), severity: int = Form(...),
                 description: str = Form(""), lat: float = Form(...), lng: float = Form(...)):
    u = user(req); limit(req, "post", 10); raw = prep(await photo.read()); ph = hashlib.sha256(raw).hexdigest()
    if db.execute("SELECT 1 FROM reports WHERE phash=?", (ph,)).fetchone(): raise HTTPException(409, "This exact photo was already submitted")
    category = category if category in CATS else "Other"; severity = max(1, min(5, severity))
    for r in db.execute("SELECT * FROM reports WHERE category=? AND status!='Resolved'", (category,)).fetchall():
        if meters(lat, lng, r["lat"], r["lng"]) < 30:
            db.execute("UPDATE reports SET count=count+1, severity=MAX(severity,?), updated=? WHERE id=?", (severity, time.time(), r["id"])); db.commit()
            return {"merged": True}
    rid = uuid.uuid4().hex[:10]; (UP / f"{rid}.jpg").write_bytes(raw); now = time.time()
    db.execute("INSERT INTO reports VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (rid, u["id"], category, CATS[category], severity, description or category,
               lat, lng, f"/uploads/{rid}.jpg", None, ph, "Reported", 1, now, now, None)); db.commit(); return {"merged": False}
def rows(where="", args=()):
    return sorted([dict(r, priority=priority(r)) for r in db.execute("SELECT * FROM reports " + where, args)],
                  key=lambda r: (r["status"] == "Resolved", -r["priority"], -r["count"]))
@app.get("/api/reports")                                # public transparency map: no user ids
def reports(): return [{k: v for k, v in r.items() if k not in ("uid", "phash")} for r in rows()]
@app.get("/api/my")
def my(req: Request): u = user(req); return rows("WHERE uid=?", (u["id"],))
@app.get("/api/notifications")
def notes(req: Request):
    u = user(req); return [dict(r) for r in db.execute("SELECT * FROM notes WHERE uid=? ORDER BY id DESC LIMIT 30", (u["id"],))]

# ---------- staff only ----------
@app.get("/api/admin/reports")
def admin_reports(req: Request): user(req, "staff"); return rows()
@app.post("/api/reports/{rid}/status")
async def status(req: Request, rid: str, status: str = Form(...), after: UploadFile = File(None)):
    user(req, "staff"); r = db.execute("SELECT * FROM reports WHERE id=?", (rid,)).fetchone()
    if not r or status not in ST: raise HTTPException(400, "Bad request")
    ap = r["after_photo"]
    if after and after.filename: (UP / f"{rid}_after.jpg").write_bytes(prep(await after.read())); ap = f"/uploads/{rid}_after.jpg"
    db.execute("UPDATE reports SET status=?, after_photo=?, updated=?, resolved=? WHERE id=?", (status, ap, time.time(), time.time() if status == "Resolved" else None, rid)); db.commit()
    notify(r["uid"], f"Your {r['category']} report is now: {status}"); return {"ok": True}
@app.get("/api/analytics")
def analytics(req: Request):
    user(req, "staff"); rs = rows(); wk = collections.Counter(time.strftime("%Y-W%W", time.localtime(r["created"])) for r in rs)
    fix = [(r["resolved"] - r["created"]) / 3600 for r in rs if r["resolved"]]
    return {"total": len(rs), "open": sum(r["status"] != "Resolved" for r in rs), "avg_fix_hours": round(sum(fix) / len(fix), 1) if fix else None,
            "by_cat": dict(collections.Counter(r["category"] for r in rs)), "by_week": dict(sorted(wk.items()))}
@app.get("/api/hotspots")                               # recurring problem zones: ~100 m cells, recent + severe + repeated reports score higher
def hotspots(req: Request):
    user(req, "staff"); now = time.time(); cells = {}
    for r in rows():
        c = cells.setdefault((round(r["lat"], 3), round(r["lng"], 3)), [0.0, 0])
        c[0] += r["count"] * r["severity"] * math.exp(-(now - r["created"]) / (60 * 86400)); c[1] += 1
    top = sorted(([k[0], k[1], round(v[0], 1), v[1]] for k, v in cells.items() if v[1] >= 2), key=lambda x: -x[2])[:8]
    return [{"lat": a, "lng": b, "score": s, "reports": n} for a, b, s, n in top]
@app.get("/api/route")                                  # greedy crew route over top-priority open issues
def route(req: Request, n: int = 10):
    user(req, "staff"); pend = [r for r in rows("WHERE status!='Resolved'")][:n]
    if not pend: return {"stops": [], "total_km": 0}
    cur = (pend[0]["lat"], pend[0]["lng"]); out = []; total = 0
    while pend:
        nx = min(pend, key=lambda r: meters(cur[0], cur[1], r["lat"], r["lng"]) - r["priority"] * 150); d = meters(cur[0], cur[1], nx["lat"], nx["lng"])
        total += d; out.append({"id": nx["id"], "category": nx["category"], "lat": nx["lat"], "lng": nx["lng"], "priority": nx["priority"], "leg_m": round(d)})
        cur = (nx["lat"], nx["lng"]); pend.remove(nx)
    return {"stops": out, "total_km": round(total / 1000, 2)}
@app.get("/api/export.csv")
def export(req: Request):
    user(req, "staff"); o = io.StringIO(); w = csv.writer(o)
    w.writerow(["id", "category", "department", "severity", "priority", "reports", "status", "lat", "lng", "description", "created"])
    for r in rows(): w.writerow([r["id"], r["category"], r["dept"], r["severity"], r["priority"], r["count"], r["status"], r["lat"], r["lng"], r["description"], time.ctime(r["created"])])
    return Response(o.getvalue(), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=reports.csv"})

app.mount("/uploads", StaticFiles(directory=UP), name="u")
app.mount("/static", StaticFiles(directory=BASE / "static"), name="s")
