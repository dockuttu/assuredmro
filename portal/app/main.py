"""Assured MRO results portal (FastAPI). Served at assuredmro.com/portal.

MRO staff (admins) post verified results; client users (a TPA or an employer) sign in to see and
download them. Every view, download and change is written to the audit log.
"""
import csv
import hashlib
import io
import os
import re
import secrets
from datetime import date, datetime, timezone
from urllib.parse import quote, urlparse
from zoneinfo import ZoneInfo

from fastapi import APIRouter, FastAPI, File, Form, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from itsdangerous import BadSignature, URLSafeTimedSerializer
from markupsafe import Markup
import markdown as md

from . import auth, db, mailer
from .db import audit, utcnow

BASE = os.environ.get("BASE_PATH", "/portal").rstrip("/")
PUBLIC_URL = os.environ.get("PUBLIC_URL", "https://assuredmro.com").rstrip("/")
SECURE_COOKIES = os.environ.get("PORTAL_INSECURE_COOKIES") != "1"
TZ = ZoneInfo(os.environ.get("TZ", "America/New_York"))
HERE = os.path.dirname(__file__)
MAX_UPLOAD = 15 * 1024 * 1024

PROGRAMS = ["DOT – FMCSA", "DOT – FTA", "DOT – FAA", "DOT – FRA", "DOT – PHMSA", "DOT – USCG", "Non-DOT"]
REASONS = ["Pre-employment", "Random", "Post-accident", "Reasonable suspicion / cause",
           "Return-to-duty", "Follow-up", "Other"]
RESULTS = ["Negative", "Negative – dilute", "Positive", "Refusal to test", "Cancelled"]
# results the MRO must report to the FMCSA Clearinghouse for DOT – FMCSA drivers
CLEARINGHOUSE_RESULTS = {"Positive", "Refusal to test"}
PLANS = {
    "ess": {"name": "Employer Essentials", "base": 49, "incl": 5, "over": 10.0},
    "plus": {"name": "Employer Plus", "base": 149, "incl": 15, "over": 9.5},
    "tpa": {"name": "TPA / Lab", "base": 199, "incl": 20, "over": None},
    "custom": {"name": "Custom pricing", "base": None, "incl": None, "over": None},
}
TPA_TIERS = [(21, 500, 9.00), (501, 2000, 8.50), (2001, 10**9, 8.00)]
# Square checkout links for each plan (the same ones on assuredmro.com/pricing)
PAY_LINKS = {
    "ess": "https://square.link/u/0xxyrz6W",
    "plus": "https://square.link/u/SGG3xi2o",
    "tpa": "https://square.link/u/RiPPXjiL",
}
SIGNUP_KINDS = {"employer": "Employer", "tpa": "TPA / C/TPA", "lab": "Lab or collection site"}
SIGNUP_PROGRAMS = ["DOT", "Non-DOT", "Both DOT and non-DOT"]
SIGNUPS_PER_IP_PER_HOUR = 5

# ---- service agreement (signed in the portal) ----
AGREEMENT_VERSION = "2026-12-09"
with open(os.path.join(os.path.dirname(__file__), "agreement.md"), encoding="utf-8") as _f:
    AGREEMENT_MD = _f.read()
AGREEMENT_SHA = hashlib.sha256(AGREEMENT_MD.encode("utf-8")).hexdigest()
AGREEMENT_HTML = Markup(md.markdown(AGREEMENT_MD, extensions=["tables"]))
COMPANY_TYPES = ["Employer", "Consortium / Third-Party Administrator (C/TPA)", "Laboratory or other service agent"]
SIGNABLE_PLANS = ["ess", "plus", "tpa"]


def latest_agreement(c, account_id):
    return c.execute("SELECT * FROM agreements WHERE account_id=? ORDER BY id DESC LIMIT 1", (account_id,)).fetchone()


def must_sign(u) -> bool:
    if u["role"] != "client":
        return False
    with db.ro() as c:
        return latest_agreement(c, u["account_id"]) is None

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
templates = Jinja2Templates(directory=os.path.join(HERE, "templates"))
router = APIRouter(prefix=BASE)
app.mount(BASE + "/static", StaticFiles(directory=os.path.join(HERE, "static")), name="static")


@app.on_event("startup")
def _startup():
    db.init_db()


@app.middleware("http")
async def guard(request: Request, call_next):
    # refuse form posts that come from another website
    if request.method == "POST":
        origin = request.headers.get("origin")
        if origin and origin != "null" and urlparse(origin).netloc != request.headers.get("host"):
            return Response("Request blocked.", status_code=403)
    resp = await call_next(request)
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "same-origin"
    resp.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"
    resp.headers.setdefault("Cache-Control", "no-store")
    resp.headers["X-Robots-Tag"] = "noindex, nofollow"
    return resp


# ---------------- helpers ----------------
def ip(request: Request) -> str | None:
    return (request.headers.get("x-real-ip")
            or (request.headers.get("x-forwarded-for") or "").split(",")[0].strip()
            or (request.client.host if request.client else None))


def current(request: Request):
    sess = auth.read_session(request.cookies.get(auth.COOKIE))
    if not sess:
        return None, None
    with db.ro() as c:
        u = c.execute("""SELECT u.*, a.name AS account_name, a.kind AS account_kind, a.active AS account_active
                         FROM users u LEFT JOIN accounts a ON a.id=u.account_id
                         WHERE u.id=? AND u.active=1""", (sess["u"],)).fetchone()
    if not u or u["session_version"] != sess["v"] or not u["pw_hash"]:
        return None, None
    if u["role"] == "client" and not u["account_active"]:
        return None, None
    return u, sess


def local(ts: str | None, fmt: str = "%b %-d, %Y %-I:%M %p") -> str:
    if not ts:
        return ""
    return datetime.fromisoformat(ts).astimezone(TZ).strftime(fmt)


def nice_date(d: str | None) -> str:
    if not d:
        return ""
    try:
        return date.fromisoformat(d).strftime("%b %-d, %Y")
    except ValueError:
        return d


def page(request: Request, tpl: str, user=None, sess=None, status_code=200, **kw):
    kw.update(request=request, BASE=BASE, user=user, csrf=auth.csrf_token(sess), local=local,
              nice_date=nice_date, PLANS=PLANS)
    return templates.TemplateResponse(request, tpl, kw, status_code=status_code)


def go(path: str, msg: str | None = None, kind: str = "ok"):
    url = BASE + path
    if msg:
        url += ("&" if "?" in url else "?") + f"{kind}={quote(msg)}"
    return RedirectResponse(url, status_code=303)


def need(request: Request, role: str = "client"):
    """Returns (user, sess, None) or (None, None, redirect)."""
    u, s = current(request)
    if not u:
        nxt = request.url.path + (("?" + request.url.query) if request.url.query else "")
        return None, None, RedirectResponse(f"{BASE}/login?next={quote(nxt)}", status_code=303)
    if role == "admin" and u["role"] != "admin":
        return None, None, go("/", "That page is for Assured MRO staff only.", "err")
    return u, s, None


def bad_csrf(request: Request, s, token) -> bool:
    return not auth.check_csrf(s, token)


def set_cookie(resp, u):
    resp.set_cookie(auth.COOKIE, auth.make_session(u), max_age=auth.SESSION_SECONDS, httponly=True,
                    secure=SECURE_COOKIES, samesite="lax", path=BASE)
    return resp


def iso_date(s: str | None) -> str | None:
    s = (s or "").strip()
    if not s:
        return None
    try:
        return date.fromisoformat(s).isoformat()
    except ValueError:
        return None


def sniff(data: bytes) -> tuple[str, str] | None:
    if data.startswith(b"%PDF-"):
        return "pdf", "application/pdf"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png", "image/png"
    if data.startswith(b"\xff\xd8\xff"):
        return "jpg", "image/jpeg"
    return None


async def save_upload(f: UploadFile | None):
    """Returns (path, original name, mime) or None if no file; raises ValueError on a bad file."""
    if f is None or not f.filename:
        return None
    data = await f.read(MAX_UPLOAD + 1)
    if not data:
        return None
    if len(data) > MAX_UPLOAD:
        raise ValueError("That file is over 15 MB. Please send a smaller scan.")
    kind = sniff(data)
    if not kind:
        raise ValueError("Please attach a PDF, JPG or PNG file.")
    name = f"{secrets.token_hex(16)}.{kind[0]}"
    path = os.path.join(db.FILES_DIR, name)
    with open(path, "wb") as out:
        out.write(data)
    os.chmod(path, 0o600)
    clean = re.sub(r"[^A-Za-z0-9 ._-]", "", os.path.basename(f.filename))[:120] or f"result.{kind[0]}"
    return name, clean, kind[1]


def notify_new_result(c, account_id: int, corrected: bool = False):
    rows = c.execute("""SELECT email FROM users WHERE account_id=? AND role='client' AND active=1
                        AND notify=1 AND pw_hash IS NOT NULL""", (account_id,)).fetchall()
    to = [r["email"] for r in rows]
    if not to:
        return
    what = "An updated (corrected) result" if corrected else "A new verified result"
    body = (f"{what} is ready in your Assured MRO portal.\n\n"
            f"Sign in to view it: {PUBLIC_URL}{BASE}/\n\n"
            "For privacy, we never put donor names or results in email.\n\n"
            "Assured MRO\ninfo@assuredmro.com")
    mailer.send_later(to, "New result ready in your Assured MRO portal", body, what="result_notice")


def account_options(c):
    return c.execute("SELECT id, name, kind, active FROM accounts ORDER BY active DESC, name COLLATE NOCASE").fetchall()


def link_message(request, u, s, who: dict, link: str, emailed: bool, back: str):
    return page(request, "link.html", u, s, who=who, link=link, emailed=emailed, back=back)


def send_link_email(email: str, name: str, link: str, reset: bool) -> bool:
    if not mailer.ready():
        return False
    if reset:
        subj, intro = "Reset your Assured MRO portal password", "Use this link to set a new password"
    else:
        subj, intro = "Your Assured MRO results portal account", "Your Assured MRO results portal account is ready. Use this link to create your password"
    body = (f"Hi {name},\n\n{intro} (it works once and expires in {auth.SETUP_HOURS} hours):\n\n{link}\n\n"
            f"After that, sign in any time at {PUBLIC_URL}{BASE}/\n\nAssured MRO\ninfo@assuredmro.com")
    mailer.send_later([email], subj, body, what="setup_link")
    return True


def bill(plan: str, n: int) -> dict:
    p = PLANS.get(plan) or PLANS["custom"]
    if p["base"] is None:
        return {"total": None, "over": 0, "detail": "Custom pricing"}
    over = max(0, n - p["incl"])
    if plan == "tpa":
        extra = sum(max(0, min(n, hi) - lo + 1) * rate for lo, hi, rate in TPA_TIERS)
    else:
        extra = over * p["over"]
    return {"total": p["base"] + extra, "over": over, "detail": f"${p['base']} minimum + {over} extra"}


# ---------------- public ----------------
@router.get("/healthz")
def healthz():
    return {"ok": True}


@router.get("/", response_class=HTMLResponse)
def home(request: Request):
    u, s = current(request)
    if not u:
        with db.ro() as c:
            has_admin = c.execute("SELECT 1 FROM users WHERE role='admin'").fetchone()
        return go("/login" if has_admin else "/setup-admin")
    if u["role"] == "admin":
        return go("/admin")
    with db.ro() as c:
        a = c.execute("SELECT * FROM accounts WHERE id=?", (u["account_id"],)).fetchone()
    if a and a["source"] == "signup" and not a["paid_on"] and not a["told_paid_at"]:
        return go("/start")
    return go("/results")


@router.get("/login", response_class=HTMLResponse)
def login_form(request: Request, next: str = ""):
    return page(request, "login.html", next=next)


@router.post("/login")
def login(request: Request, email: str = Form(""), password: str = Form(""), next: str = Form("")):
    email = email.strip()
    with db.tx() as c:
        u = c.execute("SELECT * FROM users WHERE email=? AND active=1", (email,)).fetchone()
        if u and auth.is_locked(u):
            audit(c, u["id"], "login_locked", ip(request))
            return page(request, "login.html", next=next, email=email, status_code=429,
                        error="Too many tries. Please wait 15 minutes, or use “Forgot password”.")
        if not u or not auth.check_pw(u["pw_hash"], password):
            if u:
                auth.record_fail(c, u)
            audit(c, u["id"] if u else None, "login_failed", ip(request), email=email[:120])
            return page(request, "login.html", next=next, email=email, status_code=401,
                        error="That email and password don't match.")
        if u["role"] == "client":
            acct = c.execute("SELECT active FROM accounts WHERE id=?", (u["account_id"],)).fetchone()
            if not acct or not acct["active"]:
                return page(request, "login.html", next=next, email=email, status_code=403,
                            error="This account is turned off. Please email info@assuredmro.com.")
        auth.record_success(c, u)
        audit(c, u["id"], "login", ip(request))
    dest = next if next.startswith(BASE + "/") and not next.startswith("//") else BASE + "/"
    return set_cookie(RedirectResponse(dest, status_code=303), u)


@router.post("/logout")
def logout(request: Request):
    u, s = current(request)
    if u:
        with db.tx() as c:
            audit(c, u["id"], "logout", ip(request))
    resp = go("/login", "You're signed out.")
    resp.delete_cookie(auth.COOKIE, path=BASE)
    return resp


@router.get("/setup/{token}", response_class=HTMLResponse)
def setup_form(request: Request, token: str):
    with db.ro() as c:
        u = c.execute("SELECT * FROM users WHERE setup_hash=? AND active=1", (auth.token_hash(token),)).fetchone()
    if not u or auth.link_expired(u["setup_expires"]):
        return page(request, "message.html", title="This link has expired",
                    body="Setup links work once and expire after 72 hours. Ask Assured MRO for a new one, "
                         "or use “Forgot password” on the sign-in page.", status_code=410)
    return page(request, "setup.html", target=u, token=token)


@router.post("/setup/{token}")
def setup(request: Request, token: str, password: str = Form(""), confirm: str = Form("")):
    with db.tx() as c:
        u = c.execute("SELECT * FROM users WHERE setup_hash=? AND active=1", (auth.token_hash(token),)).fetchone()
        if not u or auth.link_expired(u["setup_expires"]):
            return go("/login", "That link has expired. Please ask for a new one.", "err")
        problem = auth.password_problem(password, confirm)
        if problem:
            return page(request, "setup.html", target=u, token=token, error=problem, status_code=400)
        c.execute("""UPDATE users SET pw_hash=?, setup_hash=NULL, setup_expires=NULL,
                     session_version=session_version+1, failed_attempts=0, locked_until=NULL WHERE id=?""",
                  (auth.hash_pw(password), u["id"]))
        audit(c, u["id"], "password_set", ip(request))
        u = c.execute("SELECT * FROM users WHERE id=?", (u["id"],)).fetchone()
        auth.record_success(c, u)
    return set_cookie(go("/", "Your password is set. Welcome!"), u)


@router.get("/forgot", response_class=HTMLResponse)
def forgot_form(request: Request):
    return page(request, "forgot.html")


@router.post("/forgot")
def forgot(request: Request, email: str = Form("")):
    email = email.strip()
    with db.tx() as c:
        u = c.execute("SELECT * FROM users WHERE email=? AND active=1", (email,)).fetchone()
        audit(c, u["id"] if u else None, "reset_requested", ip(request), email=email[:120])
        if u and mailer.ready():
            tok, h, exp = auth.new_link_token()
            c.execute("UPDATE users SET setup_hash=?, setup_expires=? WHERE id=?", (h, exp, u["id"]))
            send_link_email(u["email"], u["name"], f"{PUBLIC_URL}{BASE}/setup/{tok}", reset=True)
    return page(request, "message.html", title="Check your email",
                body="If that email has a portal account, a link to reset your password is on its way. "
                     "Nothing arrived after 10 minutes? Email info@assuredmro.com and we'll help.")


@router.get("/setup-admin", response_class=HTMLResponse)
def setup_admin_form(request: Request):
    with db.ro() as c:
        if c.execute("SELECT 1 FROM users WHERE role='admin'").fetchone():
            return go("/login")
    return page(request, "setup_admin.html")


@router.post("/setup-admin")
def setup_admin(request: Request, code: str = Form(""), name: str = Form(""), email: str = Form(""),
                password: str = Form(""), confirm: str = Form("")):
    with db.tx() as c:
        if c.execute("SELECT 1 FROM users WHERE role='admin'").fetchone():
            return go("/login")
        err = None
        if not auth.bootstrap_ok(code):
            err = "That setup code isn't right."
        elif not name.strip() or not auth.valid_email(email):
            err = "Please enter your name and a valid email."
        else:
            err = auth.password_problem(password, confirm)
        if err:
            audit(c, None, "setup_admin_failed", ip(request))
            return page(request, "setup_admin.html", error=err, name=name, email=email, status_code=400)
        c.execute("""INSERT INTO users(account_id, role, name, email, pw_hash, notify, created_at)
                     VALUES(NULL, 'admin', ?, ?, ?, 0, ?)""",
                  (name.strip(), email.strip(), auth.hash_pw(password), utcnow()))
        u = c.execute("SELECT * FROM users WHERE email=?", (email.strip(),)).fetchone()
        audit(c, u["id"], "setup_admin", ip(request))
        auth.record_success(c, u)
    return set_cookie(go("/admin", "Your admin account is ready."), u)


# ---------------- online signup (from assuredmro.com) ----------------
_form_timer = URLSafeTimedSerializer(auth.SECRET, salt="amro-signup-form")


def signup_page(request, v=None, error=None, status_code=200):
    v = v or {}
    v.setdefault("plan", "ess")
    v.setdefault("kind", "employer")
    return page(request, "signup.html", v=v, error=error, status_code=status_code, t=_form_timer.dumps("signup"),
                SIGNUP_KINDS=SIGNUP_KINDS, SIGNUP_PROGRAMS=SIGNUP_PROGRAMS, SIGNABLE_PLANS=SIGNABLE_PLANS)


def form_age(t: str) -> float | None:
    """Seconds since the signup form was opened, or None if the token is missing or forged."""
    try:
        _, ts = _form_timer.loads(t or "", max_age=86400, return_timestamp=True)
    except BadSignature:
        return None
    return (datetime.now(timezone.utc) - ts).total_seconds()


def lead_summary(a, person) -> str:
    p = PLANS.get(a["plan"]) or PLANS["ess"]
    return (f"Company: {a['name']}\nType: {SIGNUP_KINDS.get(a['kind'], a['kind'])}\n"
            f"Contact: {person['name']}\nEmail: {person['email']}\nPhone: {a['contact_phone'] or '-'}\n"
            f"State(s): {a['state'] or '-'}\nTests per month: {a['volume'] or '-'}\nPrograms: {a['programs'] or '-'}\n"
            f"Plan picked: {p['name']} (${p['base']}/month)\n")


@router.get("/signup", response_class=HTMLResponse)
def signup_form(request: Request, plan: str = ""):
    u, s = current(request)
    if u:
        return go("/")
    return signup_page(request, {"plan": plan if plan in SIGNABLE_PLANS else "ess"})


@router.post("/signup")
async def signup(request: Request):
    form = await request.form()
    v = {k: (form.get(k) or "").strip() for k in ("company", "kind", "name", "email", "phone", "state",
                                                   "volume", "programs", "plan")}
    pw, confirm = form.get("password") or "", form.get("confirm") or ""
    where = ip(request)
    # bots fill in the hidden "website" box or submit within a couple of seconds
    age = form_age(form.get("t"))
    if form.get("website") or age is None or age < 3:
        with db.tx() as c:
            audit(c, None, "signup_blocked", where, why="bot check", email=v["email"][:120])
        return signup_page(request, v, "Something went wrong. Please wait a few seconds and try again.", 400)
    err = None
    if not v["company"]:
        err = "Please enter your company name."
    elif v["kind"] not in SIGNUP_KINDS:
        err = "Please pick what kind of company you are."
    elif not v["name"] or not auth.valid_email(v["email"]):
        err = "Please enter your name and a valid work email."
    elif len(re.sub(r"\D", "", v["phone"])) < 10:
        err = "Please enter a phone number we can reach you at."
    elif v["plan"] not in SIGNABLE_PLANS:
        err = "Please pick a plan."
    elif not form.get("agree"):
        err = "Please check the box to agree to be billed monthly."
    else:
        err = auth.password_problem(pw, confirm)
    if err:
        return signup_page(request, v, err, 400)
    with db.tx() as c:
        recent = c.execute("""SELECT COUNT(*) FROM audit WHERE action='signup' AND ip=?
                              AND ts > strftime('%Y-%m-%dT%H:%M:%S', 'now', '-1 hour')""", (where,)).fetchone()[0]
        if recent >= SIGNUPS_PER_IP_PER_HOUR:
            return signup_page(request, v, "Too many signups from this connection. Please email info@assuredmro.com "
                                           "and we'll set you up.", 429)
        if c.execute("SELECT 1 FROM users WHERE email=?", (v["email"],)).fetchone():
            return signup_page(request, v, "That email already has an account. Please sign in, or use “Forgot "
                                           "password” on the sign-in page.", 409)
        cur = c.execute("""INSERT INTO accounts(name, kind, plan, notes, created_at, source, contact_phone, state,
                           volume, programs) VALUES(?,?,?,?,?, 'signup', ?,?,?,?)""",
                        (v["company"][:160], "employer" if v["kind"] == "employer" else "tpa", v["plan"],
                         "Signed up online" + ("" if v["kind"] != "lab" else " (lab or collection site)"),
                         utcnow(), v["phone"][:40], v["state"][:80] or None, v["volume"][:40] or None,
                         v["programs"] if v["programs"] in SIGNUP_PROGRAMS else None))
        aid = cur.lastrowid
        c.execute("""INSERT INTO users(account_id, role, name, email, pw_hash, created_at)
                     VALUES(?, 'client', ?, ?, ?, ?)""", (aid, v["name"][:120], v["email"], auth.hash_pw(pw), utcnow()))
        person = c.execute("SELECT * FROM users WHERE email=?", (v["email"],)).fetchone()
        a = c.execute("SELECT * FROM accounts WHERE id=?", (aid,)).fetchone()
        audit(c, person["id"], "signup", where, account=aid, company=v["company"][:160], plan=v["plan"])
        auth.record_success(c, person)
    p = PLANS[v["plan"]]
    cfg = mailer.config()
    mailer.send_later(
        mailer.leads(cfg), f"New Assured MRO signup: {v['company']} ({p['name']}, ${p['base']}/mo)",
        "Someone just signed up for Assured MRO on the website.\n\n" + lead_summary(a, person) +
        f"\nThey were sent to Square to pay ${p['base']}. You'll get a second email here if they click "
        f"“I've paid”, and Square sends its own payment receipt.\n\n"
        f"Open their account: {PUBLIC_URL}{BASE}/admin/accounts/{aid}\n\n"
        "Hit Reply to answer them directly.", what="signup_lead", reply_to=v["email"])
    mailer.send_later(
        [v["email"]], "Welcome to Assured MRO",
        f"Hi {v['name'].split(' ')[0]},\n\nThanks for signing up with Assured MRO. Your login is ready at "
        f"{PUBLIC_URL}{BASE}/\n\nTo finish getting set up:\n"
        f"1) Pay your first month (${p['base']}) if you haven't yet: {PAY_LINKS[v['plan']]}\n"
        "   On the Square page, choose \"Subscription - Monthly\".\n"
        "2) Sign the service agreement in the portal.\n"
        "3) Tell your lab and collection sites to list Assured MRO (Robin Arora, MD) as your MRO.\n\n"
        "Questions? Just reply to this email.\n\nAssured MRO\ninfo@assuredmro.com",
        what="signup_welcome", reply_to=cfg["smtp_user"])
    return set_cookie(go("/start"), person)


@router.get("/start", response_class=HTMLResponse)
def start(request: Request):
    u, s, r = need(request)
    if r:
        return r
    if u["role"] == "admin":
        return go("/admin")
    with db.ro() as c:
        a = c.execute("SELECT * FROM accounts WHERE id=?", (u["account_id"],)).fetchone()
        signed = latest_agreement(c, u["account_id"])
    plan = a["plan"] if a["plan"] in PAY_LINKS else "ess"
    return page(request, "start.html", u, s, a=a, signed=signed, plan=PLANS[plan], pay_link=PAY_LINKS[plan])


@router.post("/start/paid")
def start_paid(request: Request, csrf: str = Form("")):
    u, s, r = need(request)
    if r:
        return r
    if u["role"] != "client" or bad_csrf(request, s, csrf):
        return go("/start", "Please try that again.", "err")
    with db.tx() as c:
        a = c.execute("SELECT * FROM accounts WHERE id=?", (u["account_id"],)).fetchone()
        first = not a["told_paid_at"]
        if first:
            c.execute("UPDATE accounts SET told_paid_at=? WHERE id=?", (utcnow(), a["id"]))
        audit(c, u["id"], "client_says_paid", ip(request), account=a["id"])
        a = c.execute("SELECT * FROM accounts WHERE id=?", (u["account_id"],)).fetchone()
    if first and not a["paid_on"]:
        p = PLANS.get(a["plan"]) or PLANS["ess"]
        mailer.send_later(
            mailer.leads(mailer.config()), f"Payment made? {a['name']} says they paid ${p['base']}",
            f"{u['name']} at {a['name']} clicked “I've paid” in the portal.\n\n" + lead_summary(a, u) +
            "\nPlease check Square (Payments → Transactions, or Subscriptions) for the payment. Once you see it, "
            f"mark it received on their account page:\n{PUBLIC_URL}{BASE}/admin/accounts/{a['id']}\n\n"
            "Hit Reply to answer them directly.", what="client_says_paid", reply_to=u["email"])
    return go("/start", "Thank you! We've let our team know. We'll confirm by email.")


@router.post("/admin/accounts/{aid}/paid")
def admin_mark_paid(request: Request, aid: int, csrf: str = Form(""), paid_on: str = Form(""), clear: str = Form("")):
    u, s, r = need(request, "admin")
    if r:
        return r
    if bad_csrf(request, s, csrf):
        return go(f"/admin/accounts/{aid}", "Please try that again.", "err")
    when = None if clear else iso_date(paid_on)
    if not clear and not when:
        return go(f"/admin/accounts/{aid}", "Please pick the date the payment came in.", "err")
    with db.tx() as c:
        c.execute("UPDATE accounts SET paid_on=? WHERE id=?", (when, aid))
        audit(c, u["id"], "payment_marked", ip(request), account=aid, paid_on=when)
    return go(f"/admin/accounts/{aid}", "Payment marked as received." if when else "Payment mark removed.")


# ---------------- client side ----------------
def result_filters(c, account_id, q, employer, start, end, include_void=False):
    sql = ["SELECT r.*, a.name AS account_name FROM results r JOIN accounts a ON a.id=r.account_id WHERE 1=1"]
    args = []
    if account_id:
        sql.append("AND r.account_id=?"); args.append(account_id)
    if not include_void:
        sql.append("AND r.voided=0")
    if q:
        sql.append("AND (r.donor_name LIKE ? OR r.ccf_number LIKE ? OR r.donor_id LIKE ?)")
        args += [f"%{q}%"] * 3
    if employer:
        sql.append("AND r.employer=?"); args.append(employer)
    if iso_date(start):
        sql.append("AND r.verified_on>=?"); args.append(iso_date(start))
    if iso_date(end):
        sql.append("AND r.verified_on<=?"); args.append(iso_date(end))
    sql.append("ORDER BY r.verified_on DESC, r.id DESC LIMIT 1000")
    return c.execute(" ".join(sql), args).fetchall()


@router.get("/results", response_class=HTMLResponse)
def results(request: Request, q: str = "", employer: str = "", start: str = "", end: str = ""):
    u, s, r = need(request)
    if r:
        return r
    if u["role"] == "admin":
        return go("/admin/results")
    if must_sign(u):
        return go("/agreement", "Before you can see results, please review and sign the service agreement.")
    with db.ro() as c:
        rows = result_filters(c, u["account_id"], q.strip(), employer, start, end)
        employers = [x["employer"] for x in c.execute(
            "SELECT DISTINCT employer FROM results WHERE account_id=? AND voided=0 AND employer IS NOT NULL "
            "AND employer<>'' ORDER BY employer COLLATE NOCASE", (u["account_id"],))]
    return page(request, "results.html", u, s, rows=rows, employers=employers, q=q, employer=employer,
                start=start, end=end)


@router.get("/results.csv")
def results_csv(request: Request, q: str = "", employer: str = "", start: str = "", end: str = ""):
    u, s, r = need(request)
    if r:
        return r
    if must_sign(u):
        return go("/agreement")
    acct = None if u["role"] == "admin" else u["account_id"]
    with db.tx() as c:
        rows = result_filters(c, acct, q.strip(), employer, start, end)
        audit(c, u["id"], "export_csv", ip(request), count=len(rows))
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["Verified", "Donor", "Donor ID", "Employer", "CCF #", "Collected", "Program", "Reason",
                "Result", "Substances", "MRO comments"] + (["Account"] if acct is None else []))
    for x in rows:
        w.writerow([x["verified_on"], x["donor_name"], x["donor_id"] or "", x["employer"] or "",
                    x["ccf_number"] or "", x["collected_on"] or "", x["program"], x["reason"], x["result"],
                    x["substances"] or "", x["comments"] or ""] + ([x["account_name"]] if acct is None else []))
    return Response(buf.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="assured-mro-results-{date.today()}.csv"'})


def load_result(c, u, rid: int):
    row = c.execute("SELECT r.*, a.name AS account_name FROM results r JOIN accounts a ON a.id=r.account_id "
                    "WHERE r.id=?", (rid,)).fetchone()
    if not row:
        return None
    if u["role"] != "admin" and (row["account_id"] != u["account_id"] or row["voided"]):
        return None
    return row


@router.get("/results/{rid}", response_class=HTMLResponse)
def result_detail(request: Request, rid: int):
    u, s, r = need(request)
    if r:
        return r
    if must_sign(u):
        return go("/agreement", "Before you can see results, please review and sign the service agreement.")
    with db.tx() as c:
        row = load_result(c, u, rid)
        if not row:
            return page(request, "message.html", u, s, title="Result not found",
                        body="We couldn't find that result on your account.", status_code=404)
        if u["role"] == "client":
            if not row["first_viewed_at"]:
                c.execute("UPDATE results SET first_viewed_at=? WHERE id=?", (utcnow(), rid))
            audit(c, u["id"], "view_result", ip(request), result=rid)
    return page(request, "result.html", u, s, r=row)


@router.get("/results/{rid}/file")
def result_file(request: Request, rid: int, download: int = 0):
    u, s, r = need(request)
    if r:
        return r
    if must_sign(u):
        return go("/agreement")
    with db.tx() as c:
        row = load_result(c, u, rid)
        if not row or not row["file_path"]:
            return Response("Not found", status_code=404)
        audit(c, u["id"], "download_file" if download else "open_file", ip(request), result=rid)
        if u["role"] == "client" and not row["first_viewed_at"]:
            c.execute("UPDATE results SET first_viewed_at=? WHERE id=?", (utcnow(), rid))
    path = os.path.join(db.FILES_DIR, os.path.basename(row["file_path"]))
    if not os.path.exists(path):
        return Response("The file is missing. Please email info@assuredmro.com.", status_code=404)
    disp = "attachment" if download else "inline"
    return FileResponse(path, media_type=row["file_type"] or "application/octet-stream",
                        headers={"Content-Disposition": f'{disp}; filename="{row["file_name"] or "result"}"',
                                 "Cache-Control": "no-store"})


@router.get("/account", response_class=HTMLResponse)
def my_account(request: Request):
    u, s, r = need(request)
    if r:
        return r
    return page(request, "account.html", u, s)


@router.post("/account")
def my_account_save(request: Request, csrf: str = Form(""), current_pw: str = Form(""), password: str = Form(""),
                    confirm: str = Form(""), notify: str = Form("")):
    u, s, r = need(request)
    if r:
        return r
    if bad_csrf(request, s, csrf):
        return go("/account", "Please try that again.", "err")
    with db.tx() as c:
        c.execute("UPDATE users SET notify=? WHERE id=?", (1 if notify else 0, u["id"]))
        if password:
            if not auth.check_pw(u["pw_hash"], current_pw):
                return go("/account", "Your current password isn't right.", "err")
            problem = auth.password_problem(password, confirm)
            if problem:
                return go("/account", problem, "err")
            c.execute("UPDATE users SET pw_hash=?, session_version=session_version+1 WHERE id=?",
                      (auth.hash_pw(password), u["id"]))
            audit(c, u["id"], "password_changed", ip(request))
            nu = c.execute("SELECT * FROM users WHERE id=?", (u["id"],)).fetchone()
            return set_cookie(go("/account", "Password changed."), nu)
        audit(c, u["id"], "settings_saved", ip(request), notify=bool(notify))
    return go("/account", "Saved.")


# ---------------- admin ----------------
@router.get("/admin", response_class=HTMLResponse)
def admin_home(request: Request):
    u, s, r = need(request, "admin")
    if r:
        return r
    month = date.today().strftime("%Y-%m")
    with db.ro() as c:
        stats = {
            "accounts": c.execute("SELECT COUNT(*) FROM accounts WHERE active=1").fetchone()[0],
            "month": c.execute("SELECT COUNT(*) FROM results WHERE voided=0 AND substr(verified_on,1,7)=?",
                               (month,)).fetchone()[0],
            "unseen": c.execute("SELECT COUNT(*) FROM results WHERE voided=0 AND first_viewed_at IS NULL").fetchone()[0],
        }
        todo = c.execute(f"""SELECT r.*, a.name AS account_name FROM results r JOIN accounts a ON a.id=r.account_id
                             WHERE r.voided=0 AND r.program='DOT – FMCSA' AND r.clearinghouse_on IS NULL
                             AND r.result IN ({','.join('?' * len(CLEARINGHOUSE_RESULTS))})
                             ORDER BY r.verified_on""", tuple(CLEARINGHOUSE_RESULTS)).fetchall()
        recent = c.execute("""SELECT r.*, a.name AS account_name FROM results r JOIN accounts a ON a.id=r.account_id
                              ORDER BY r.posted_at DESC LIMIT 10""").fetchall()
        signups = c.execute("""SELECT a.*, (SELECT name FROM users x WHERE x.account_id=a.id ORDER BY id LIMIT 1) AS person,
                               (SELECT email FROM users x WHERE x.account_id=a.id ORDER BY id LIMIT 1) AS person_email
                               FROM accounts a WHERE a.source='signup' AND a.paid_on IS NULL AND a.active=1
                               ORDER BY a.created_at DESC""").fetchall()
    return page(request, "admin/home.html", u, s, stats=stats, todo=todo, recent=recent, signups=signups,
                mail_ready=mailer.ready())


@router.get("/admin/accounts", response_class=HTMLResponse)
def admin_accounts(request: Request):
    u, s, r = need(request, "admin")
    if r:
        return r
    with db.ro() as c:
        rows = c.execute("""SELECT a.*,
              (SELECT COUNT(*) FROM users x WHERE x.account_id=a.id AND x.active=1) AS users,
              (SELECT COUNT(*) FROM results x WHERE x.account_id=a.id AND x.voided=0) AS results,
              (SELECT MAX(signed_at) FROM agreements g WHERE g.account_id=a.id) AS signed_at
              FROM accounts a ORDER BY a.active DESC, a.name COLLATE NOCASE""").fetchall()
    return page(request, "admin/accounts.html", u, s, rows=rows)


@router.post("/admin/accounts")
def admin_account_create(request: Request, csrf: str = Form(""), name: str = Form(""), kind: str = Form("employer"),
                         plan: str = Form("ess"), notes: str = Form("")):
    u, s, r = need(request, "admin")
    if r:
        return r
    if bad_csrf(request, s, csrf):
        return go("/admin/accounts", "Please try that again.", "err")
    if not name.strip():
        return go("/admin/accounts", "Please enter the company name.", "err")
    with db.tx() as c:
        cur = c.execute("INSERT INTO accounts(name, kind, plan, notes, created_at) VALUES(?,?,?,?,?)",
                        (name.strip(), "tpa" if kind == "tpa" else "employer",
                         plan if plan in PLANS else "ess", notes.strip() or None, utcnow()))
        audit(c, u["id"], "account_created", ip(request), account=cur.lastrowid, name=name.strip())
    return go(f"/admin/accounts/{cur.lastrowid}", "Client account created. Now add the people who should see results.")


@router.get("/admin/accounts/{aid}", response_class=HTMLResponse)
def admin_account(request: Request, aid: int):
    u, s, r = need(request, "admin")
    if r:
        return r
    with db.ro() as c:
        a = c.execute("SELECT * FROM accounts WHERE id=?", (aid,)).fetchone()
        if not a:
            return go("/admin/accounts", "Account not found.", "err")
        people = c.execute("SELECT * FROM users WHERE account_id=? ORDER BY active DESC, name", (aid,)).fetchall()
        recent = c.execute("SELECT * FROM results WHERE account_id=? ORDER BY verified_on DESC, id DESC LIMIT 15",
                           (aid,)).fetchall()
        agr = latest_agreement(c, aid)
    return page(request, "admin/account.html", u, s, a=a, people=people, recent=recent, agr=agr,
                today=date.today().isoformat())


@router.post("/admin/accounts/{aid}")
def admin_account_save(request: Request, aid: int, csrf: str = Form(""), name: str = Form(""),
                       kind: str = Form("employer"), plan: str = Form("ess"), notes: str = Form(""),
                       active: str = Form("")):
    u, s, r = need(request, "admin")
    if r:
        return r
    if bad_csrf(request, s, csrf):
        return go(f"/admin/accounts/{aid}", "Please try that again.", "err")
    with db.tx() as c:
        c.execute("UPDATE accounts SET name=?, kind=?, plan=?, notes=?, active=? WHERE id=?",
                  (name.strip() or "Unnamed", "tpa" if kind == "tpa" else "employer",
                   plan if plan in PLANS else "ess", notes.strip() or None, 1 if active else 0, aid))
        audit(c, u["id"], "account_saved", ip(request), account=aid, active=bool(active), plan=plan)
    return go(f"/admin/accounts/{aid}", "Saved.")


@router.post("/admin/accounts/{aid}/users")
def admin_add_user(request: Request, aid: int, csrf: str = Form(""), name: str = Form(""), email: str = Form("")):
    u, s, r = need(request, "admin")
    if r:
        return r
    if bad_csrf(request, s, csrf):
        return go(f"/admin/accounts/{aid}", "Please try that again.", "err")
    email = email.strip()
    if not name.strip() or not auth.valid_email(email):
        return go(f"/admin/accounts/{aid}", "Please enter a name and a valid email.", "err")
    tok, h, exp = auth.new_link_token()
    with db.tx() as c:
        if not c.execute("SELECT 1 FROM accounts WHERE id=?", (aid,)).fetchone():
            return go("/admin/accounts", "Account not found.", "err")
        if c.execute("SELECT 1 FROM users WHERE email=?", (email,)).fetchone():
            return go(f"/admin/accounts/{aid}", "Someone already uses that email in the portal.", "err")
        cur = c.execute("""INSERT INTO users(account_id, role, name, email, setup_hash, setup_expires, created_at)
                           VALUES(?, 'client', ?, ?, ?, ?, ?)""", (aid, name.strip(), email, h, exp, utcnow()))
        audit(c, u["id"], "user_added", ip(request), account=aid, user=cur.lastrowid)
    link = f"{PUBLIC_URL}{BASE}/setup/{tok}"
    emailed = send_link_email(email, name.strip(), link, reset=False)
    return link_message(request, u, s, {"name": name.strip(), "email": email}, link, emailed,
                        f"/admin/accounts/{aid}")


@router.post("/admin/users/{uid}/link")
def admin_user_link(request: Request, uid: int, csrf: str = Form("")):
    u, s, r = need(request, "admin")
    if r:
        return r
    if bad_csrf(request, s, csrf):
        return go("/admin", "Please try that again.", "err")
    tok, h, exp = auth.new_link_token()
    with db.tx() as c:
        t = c.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
        if not t:
            return go("/admin", "Person not found.", "err")
        c.execute("UPDATE users SET setup_hash=?, setup_expires=? WHERE id=?", (h, exp, uid))
        audit(c, u["id"], "link_issued", ip(request), user=uid)
    link = f"{PUBLIC_URL}{BASE}/setup/{tok}"
    emailed = send_link_email(t["email"], t["name"], link, reset=bool(t["pw_hash"]))
    back = f"/admin/accounts/{t['account_id']}" if t["account_id"] else "/admin/staff"
    return link_message(request, u, s, {"name": t["name"], "email": t["email"]}, link, emailed, back)


@router.post("/admin/users/{uid}/toggle")
def admin_user_toggle(request: Request, uid: int, csrf: str = Form("")):
    u, s, r = need(request, "admin")
    if r:
        return r
    if bad_csrf(request, s, csrf):
        return go("/admin", "Please try that again.", "err")
    if uid == u["id"]:
        return go("/admin/staff", "You can't turn off your own sign-in.", "err")
    with db.tx() as c:
        t = c.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
        if not t:
            return go("/admin", "Person not found.", "err")
        c.execute("UPDATE users SET active=?, session_version=session_version+1 WHERE id=?",
                  (0 if t["active"] else 1, uid))
        audit(c, u["id"], "user_off" if t["active"] else "user_on", ip(request), user=uid)
    back = f"/admin/accounts/{t['account_id']}" if t["account_id"] else "/admin/staff"
    return go(back, f"{t['name']} is now {'turned off' if t['active'] else 'turned back on'}.")


def result_form_values(form) -> tuple[dict, str | None]:
    v = {k: (form.get(k) or "").strip() for k in
         ("account_id", "employer", "donor_name", "donor_id", "ccf_number", "collected_on", "verified_on",
          "program", "reason", "result", "substances", "comments", "clearinghouse_on")}
    err = None
    if not v["account_id"].isdigit():
        err = "Pick the client account."
    elif not v["donor_name"]:
        err = "Enter the donor's name."
    elif not iso_date(v["verified_on"]):
        err = "Enter the date you verified the result."
    elif v["program"] not in PROGRAMS or v["reason"] not in REASONS or v["result"] not in RESULTS:
        err = "Pick the program, reason and result."
    elif v["result"] == "Positive" and not v["substances"]:
        err = "For a positive, list the substance(s)."
    elif v["collected_on"] and not iso_date(v["collected_on"]):
        err = "The collection date isn't a real date."
    if len(v["donor_id"]) > 20:
        err = "Keep the donor ID short: the last 4 digits or an employee number."
    return v, err


@router.get("/admin/results", response_class=HTMLResponse)
def admin_results(request: Request, q: str = "", account: str = "", start: str = "", end: str = ""):
    u, s, r = need(request, "admin")
    if r:
        return r
    with db.ro() as c:
        rows = result_filters(c, int(account) if account.isdigit() else None, q.strip(), "", start, end,
                              include_void=True)
        accts = account_options(c)
    return page(request, "admin/results.html", u, s, rows=rows, accts=accts, q=q, account=account,
                start=start, end=end)


@router.get("/admin/results/new", response_class=HTMLResponse)
def admin_result_new(request: Request, account: str = ""):
    u, s, r = need(request, "admin")
    if r:
        return r
    with db.ro() as c:
        accts = [a for a in account_options(c) if a["active"]]
    if not accts:
        return go("/admin/accounts", "First add a client account, then you can post results to it.", "err")
    v = {"account_id": account, "verified_on": date.today().isoformat(), "program": "DOT – FMCSA",
         "reason": "Pre-employment", "result": "Negative"}
    return page(request, "admin/result_form.html", u, s, v=v, accts=accts, editing=None,
                PROGRAMS=PROGRAMS, REASONS=REASONS, RESULTS=RESULTS)


@router.post("/admin/results/new")
async def admin_result_create(request: Request, file: UploadFile | None = File(None)):
    u, s, r = need(request, "admin")
    if r:
        return r
    form = await request.form()
    if bad_csrf(request, s, form.get("csrf")):
        return go("/admin/results/new", "Please try that again.", "err")
    v, err = result_form_values(form)
    saved = None
    if not err:
        try:
            saved = await save_upload(file)
        except ValueError as e:
            err = str(e)
    if err:
        with db.ro() as c:
            accts = [a for a in account_options(c) if a["active"]]
        return page(request, "admin/result_form.html", u, s, v=v, accts=accts, editing=None, error=err,
                    PROGRAMS=PROGRAMS, REASONS=REASONS, RESULTS=RESULTS, status_code=400)
    with db.tx() as c:
        if not c.execute("SELECT 1 FROM accounts WHERE id=? AND active=1", (int(v["account_id"]),)).fetchone():
            return go("/admin/results/new", "That client account is turned off.", "err")
        cur = c.execute("""INSERT INTO results(account_id, employer, donor_name, donor_id, ccf_number, collected_on,
                 verified_on, program, reason, result, substances, comments, file_path, file_name, file_type,
                 clearinghouse_on, posted_by, posted_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                        (int(v["account_id"]), v["employer"] or None, v["donor_name"], v["donor_id"] or None,
                         v["ccf_number"] or None, iso_date(v["collected_on"]), iso_date(v["verified_on"]),
                         v["program"], v["reason"], v["result"], v["substances"] or None, v["comments"] or None,
                         saved[0] if saved else None, saved[1] if saved else None, saved[2] if saved else None,
                         iso_date(v["clearinghouse_on"]), u["id"], utcnow()))
        rid = cur.lastrowid
        audit(c, u["id"], "result_posted", ip(request), result=rid, account=int(v["account_id"]))
        if form.get("email_client"):
            notify_new_result(c, int(v["account_id"]))
    msg = "Result posted."
    if v["program"] == "DOT – FMCSA" and v["result"] in CLEARINGHOUSE_RESULTS and not iso_date(v["clearinghouse_on"]):
        msg += " Reminder: report it in the FMCSA Clearinghouse, then mark it reported here."
    nxt = form.get("next")
    if nxt == "another":
        return go(f"/admin/results/new?account={v['account_id']}", msg)
    return go(f"/results/{rid}", msg)


@router.get("/admin/results/{rid}/edit", response_class=HTMLResponse)
def admin_result_edit(request: Request, rid: int):
    u, s, r = need(request, "admin")
    if r:
        return r
    with db.ro() as c:
        row = c.execute("SELECT * FROM results WHERE id=?", (rid,)).fetchone()
        accts = account_options(c)
    if not row:
        return go("/admin/results", "Result not found.", "err")
    v = {k: ("" if row[k] is None else str(row[k])) for k in row.keys()}
    return page(request, "admin/result_form.html", u, s, v=v, accts=accts, editing=row,
                PROGRAMS=PROGRAMS, REASONS=REASONS, RESULTS=RESULTS)


@router.post("/admin/results/{rid}/edit")
async def admin_result_update(request: Request, rid: int, file: UploadFile | None = File(None)):
    u, s, r = need(request, "admin")
    if r:
        return r
    form = await request.form()
    if bad_csrf(request, s, form.get("csrf")):
        return go(f"/admin/results/{rid}/edit", "Please try that again.", "err")
    v, err = result_form_values(form)
    saved = None
    if not err:
        try:
            saved = await save_upload(file)
        except ValueError as e:
            err = str(e)
    with db.tx() as c:
        old = c.execute("SELECT * FROM results WHERE id=?", (rid,)).fetchone()
        if not old:
            return go("/admin/results", "Result not found.", "err")
        if err:
            return page(request, "admin/result_form.html", u, s, v=v, accts=account_options(c), editing=old,
                        error=err, PROGRAMS=PROGRAMS, REASONS=REASONS, RESULTS=RESULTS, status_code=400)
        fields = dict(account_id=int(v["account_id"]), employer=v["employer"] or None, donor_name=v["donor_name"],
                      donor_id=v["donor_id"] or None, ccf_number=v["ccf_number"] or None,
                      collected_on=iso_date(v["collected_on"]), verified_on=iso_date(v["verified_on"]),
                      program=v["program"], reason=v["reason"], result=v["result"],
                      substances=v["substances"] or None, comments=v["comments"] or None,
                      clearinghouse_on=iso_date(v["clearinghouse_on"]))
        if saved:
            fields.update(file_path=saved[0], file_name=saved[1], file_type=saved[2])
        changed = {k: [old[k], val] for k, val in fields.items() if old[k] != val}
        if changed:
            fields["updated_at"] = utcnow()
            c.execute(f"UPDATE results SET {', '.join(k + '=?' for k in fields)} WHERE id=?",
                      (*fields.values(), rid))
            audit(c, u["id"], "result_changed", ip(request), result=rid, changes=changed)
            client_facing = set(changed) - {"clearinghouse_on"}
            if client_facing and form.get("email_client"):
                notify_new_result(c, fields["account_id"], corrected=True)
    return go(f"/results/{rid}", "Saved." if changed else "Nothing changed.")


@router.post("/admin/results/{rid}/void")
def admin_result_void(request: Request, rid: int, csrf: str = Form(""), reason: str = Form("")):
    u, s, r = need(request, "admin")
    if r:
        return r
    if bad_csrf(request, s, csrf):
        return go(f"/results/{rid}", "Please try that again.", "err")
    with db.tx() as c:
        row = c.execute("SELECT voided FROM results WHERE id=?", (rid,)).fetchone()
        if not row:
            return go("/admin/results", "Result not found.", "err")
        new = 0 if row["voided"] else 1
        c.execute("UPDATE results SET voided=?, void_reason=?, updated_at=? WHERE id=?",
                  (new, reason.strip() or None, utcnow(), rid))
        audit(c, u["id"], "result_removed" if new else "result_restored", ip(request), result=rid,
              reason=reason.strip())
    return go(f"/results/{rid}", "Removed from the client's view." if new else "Back in the client's view.")


@router.post("/admin/results/{rid}/clearinghouse")
def admin_result_ch(request: Request, rid: int, csrf: str = Form(""), on: str = Form("")):
    u, s, r = need(request, "admin")
    if r:
        return r
    if bad_csrf(request, s, csrf):
        return go("/admin", "Please try that again.", "err")
    d = iso_date(on) or date.today().isoformat()
    with db.tx() as c:
        c.execute("UPDATE results SET clearinghouse_on=? WHERE id=?", (d, rid))
        audit(c, u["id"], "clearinghouse_marked", ip(request), result=rid, on=d)
    return go("/admin", "Marked as reported to the Clearinghouse.")


@router.get("/admin/billing", response_class=HTMLResponse)
def admin_billing(request: Request, month: str = ""):
    u, s, r = need(request, "admin")
    if r:
        return r
    if not re.fullmatch(r"\d{4}-\d{2}", month or ""):
        month = date.today().strftime("%Y-%m")
    with db.ro() as c:
        rows = c.execute("""SELECT a.id, a.name, a.plan, a.kind, a.active,
               (SELECT COUNT(*) FROM results r WHERE r.account_id=a.id AND r.voided=0
                AND substr(r.verified_on,1,7)=?) AS n
               FROM accounts a ORDER BY a.name COLLATE NOCASE""", (month,)).fetchall()
    lines = [dict(row=x, b=bill(x["plan"], x["n"])) for x in rows if x["active"] or x["n"]]
    total = sum(l["b"]["total"] or 0 for l in lines)
    return page(request, "admin/billing.html", u, s, lines=lines, month=month, total=total)


@router.get("/admin/audit", response_class=HTMLResponse)
def admin_audit(request: Request, action: str = ""):
    u, s, r = need(request, "admin")
    if r:
        return r
    with db.ro() as c:
        sql = "SELECT a.*, u.name AS who FROM audit a LEFT JOIN users u ON u.id=a.user_id"
        args = ()
        if action:
            sql += " WHERE a.action=?"
            args = (action,)
        rows = c.execute(sql + " ORDER BY a.id DESC LIMIT 500", args).fetchall()
        actions = [x[0] for x in c.execute("SELECT DISTINCT action FROM audit ORDER BY action")]
    return page(request, "admin/audit.html", u, s, rows=rows, actions=actions, action=action)


@router.get("/admin/staff", response_class=HTMLResponse)
def admin_staff(request: Request):
    u, s, r = need(request, "admin")
    if r:
        return r
    with db.ro() as c:
        people = c.execute("SELECT * FROM users WHERE role='admin' ORDER BY active DESC, name").fetchall()
    return page(request, "admin/staff.html", u, s, people=people)


@router.post("/admin/staff")
def admin_staff_add(request: Request, csrf: str = Form(""), name: str = Form(""), email: str = Form("")):
    u, s, r = need(request, "admin")
    if r:
        return r
    if bad_csrf(request, s, csrf):
        return go("/admin/staff", "Please try that again.", "err")
    email = email.strip()
    if not name.strip() or not auth.valid_email(email):
        return go("/admin/staff", "Please enter a name and a valid email.", "err")
    tok, h, exp = auth.new_link_token()
    with db.tx() as c:
        if c.execute("SELECT 1 FROM users WHERE email=?", (email,)).fetchone():
            return go("/admin/staff", "Someone already uses that email in the portal.", "err")
        cur = c.execute("""INSERT INTO users(account_id, role, name, email, setup_hash, setup_expires, notify, created_at)
                           VALUES(NULL, 'admin', ?, ?, ?, ?, 0, ?)""", (name.strip(), email, h, exp, utcnow()))
        audit(c, u["id"], "staff_added", ip(request), user=cur.lastrowid)
    link = f"{PUBLIC_URL}{BASE}/setup/{tok}"
    emailed = send_link_email(email, name.strip(), link, reset=False)
    return link_message(request, u, s, {"name": name.strip(), "email": email}, link, emailed, "/admin/staff")


@router.get("/admin/settings", response_class=HTMLResponse)
def admin_settings(request: Request):
    u, s, r = need(request, "admin")
    if r:
        return r
    cfg = mailer.config()
    return page(request, "admin/settings.html", u, s, cfg=cfg, has_pass=bool(cfg["smtp_pass"]))


@router.post("/admin/settings")
def admin_settings_save(request: Request, csrf: str = Form(""), smtp_host: str = Form(""), smtp_port: str = Form(""),
                        smtp_user: str = Form(""), smtp_pass: str = Form(""), staff_emails: str = Form(""),
                        lead_emails: str = Form(""), test: str = Form("")):
    u, s, r = need(request, "admin")
    if r:
        return r
    if bad_csrf(request, s, csrf):
        return go("/admin/settings", "Please try that again.", "err")
    with db.tx() as c:
        db.set_setting(c, "smtp_host", smtp_host.strip() or mailer.DEFAULTS["smtp_host"])
        db.set_setting(c, "smtp_port", smtp_port.strip() if smtp_port.strip().isdigit() else "465")
        db.set_setting(c, "smtp_user", smtp_user.strip())
        db.set_setting(c, "staff_emails", staff_emails.strip())
        db.set_setting(c, "lead_emails", lead_emails.strip())
        if smtp_pass:
            db.set_setting(c, "smtp_pass", smtp_pass)
        audit(c, u["id"], "email_settings_saved", ip(request))
    if test:
        err = mailer.send_now([u["email"]], "Assured MRO portal: test email",
                              "This is a test from your results portal. Email is working.")
        return go("/admin/settings", err, "err") if err else go("/admin/settings", f"Test email sent to {u['email']}.")
    return go("/admin/settings", "Saved.")


# ---------------- service agreement ----------------
@router.get("/agreement", response_class=HTMLResponse)
def agreement_page(request: Request):
    u, s, r = need(request)
    if r:
        return r
    if u["role"] == "admin":
        return page(request, "agreement_view.html", u, s, a=None, text=AGREEMENT_HTML, version=AGREEMENT_VERSION,
                    sha=AGREEMENT_SHA, preview=True)
    with db.ro() as c:
        a = latest_agreement(c, u["account_id"])
        acct = c.execute("SELECT * FROM accounts WHERE id=?", (u["account_id"],)).fetchone()
    if a:
        return go(f"/agreement/{a['id']}")
    v = {"company_name": acct["name"], "company_type": COMPANY_TYPES[1] if acct["kind"] == "tpa" else COMPANY_TYPES[0],
         "signer_name": u["name"], "signer_email": u["email"],
         "plan": acct["plan"] if acct["plan"] in SIGNABLE_PLANS else "ess"}
    return page(request, "agreement_sign.html", u, s, v=v, text=AGREEMENT_HTML, COMPANY_TYPES=COMPANY_TYPES,
                SIGNABLE_PLANS=SIGNABLE_PLANS)


@router.post("/agreement")
async def agreement_sign(request: Request):
    u, s, r = need(request)
    if r:
        return r
    if u["role"] != "client":
        return go("/admin")
    form = await request.form()
    if bad_csrf(request, s, form.get("csrf")):
        return go("/agreement", "Please try that again.", "err")
    v = {k: (form.get(k) or "").strip() for k in ("company_name", "company_type", "company_address", "signer_name",
                                                   "signer_title", "signer_email", "signer_phone", "plan", "signature")}
    err = None
    if not v["company_name"] or not v["company_address"]:
        err = "Please enter your company's legal name and address."
    elif v["company_type"] not in COMPANY_TYPES:
        err = "Please pick what kind of company you are."
    elif not v["signer_name"] or not v["signer_title"] or not auth.valid_email(v["signer_email"]):
        err = "Please enter your name, title and email."
    elif v["plan"] not in SIGNABLE_PLANS:
        err = "Please pick a plan."
    elif not form.get("agree") or not form.get("esign"):
        err = "Please check both boxes to sign."
    elif " ".join(v["signature"].lower().split()) != " ".join(v["signer_name"].lower().split()):
        err = "To sign, type your full name exactly as you entered it above."
    if err:
        return page(request, "agreement_sign.html", u, s, v=v, text=AGREEMENT_HTML, COMPANY_TYPES=COMPANY_TYPES,
                    SIGNABLE_PLANS=SIGNABLE_PLANS, error=err, status_code=400)
    with db.tx() as c:
        if latest_agreement(c, u["account_id"]):
            return go("/results")
        cur = c.execute("""INSERT INTO agreements(account_id, method, version, text_sha256, user_id, company_name,
                 company_type, company_address, signer_name, signer_title, signer_email, signer_phone, plan, signature,
                 signed_at, ip, user_agent) VALUES(?, 'portal', ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                        (u["account_id"], AGREEMENT_VERSION, AGREEMENT_SHA, u["id"], v["company_name"],
                         v["company_type"], v["company_address"], v["signer_name"], v["signer_title"],
                         v["signer_email"], v["signer_phone"] or None, v["plan"], v["signature"], utcnow(),
                         ip(request), (request.headers.get("user-agent") or "")[:300]))
        aid = cur.lastrowid
        c.execute("UPDATE accounts SET plan=? WHERE id=?", (v["plan"], u["account_id"]))
        audit(c, u["id"], "agreement_signed", ip(request), agreement=aid, account=u["account_id"],
              version=AGREEMENT_VERSION, sha256=AGREEMENT_SHA)
    when = local(utcnow())
    summary = (f"Signed by: {v['signer_name']}, {v['signer_title']}\nCompany: {v['company_name']} ({v['company_type']})\n"
               f"Address: {v['company_address']}\nPlan: {PLANS[v['plan']]['name']}\nSigned: {when} (Eastern)\n"
               f"Agreement version {AGREEMENT_VERSION}, fingerprint {AGREEMENT_SHA[:16]}\n")
    mailer.send_later([v["signer_email"]], "Your signed Assured MRO service agreement",
                      f"Thank you for signing. Your copy of the agreement is below and in the portal at "
                      f"{PUBLIC_URL}{BASE}/agreement/{aid}\n\n{summary}\n"
                      f"MEDICAL REVIEW OFFICER SERVICES AGREEMENT\n\n{AGREEMENT_MD}\n\nAssured MRO\ninfo@assuredmro.com",
                      what="agreement_copy")
    cfg = mailer.config()
    mailer.send_later(mailer.staff(cfg), f"Agreement signed: {v['company_name']}",
                      f"{summary}\nView it: {PUBLIC_URL}{BASE}/agreement/{aid}", what="agreement_staff_notice")
    return go("/results", "Thank you. The agreement is signed and a copy is on its way to your email.")


@router.get("/agreement/{aid}", response_class=HTMLResponse)
def agreement_view(request: Request, aid: int):
    u, s, r = need(request)
    if r:
        return r
    with db.tx() as c:
        a = c.execute("SELECT a.*, x.name AS account_name FROM agreements a JOIN accounts x ON x.id=a.account_id "
                      "WHERE a.id=?", (aid,)).fetchone()
        if not a or (u["role"] != "admin" and a["account_id"] != u["account_id"]):
            return page(request, "message.html", u, s, title="Agreement not found",
                        body="We couldn't find that agreement on your account.", status_code=404)
        audit(c, u["id"], "agreement_viewed", ip(request), agreement=aid)
    return page(request, "agreement_view.html", u, s, a=a, text=AGREEMENT_HTML if a["method"] == "portal" else None,
                version=a["version"], sha=a["text_sha256"], preview=False)


@router.post("/admin/accounts/{acct}/agreement-outside")
def agreement_outside(request: Request, acct: int, csrf: str = Form(""), signer_name: str = Form(""),
                      signer_title: str = Form(""), signed_on: str = Form(""), note: str = Form("")):
    u, s, r = need(request, "admin")
    if r:
        return r
    if bad_csrf(request, s, csrf):
        return go(f"/admin/accounts/{acct}", "Please try that again.", "err")
    if not signer_name.strip() or not iso_date(signed_on):
        return go(f"/admin/accounts/{acct}", "Enter who signed and the date they signed.", "err")
    with db.tx() as c:
        a = c.execute("SELECT * FROM accounts WHERE id=?", (acct,)).fetchone()
        if not a:
            return go("/admin/accounts", "Account not found.", "err")
        cur = c.execute("""INSERT INTO agreements(account_id, method, version, user_id, company_name, signer_name,
                 signer_title, plan, note, signed_at, ip) VALUES(?, 'outside', ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                        (acct, "signed outside the portal", u["id"], a["name"], signer_name.strip(),
                         signer_title.strip() or None, a["plan"], note.strip() or None,
                         iso_date(signed_on) + "T12:00:00+00:00", ip(request)))
        audit(c, u["id"], "agreement_marked_outside", ip(request), agreement=cur.lastrowid, account=acct)
    return go(f"/admin/accounts/{acct}", "Recorded as signed. This client can now see results.")


app.include_router(router)
