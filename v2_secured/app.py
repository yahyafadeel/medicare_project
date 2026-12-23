import logging
import os
import secrets
import sqlite3
import time
from datetime import timedelta
from functools import wraps

from flask import Flask, abort, redirect, render_template_string, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)

# [إصلاح 1] Secret Key
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(minutes=30)

BASE_DIR = os.path.dirname(__file__)
DB_PATH = os.path.join(BASE_DIR, "medicare_secured.db")
LOG_PATH = os.path.join(BASE_DIR, "security_audit.log")

logging.basicConfig(
    filename=LOG_PATH,
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
)

# [إصلاح 2] Account Lockout ضد Brute Force 
FAILED_LOGINS = {}


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            full_name TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK (role IN ('patient', 'doctor', 'admin'))
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS appointments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            patient_id INTEGER NOT NULL,
            doctor_id INTEGER NOT NULL,
            department TEXT NOT NULL,
            appt_date TEXT NOT NULL,
            notes TEXT NOT NULL
        )
    """)
    # [إصلاح 3] تخزين  بـ Salted Hash بدل Plaintext
    if cur.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        cur.executemany(
            "INSERT INTO users (username, full_name, password_hash, role) VALUES (?, ?, ?, ?)",
            [
                ("admin", "Hospital Admin", generate_password_hash("Admin123!"), "admin"),
                ("dr_ahmed", "Dr. Ahmed", generate_password_hash("Doc123!"), "doctor"),
                ("sara", "Sara Ali", generate_password_hash("Sara123!"), "patient"),
                ("omar", "Omar Hassan", generate_password_hash("Omar123!"), "patient"),
            ],
        )
        cur.executemany(
            "INSERT INTO appointments (patient_id, doctor_id, department, appt_date, notes) VALUES (?, ?, ?, ?, ?)",
            [
                (3, 2, "Cardiology", "2026-12-28", "Routine ECG follow-up"),
                (4, 2, "Internal Medicine", "2026-12-29", "Private medical lab review"),
            ],
        )
    conn.commit()
    conn.close()


# [إصلاح 4] HTTP Security Headers ضد XSS
@app.after_request
def add_security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self';"
    resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return resp


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


def check_csrf():
    if not secrets.compare_digest(request.form.get("csrf", ""), session.get("csrf", "")):
        abort(403, "Invalid CSRF token")


def role_required(*roles):
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            if "user_id" not in session:
                return redirect(url_for("login"))
            if session.get("role") not in roles:
                logging.warning("ACCESS_DENIED user=%s path=%s", session.get("username"), request.path)
                abort(403, "Forbidden: insufficient role.")
            return fn(*args, **kwargs)
        return wrapper
    return decorator


TPL = """
<!DOCTYPE html><html><head><meta charset="utf-8"><title>MediCare (SECURED v2)</title>
<style>
  body { font-family: Arial, sans-serif; max-width: 850px; margin: 28px auto; padding: 0 16px; color: #0f172a; }
  nav a { margin-right: 12px; color: #0f766e; font-weight: bold; text-decoration: none; }
  input, select { display: block; width: 100%; padding: 8px; margin: 6px 0 12px; box-sizing: border-box; }
  button { background: #0f766e; color: white; border: 0; padding: 9px 16px; cursor: pointer; }
  table { width: 100%; border-collapse: collapse; margin-top: 12px; }
  th, td { border: 1px solid #cbd5e1; padding: 8px; text-align: left; }
  .err { color: #b91c1c; font-weight: bold; }
  .badge { background: #0d9488; color: white; padding: 2px 8px; border-radius: 99px; font-size: 12px; }
</style></head><body>
<nav>
  <span class="badge">SECURED v2</span>
  {% if session.get('user_id') %}
    <b>{{ session['full_name'] }} ({{ session['role'] }})</b> |
    <a href="/dashboard">Dashboard</a><a href="/book">Book</a>
    {% if session['role'] == 'admin' %}<a href="/admin">Admin</a>{% endif %}
    <a href="/logout">Logout</a>
  {% else %}
    <a href="/login">Login</a><a href="/register">Register</a>
  {% endif %}
</nav><hr>
{% if view == 'home' %}
  <h2>MediCare Portal (SECURED v2)</h2><p>Hardened build running on 127.0.0.1:5002</p>
{% elif view == 'login' %}
  <h3>Login (v2)</h3>{% if err %}<p class="err">{{ err }}</p>{% endif %}
  <form method="POST"><input type="hidden" name="csrf" value="{{ token }}">
    Username <input name="username" required> Password <input name="password" type="password" required>
    <button>Login</button></form>
{% elif view == 'register' %}
  <h3>Register (v2)</h3>{% if err %}<p class="err">{{ err }}</p>{% endif %}
  <form method="POST"><input type="hidden" name="csrf" value="{{ token }}">
    Username <input name="username" required> Full Name <input name="full_name" required>
    Password (min 8 chars) <input name="password" type="password" required minlength="8">
    <button>Create Account</button></form>
{% elif view == 'dashboard' %}
  <h3>Appointments Dashboard</h3>
  <form method="GET"><input name="q" value="{{ q }}" placeholder="Search (parameterized & XSS-safe)"><button>Search</button></form>
  {% if q %}<p>Results for: <b>{{ q }}</b></p>{% endif %}
  <table><tr><th>ID</th><th>Patient</th><th>Doctor</th><th>Department</th><th>Date</th><th>Notes</th><th>Open</th></tr>
  {% for r in rows %}
    <tr><td>{{ r['id'] }}</td><td>{{ r['pname'] }}</td><td>{{ r['dname'] }}</td>
    <td>{{ r['department'] }}</td><td>{{ r['appt_date'] }}</td><td>{{ r['notes'] }}</td>
    <td><a href="/appointment/{{ r['id'] }}">View</a></td></tr>
  {% endfor %}</table>
{% elif view == 'book' %}
  <h3>Book Appointment</h3>
  <form method="POST"><input type="hidden" name="csrf" value="{{ token }}">
    Doctor <select name="doctor_id">{% for d in docs %}<option value="{{ d['id'] }}">{{ d['full_name'] }}</option>{% endfor %}</select>
    Department <input name="department" required> Date <input name="appt_date" type="date" required>
    Notes <input name="notes" required><button>Book</button></form>
{% elif view == 'detail' %}
  <h3>Appointment #{{ a['id'] }}</h3>
  <p><b>Patient:</b> {{ a['pname'] }}</p><p><b>Doctor:</b> {{ a['dname'] }}</p>
  <p><b>Department:</b> {{ a['department'] }}</p><p><b>Date:</b> {{ a['appt_date'] }}</p>
  <p><b>Notes:</b> {{ a['notes'] }}</p>
{% elif view == 'admin' %}
  <h3>Admin Panel (Admin Only — Hashed Passwords)</h3>
  <table><tr><th>ID</th><th>Username</th><th>Full Name</th><th>Role</th><th>Password</th></tr>
  {% for u in users %}
    <tr><td>{{ u['id'] }}</td><td>{{ u['username'] }}</td><td>{{ u['full_name'] }}</td><td>{{ u['role'] }}</td><td>Hashed (PBKDF2/scrypt)</td></tr>
  {% endfor %}</table>
{% endif %}
</body></html>
"""


@app.route("/")
def home():
    return render_template_string(TPL, view="home")


@app.route("/register", methods=["GET", "POST"])
def register():
    err = ""
    if request.method == "POST":
        check_csrf()
        u = request.form.get("username", "").strip()
        n = request.form.get("full_name", "").strip()
        p = request.form.get("password", "")
        if len(p) < 8:
            err = "Password must be at least 8 characters."
        else:
            conn = get_db()
            try:
                conn.execute(
                    "INSERT INTO users (username, full_name, password_hash, role) VALUES (?, ?, ?, ?)",
                    (u, n, generate_password_hash(p), "patient"),
                )
                conn.commit()
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                err = "Username already exists."
            finally:
                conn.close()
    return render_template_string(TPL, view="register", err=err, token=csrf_token())


@app.route("/login", methods=["GET", "POST"])
def login():
    err = ""
    if request.method == "POST":
        check_csrf()
        u = request.form.get("username", "").strip()
        p = request.form.get("password", "")
        now = time.time()
        fails, until = FAILED_LOGINS.get(u, [0, 0])
        if now < until:
            err = f"Account locked. Try again in {int(until - now)}s."
        else:
            # [إصلاح 5] Parameterized Query
            conn = get_db()
            user = conn.execute("SELECT * FROM users WHERE username = ?", (u,)).fetchone()
            conn.close()
            if user and check_password_hash(user["password_hash"], p):
                FAILED_LOGINS.pop(u, None)
                session.clear()
                session.permanent = True
                session["user_id"] = user["id"]
                session["username"] = user["username"]
                session["full_name"] = user["full_name"]
                session["role"] = user["role"]
                csrf_token()
                logging.info("LOGIN_OK user=%s role=%s", user["username"], user["role"])
                return redirect(url_for("dashboard"))
            fails += 1
            FAILED_LOGINS[u] = [fails, now + 60 if fails >= 5 else 0]
            logging.warning("LOGIN_FAIL user=%s count=%d", u, fails)
            err = "Account locked for 60s." if fails >= 5 else "Invalid username or password."
    return render_template_string(TPL, view="login", err=err, token=csrf_token())


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("home"))


@app.route("/dashboard")
def dashboard():
    if "user_id" not in session:
        return redirect(url_for("login"))
    q = request.args.get("q", "").strip()
    like_q = f"%{q}%"
    conn = get_db()
    if session["role"] == "admin":
        rows = conn.execute(
            """SELECT a.id, p.full_name AS pname, d.full_name AS dname, a.department, a.appt_date, a.notes
               FROM appointments a JOIN users p ON a.patient_id=p.id JOIN users d ON a.doctor_id=d.id
               WHERE a.department LIKE ? OR a.notes LIKE ?""",
            (like_q, like_q),
        ).fetchall()
    elif session["role"] == "doctor":
        rows = conn.execute(
            """SELECT a.id, p.full_name AS pname, d.full_name AS dname, a.department, a.appt_date, a.notes
               FROM appointments a JOIN users p ON a.patient_id=p.id JOIN users d ON a.doctor_id=d.id
               WHERE a.doctor_id=? AND (a.department LIKE ? OR a.notes LIKE ?)""",
            (session["user_id"], like_q, like_q),
        ).fetchall()
    else:
        rows = conn.execute(
            """SELECT a.id, p.full_name AS pname, d.full_name AS dname, a.department, a.appt_date, a.notes
               FROM appointments a JOIN users p ON a.patient_id=p.id JOIN users d ON a.doctor_id=d.id
               WHERE a.patient_id=? AND (a.department LIKE ? OR a.notes LIKE ?)""",
            (session["user_id"], like_q, like_q),
        ).fetchall()
    conn.close()
    # [إصلاح 6] Jinja2 auto-escaping 
    return render_template_string(TPL, view="dashboard", rows=rows, q=q)


@app.route("/book", methods=["GET", "POST"])
def book():
    if "user_id" not in session:
        return redirect(url_for("login"))
    conn = get_db()
    if request.method == "POST":
        check_csrf()
        conn.execute(
            "INSERT INTO appointments (patient_id, doctor_id, department, appt_date, notes) VALUES (?, ?, ?, ?, ?)",
            (session["user_id"], request.form.get("doctor_id", type=int),
             request.form.get("department", "").strip(), request.form.get("appt_date", "").strip(),
             request.form.get("notes", "").strip()),
        )
        conn.commit()
        conn.close()
        return redirect(url_for("dashboard"))
    docs = conn.execute("SELECT id, full_name FROM users WHERE role='doctor'").fetchall()
    conn.close()
    return render_template_string(TPL, view="book", docs=docs, token=csrf_token())


@app.route("/appointment/<int:appt_id>")
def view_appointment(appt_id):
    if "user_id" not in session:
        return redirect(url_for("login"))
    conn = get_db()
    a = conn.execute(
        """SELECT a.id, a.patient_id, a.doctor_id, p.full_name AS pname, d.full_name AS dname,
                  a.department, a.appt_date, a.notes
           FROM appointments a JOIN users p ON a.patient_id=p.id JOIN users d ON a.doctor_id=d.id
           WHERE a.id = ?""",
        (appt_id,),
    ).fetchone()
    conn.close()
    if not a:
        abort(404)
    # [إصلاح 7] Ownership Check 
    if session["role"] == "patient" and a["patient_id"] != session["user_id"]:
        logging.warning("IDOR_BLOCKED user=%s appt=%d", session["username"], appt_id)
        abort(403, "Forbidden: you can only view your own appointments.")
    if session["role"] == "doctor" and a["doctor_id"] != session["user_id"]:
        abort(403, "Forbidden: appointment not assigned to you.")
    return render_template_string(TPL, view="detail", a=a)


@app.route("/admin")
@role_required("admin")
def admin_panel():
    conn = get_db()
    users = conn.execute("SELECT id, username, full_name, role FROM users").fetchall()
    conn.close()
    return render_template_string(TPL, view="admin", users=users)


init_db()

if __name__ == "__main__":
    # [إصلاح 8] إغلاق debug=False
    app.run(host="127.0.0.1", port=5002, debug=False)