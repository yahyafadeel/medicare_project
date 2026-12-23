import os
import sqlite3
from flask import Flask, request, session, redirect, url_for, render_template_string

app = Flask(__name__)
# [ثغرة 1] Secret Key
app.secret_key = "dev-secret-123"
app.config["SESSION_COOKIE_HTTPONLY"] = False

DB_PATH = os.path.join(os.path.dirname(__file__), "medicare.db")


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
            password TEXT NOT NULL,
            role TEXT NOT NULL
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
    # [ثغرة 2] Plaintext
    if cur.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        cur.executemany(
            "INSERT INTO users (username, full_name, password, role) VALUES (?, ?, ?, ?)",
            [
                ("admin", "Hospital Admin", "Admin123!", "admin"),
                ("dr_ahmed", "Dr. Ahmed", "Doc123!", "doctor"),
                ("sara", "Sara Ali", "Sara123!", "patient"),
                ("omar", "Omar Hassan", "Omar123!", "patient"),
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


STYLE = """
<style>
  body { font-family: Arial, sans-serif; max-width: 850px; margin: 28px auto; padding: 0 16px; color: #1e293b; }
  nav a { margin-right: 12px; color: #0f766e; font-weight: bold; text-decoration: none; }
  input, select { display: block; width: 100%; padding: 8px; margin: 6px 0 12px; box-sizing: border-box; }
  button { background: #0f766e; color: white; border: 0; padding: 9px 16px; cursor: pointer; }
  table { width: 100%; border-collapse: collapse; margin-top: 12px; }
  th, td { border: 1px solid #cbd5e1; padding: 8px; text-align: left; }
  .err { color: #b91c1c; font-weight: bold; }
</style>
"""


def nav():
    if "user_id" in session:
        return (
            f"<nav><b>{session['full_name']} ({session['role']})</b> | "
            f"<a href='/dashboard'>Dashboard</a>"
            f"<a href='/book'>Book</a>"
            f"<a href='/admin'>Admin</a>"
            f"<a href='/logout'>Logout</a></nav><hr>"
        )
    return "<nav><a href='/login'>Login</a><a href='/register'>Register</a></nav><hr>"


@app.route("/")
def home():
    return f"{STYLE}{nav()}<h2>MediCare Portal (VULNERABLE v1)</h2><p>Local Lab Only (127.0.0.1:5001)</p>"


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        u = request.form.get("username", "")
        n = request.form.get("full_name", "")
        p = request.form.get("password", "")
        role = request.form.get("role", "patient")
        conn = get_db()
        try:
            conn.execute(
                f"INSERT INTO users (username, full_name, password, role) VALUES ('{u}', '{n}', '{p}', '{role}')"
            )
            conn.commit()
            return redirect(url_for("login"))
        except Exception as e:
            return f"{STYLE}{nav()}<p class='err'>SQL Error: {e}</p>"
        finally:
            conn.close()
    return f"""{STYLE}{nav()}<h3>Register</h3>
    <form method="POST">
      Username <input name="username" required>
      Full Name <input name="full_name" required>
      Password <input name="password" type="password" required>
      <input type="hidden" name="role" value="patient">
      <button type="submit">Create Account</button>
    </form>"""


@app.route("/login", methods=["GET", "POST"])
def login():
    error = ""
    if request.method == "POST":
        u = request.form.get("username", "")
        p = request.form.get("password", "")
        # [ثغرة 3] SQL Injection
        query = f"SELECT * FROM users WHERE username = '{u}' AND password = '{p}'"
        conn = get_db()
        try:
            user = conn.execute(query).fetchone()
        except Exception as e:
            return f"{STYLE}{nav()}<p class='err'>SQL Error: {e}</p>"
        finally:
            conn.close()
        if user:
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["full_name"] = user["full_name"]
            session["role"] = user["role"]
            return redirect(url_for("dashboard"))
        error = "Invalid username or password!"
    return f"""{STYLE}{nav()}<h3>Login (v1)</h3><p class="err">{error}</p>
    <form method="POST">
      Username <input name="username" required>
      Password <input name="password" type="password" required>
      <button type="submit">Login</button>
    </form>"""


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("home"))


@app.route("/dashboard")
def dashboard():
    if "user_id" not in session:
        return redirect(url_for("login"))
    q = request.args.get("q", "")
    conn = get_db()
    if session["role"] == "admin":
        sql = f"""SELECT a.id, p.full_name AS pname, d.full_name AS dname, a.department, a.appt_date, a.notes
                  FROM appointments a JOIN users p ON a.patient_id=p.id JOIN users d ON a.doctor_id=d.id
                  WHERE a.department LIKE '%{q}%' OR a.notes LIKE '%{q}%'"""
    elif session["role"] == "doctor":
        sql = f"""SELECT a.id, p.full_name AS pname, d.full_name AS dname, a.department, a.appt_date, a.notes
                  FROM appointments a JOIN users p ON a.patient_id=p.id JOIN users d ON a.doctor_id=d.id
                  WHERE a.doctor_id={session['user_id']} AND (a.department LIKE '%{q}%' OR a.notes LIKE '%{q}%')"""
    else:
        sql = f"""SELECT a.id, p.full_name AS pname, d.full_name AS dname, a.department, a.appt_date, a.notes
                  FROM appointments a JOIN users p ON a.patient_id=p.id JOIN users d ON a.doctor_id=d.id
                  WHERE a.patient_id={session['user_id']} AND (a.department LIKE '%{q}%' OR a.notes LIKE '%{q}%')"""
    rows = conn.execute(sql).fetchall()
    conn.close()
    tr = "".join(
        f"<tr><td>{r['id']}</td><td>{r['pname']}</td><td>{r['dname']}</td>"
        f"<td>{r['department']}</td><td>{r['appt_date']}</td><td>{r['notes']}</td>"
        f"<td><a href='/appointment/{r['id']}'>View</a></td></tr>"
        for r in rows
    )
    # [ثغرة 4] Reflected XSS
    banner = f"<p>Results for: <b>{q}</b></p>" if q else ""
    return f"""{STYLE}{nav()}<h3>Appointments Dashboard</h3>
    <form method="GET"><input name="q" placeholder="Search department or notes"><button>Search</button></form>
    {banner}
    <table><tr><th>ID</th><th>Patient</th><th>Doctor</th><th>Department</th><th>Date</th><th>Notes</th><th>Open</th></tr>{tr}</table>"""


@app.route("/book", methods=["GET", "POST"])
def book():
    if "user_id" not in session:
        return redirect(url_for("login"))
    conn = get_db()
    if request.method == "POST":
        did = request.form.get("doctor_id", "2")
        dept = request.form.get("department", "")
        dt = request.form.get("appt_date", "")
        notes = request.form.get("notes", "")
        conn.execute(
            f"INSERT INTO appointments (patient_id, doctor_id, department, appt_date, notes) "
            f"VALUES ({session['user_id']}, {did}, '{dept}', '{dt}', '{notes}')"
        )
        conn.commit()
        conn.close()
        return redirect(url_for("dashboard"))
    docs = conn.execute("SELECT id, full_name FROM users WHERE role='doctor'").fetchall()
    conn.close()
    opts = "".join(f"<option value='{d['id']}'>{d['full_name']}</option>" for d in docs)
    return f"""{STYLE}{nav()}<h3>Book Appointment</h3>
    <form method="POST">
      Doctor <select name="doctor_id">{opts}</select>
      Department <input name="department" required>
      Date <input name="appt_date" type="date" required>
      Notes <input name="notes" required>
      <button type="submit">Book</button>
    </form>"""


@app.route("/appointment/<int:appt_id>")
def view_appointment(appt_id):
    if "user_id" not in session:
        return redirect(url_for("login"))
    # [ثغرة 5] IDOR:
    conn = get_db()
    a = conn.execute(
        f"""SELECT a.id, p.full_name AS pname, d.full_name AS dname, a.department, a.appt_date, a.notes
            FROM appointments a JOIN users p ON a.patient_id=p.id JOIN users d ON a.doctor_id=d.id
            WHERE a.id = {appt_id}"""
    ).fetchone()
    conn.close()
    if not a:
        return f"{STYLE}{nav()}<p>Not found</p>", 404
    return f"""{STYLE}{nav()}<h3>Appointment #{a['id']}</h3>
    <p><b>Patient:</b> {a['pname']}</p><p><b>Doctor:</b> {a['dname']}</p>
    <p><b>Department:</b> {a['department']}</p><p><b>Date:</b> {a['appt_date']}</p>
    <p><b>Notes:</b> {a['notes']}</p>"""


@app.route("/admin")
def admin_panel():
    if "user_id" not in session:
        return redirect(url_for("login"))
    # [ثغرة 6] Broken Access Control
    conn = get_db()
    users = conn.execute("SELECT id, username, full_name, role, password FROM users").fetchall()
    conn.close()
    tr = "".join(
        f"<tr><td>{u['id']}</td><td>{u['username']}</td><td>{u['full_name']}</td><td>{u['role']}</td><td>{u['password']}</td></tr>"
        for u in users
    )
    return f"""{STYLE}{nav()}<h3>Admin Panel (All Users & Plaintext Passwords!)</h3>
    <table><tr><th>ID</th><th>Username</th><th>Full Name</th><th>Role</th><th>Password</th></tr>{tr}</table>"""


init_db()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5001, debug=True, use_reloader=False)
