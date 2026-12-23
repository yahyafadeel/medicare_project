# 🏥 MediCare Hospital — Secure Patient Appointments Portal

[Python](https://www.google.com/search?q=https%3A%2F%2Fwww.python.org%2F)
[Flask](https://www.google.com/search?q=https%3A%2F%2Fflask.palletsprojects.com%2F)
[SQLite](https://www.google.com/search?q=https%3A%2F%2Fwww.sqlite.org%2F)
[](https://www.zaproxy.org/)
[](https://sqlmap.org/)
[]()

An educational **Secure Web Application** project built for the **Cybersecurity Basics** course (**Option 2 — Secure Web Application**). It demonstrates a side-by-side security engineering workflow on a hospital patient appointments portal:

1. **`v1_vulnerable/`** (`http://127.0.0.1:5001`) — Intentionally vulnerable baseline app.
2. **Offensive Security Testing** — Manual exploits (IDOR, Broken Access Control, Reflected XSS, SQL error leak) + automated scanning with **sqlmap** and **OWASP ZAP 2.17.1**.
3. **`v2_secured/`** (`http://127.0.0.1:5002`) — Hardened version implementing defense-in-depth mitigations, re-tested against every attack and re-scanned with **sqlmap** and **OWASP ZAP 2.17.1**.

> ⚠️ **Educational Disclaimer:** `v1_vulnerable` contains intentional security flaws for authorized local testing and academic demonstration **only**. Never deploy `v1_vulnerable` on a public server or run security scanners against targets you do not own or have explicit permission to test.

---

## 📋 Table of Contents

- [Project Scope & Roles](#-project-scope--roles)
- [Repository Structure](#-repository-structure)
- [Quick Start (Run Locally)](#-quick-start-run-locally)
- [Demo Accounts](#-demo-accounts)
- [Vulnerabilities vs. Mitigations (v1 → v2)](#-vulnerabilities-vs-mitigations-v1--v2)
- [Security Testing Results](#-security-testing-results)
  - [1. OWASP ZAP 2.17.1 Scan Comparison](#1-owasp-zap-2171-scan-comparison)
  - [2. sqlmap Verification](#2-sqlmap-verification)
  - [3. Manual Penetration Testing Summary](#3-manual-penetration-testing-summary)
- [Documentation & Demo Video](#-documentation--demo-video)
- [Team Members](#-team-members)
- [License](#-license)

---

## 🎯 Project Scope & Roles

MediCare Portal manages hospital appointments and medical notes across three distinct user roles:

| Role | Access Level | Core Responsibilities |
| :--- | :--- | :--- |
| **Patient** | Restricted to own records | Register, log in, book appointments, search and view **only their own** appointments and notes. |
| **Doctor** | Clinical access | View assigned/relevant patient appointment schedules and notes. |
| **Admin** | Privileged management | Access `/admin` panel to manage users and system oversight. |

---

## 📁 Repository Structure

```text
medicare_project/
├── v1_vulnerable/
│   └── app.py                # Vulnerable baseline Flask app (port 5001)
├── v2_secured/
│   └── app.py                # Hardened Flask app (port 5002)
├── zap_before.html           # Real OWASP ZAP 2.17.1 scan report (v1)
├── zap_after.html            # Real OWASP ZAP 2.17.1 scan report (v2)
└── README.md                 # Project overview & security verification report
```

*(Note: `sqlmap/` and local SQLite `.db` files/logs are excluded from version control via `.gitignore`.)*

---

## 🚀 Quick Start (Run Locally)

### 1. Prerequisites

- Python **3.10+** (verified on Python **3.13.5**)
- `pip`

### 2. Install Dependencies

```bash
pip install flask werkzeug itsdangerous
```

### 3. Run the Vulnerable Version (`v1` — Port `5001`)

```bash
python v1_vulnerable/app.py
```

Open in your browser: `http://127.0.0.1:5001`

### 4. Run the Secured Version (`v2` — Port `5002`)

Open a second terminal window:

```bash
python v2_secured/app.py
```

Open in your browser: `http://127.0.0.1:5002`

---

## 🔑 Demo Accounts

Use these pre-seeded test accounts to explore role behavior and test access control:

| Username | Password | Full Name | Role |
| :--- | :--- | :--- | :--- |
| `admin` | `Admin123!` | Hospital Admin | `admin` |
| `dr_ahmed` | `Doc123!` | Dr. Ahmed | `doctor` |
| `sara` | `Sara123!` | Sara Ali | `patient` |
| `omar` | `Omar123!` | Omar Hassan | `patient` |

Sample seeded appointments:
- **Appointment `#1`**: Sara Ali — Cardiology (`2026-12-28`, `Routine ECG follow-up`)
- **Appointment `#2`**: Omar Hassan — Internal Medicine (`2026-12-29`, `Private medical lab review`)

---

## 🛡️ Vulnerabilities vs. Mitigations (`v1` → `v2`)

| Vulnerability / Weakness | `v1_vulnerable` (`:5001`) | `v2_secured` (`:5002`) |
| :--- | :--- | :--- |
| **SQL Injection (CWE-89)** | Raw string-formatted SQL queries | Parameterized SQL queries (`?` placeholders) |
| **Cross-Site Scripting (Reflected XSS)** | Unescaped search input rendered in HTML | Jinja2 auto-escaping enabled + CSP header |
| **IDOR (Insecure Direct Object Reference)** | Any logged-in user can view `/appointment/2` | Server-side ownership check (returns `403 Forbidden`) |
| **Broken Access Control (Admin Panel)** | Patient `sara` can access `/admin` | Enforced `@role_required("admin")` decorator |
| **Plaintext Password Storage** | Passwords stored & displayed in plaintext | Salted hashing via `Werkzeug` password utilities |
| **Brute-Force Login Attacks** | Unlimited login attempts | Account lockout after **5 failed attempts** (`60s` cooldown) |
| **CSRF (Cross-Site Request Forgery)** | No anti-CSRF token on POST forms | Session-bound CSRF token verification (`403` on missing/invalid token) |
| **Session & Cookie Hardening** | Weak defaults | CSPRNG `SECRET_KEY`, `HttpOnly=True`, `SameSite="Lax"`, 30-min lifetime |
| **Missing Security Headers** | No CSP, no `X-Frame-Options`, no `nosniff` | `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `CSP`, `Referrer-Policy` |
| **Debug Stack Trace Leakage** | Werkzeug debug traceback exposed on SQL errors | `debug=False` in `v2` + structured `security_audit.log` |

---

## 🧪 Security Testing Results

### 1. OWASP ZAP 2.17.1 Scan Comparison

Both versions were scanned locally with **OWASP ZAP 2.17.1**. Full HTML reports are included in this repository (`zap_before.html` and `zap_after.html`).

| Risk Level | Before (`v1` — `:5001`) | After (`v2` — `:5002`) | Key Change |
| :--- | :---: | :---: | :--- |
| 🔴 **High** | **1** (`SQL Injection - SQLite`, 6 instances) | **0** | **100% eliminated** |
| 🟠 **Medium** | **2** (CSP not set; Missing Anti-clickjacking, 4 instances) | **2** (CSP directive/fallback & `unsafe-inline` style warnings) | Anti-clickjacking resolved; CSP active (refinable) |
| 🟡 **Low** | **2** (Server version header; Missing `X-Content-Type-Options`, 4 instances) | **1** (Server version header — Werkzeug dev server) | `X-Content-Type-Options` resolved |
| 🔵 **Informational** | **1** | **3** | Auth/Session identified + hidden CSRF attr flagged |

**HTTP Response Distribution:**
- **`v1` (`zap_before.html`, `2026-12-23 08:04:38`):** 6 endpoints — 87% `2xx`, 12% `3xx`, 1% `4xx`
- **`v2` (`zap_after.html`, `2026-12-23 08:06:35`):** 6 endpoints — 99% `2xx`, 1% `4xx`

> **Note on Remaining ZAP Alerts in `v2`:** The remaining `Server` header warning comes from running Flask's built-in development server (`Werkzeug/3.1.9 Python/3.13.5`) locally; deploying behind a reverse proxy (e.g., Nginx) with a production WSGI server removes it. The Medium CSP alerts relate to adding fallback directives (`frame-ancestors`, `form-action`, `base-uri`) and replacing inline `<style>` with an external stylesheet. The Informational plugin `10031` flags the hidden CSRF token attribute and is not an exploitable XSS flaw.

### 2. `sqlmap` Verification

Command run against both local endpoints:

```bash
# Test v1 (Vulnerable)
python sqlmap/sqlmap.py -u "http://127.0.0.1:5001/login" --data="username=test&password=123" --batch --tables --dump

# Test v2 (Secured)
python sqlmap/sqlmap.py -u "http://127.0.0.1:5002/login" --data="username=test&password=123" --batch --dbs
```

- **`v1_vulnerable` result:** **Vulnerable** — `POST parameter 'username'` identified as `Generic UNION query (NULL) - 5 columns` injectable (`SQLite`). Extracted tables: `appointments`, `sqlite_sequence`, `users`.
- **`v2_secured` result:** **Protected** — `all tested parameters do not appear to be injectable`. Unauthenticated automated POST requests were rejected with HTTP `403 Forbidden` (CSRF protection) alongside parameterized SQL queries.

### 3. Manual Penetration Testing Summary

| Test Case | `v1_vulnerable` Result | `v2_secured` Result |
| :--- | :--- | :--- |
| **IDOR (`/appointment/2` as `sara`)** | ❌ Exposed Omar Hassan's private medical notes | ✅ `403 Forbidden: you can only view your own appointments.` |
| **Privilege Escalation (`/admin` as `sara`)** | ❌ Displayed all 4 users & plaintext passwords | ✅ Blocked by server-side role enforcement |
| **Reflected XSS (`/dashboard?q=<script>alert(1)</script>`)** | ❌ Executed JavaScript popup (`alert(1)`) | ✅ Rendered safely as escaped plain text |
| **SQL Error Handling (`/dashboard?q=<script>alert('XSS')</script>`)** | ❌ Exposed `sqlite3.OperationalError` & Werkzeug traceback | ✅ No SQL error or stack trace exposed |
| **Brute-Force Login** | ❌ Allowed unlimited guesses | ✅ Triggered `Account locked for 60s.` |

---

## 📄 Documentation & Demo Video

- **Project Documentation (PDF):** *[Add link or filename here]*
- **Presentation Slides (PPTX):** *[Add link or filename here]*
- **Demo Video (Google Drive):** *[Paste Google Drive link — set permission to "Anyone with the link can view"]*

---

## 👥 Team Members

*Cybersecurity Basics — Team Size: 6–7 Members*

| # | Name | Student ID | Role / Contribution |
| :---: | :--- | :--- | :--- |
| 1 | *[Member 1 Name]* | *[ID]* | *[Role]* |
| 2 | *[Member 2 Name]* | *[ID]* | *[Role]* |
| 3 | *[Member 3 Name]* | *[ID]* | *[Role]* |
| 4 | *[Member 4 Name]* | *[ID]* | *[Role]* |
| 5 | *[Member 5 Name]* | *[ID]* | *[Role]* |
| 6 | *[Member 6 Name]* | *[ID]* | *[Role]* |
| 7 | *[Member 7 Name (optional)]* | *[ID]* | *[Role]* |

**Instructor:** *[Instructor Name]*

---

## 📜 License

This project was developed solely for educational purposes as part of a university **Cybersecurity Basics** course.
