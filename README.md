# Student Support Case Management System (SSCMS)

**Author:** Yaseen Shaik

**Student ID:** 2611794

**Module:** COM7033 Secure Software Development, Assessment 1

A secure Flask web application for a university Student Support Service. Students submit and follow
support requests (academic, financial, wellbeing, disability, accommodation and other), support staff
manage the cases assigned to them, and administrators allocate work, manage accounts, archive closed
cases and review a tamper-evident audit log. It replaces a process based on email and spreadsheets.

![Architecture](docs/diagrams/01_architecture.png)

---

## Contents

1. [Features by role](#1-features-by-role)
2. [Security at a glance](#2-security-at-a-glance)
3. [Technology](#3-technology)
4. [Project structure](#4-project-structure)
5. [How to run the application](#5-how-to-run-the-application)
6. [Demo accounts](#6-demo-accounts)
7. [How to run the tests and scans](#7-how-to-run-the-tests-and-scans)
8. [Operator commands](#8-operator-commands)
9. [Configuration](#9-configuration)
10. [Troubleshooting](#10-troubleshooting)
11. [Security considerations](#11-security-considerations)
12. [Documentation](#12-documentation)
13. [Version control](#13-version-control)

---

## 1. Features by role

| Role | What they can do |
|---|---|
| **Student** | Register with Student ID, name, course and email (after reading the privacy notice); submit a request with category, summary and description (explicit consent for Wellbeing and Disability); see only their own cases with status, assigned caseworker, submission and last updated dates; read updates and reply; change password; set up two-step verification |
| **Support staff** | See only the cases assigned to them and filter by status; change status through the allowed workflow (New, In Progress, Awaiting Student, Closed); add encrypted internal notes that students never see; message the student; set priority; see the full case history |
| **Administrator** | Service overview (cases by status and category, unassigned queue, locked accounts, failed logins); list and filter all cases; assign or reassign cases to active staff; archive Closed cases (read-only afterwards); create staff and admin accounts, change roles, deactivate, reactivate and unlock accounts; view, filter and verify the integrity of the audit log |
| **Operator (command line)** | Initialise databases, create the first administrator, load synthetic demo data, verify the audit chain, rotate encryption keys, purge archived cases after the retention period |

## 2. Security at a glance

| Control | Library or technique | Threat (STRIDE) |
|---|---|---|
| Password hashing | bcrypt, cost 12; 15 to 64 character policy with a blocklist (NIST SP 800-63B-4) | Spoofing |
| Login protection | Lockout after 5 failures for 15 minutes; Flask-Limiter (10 login posts per minute per address); generic messages; equal timing | Spoofing, Denial of service |
| Sessions | Flask-Login; HttpOnly, SameSite=Lax, Secure and `__Host-` cookies in production; new session at login; 15 minute idle and 8 hour absolute timeout; server-side revocation by session version | Spoofing |
| Two-step verification | TOTP (PyOTP) with replay protection; required for admins in production | Spoofing, Elevation of privilege |
| Access control | Role check before every request in each blueprint (deny by default); ownership checked inside the SQL; random case references; 404 for other people's cases | Elevation of privilege, Information disclosure |
| CSRF | Flask-WTF tokens on every form; POST for every change | Tampering |
| Input and output | WTForms allow-lists and length limits; Jinja2 autoescaping; database CHECK constraints | Tampering, Information disclosure |
| SQL | Parameterised queries only (`?` placeholders) | Tampering |
| Encryption at rest | Fernet (`cryptography`) for summaries, descriptions, messages, internal notes and TOTP secrets; MultiFernet key rotation | Information disclosure, Tampering |
| Separate databases | `users.db`, `cases.db` (no names or emails), `audit.db` | Information disclosure |
| Audit log | Append-only (database triggers), HMAC-SHA256 chain, integrity check | Repudiation, Tampering |
| Headers | Flask-Talisman: strict CSP (no inline script or style), HSTS, frame blocking, nosniff, Referrer-Policy, Permissions-Policy; `no-store` caching | Information disclosure |
| Errors and logs | Generic error pages with an incident reference; no stack traces; log injection prevented | Information disclosure |
| Secrets | `.env` file (never committed) or environment variables; production refuses missing or weak secrets | Information disclosure |

The full analysis is in the [Requirements Specification](docs/01_Requirements_Specification.md),
the [Design Document](docs/03_Design_Document.md) and the [Evaluation Report](docs/07_Evaluation_Report.md).

## 3. Technology

| Part | Choice |
|---|---|
| Language | Python 3.12 |
| Web framework | Flask 3.1 (application factory and blueprints) |
| Database | SQLite through the built-in `sqlite3` module (three separate database files) |
| Templates | Jinja2 with autoescaping; own CSS and JavaScript, no external CDN |
| Security libraries | Flask-Login, Flask-WTF, Flask-Limiter, Flask-Talisman, bcrypt, cryptography (Fernet), PyOTP, segno |
| Production server | Waitress behind an HTTPS reverse proxy |
| Testing | pytest, pytest-cov, Playwright (Chromium), Bandit, pip-audit |

## 4. Project structure

```
student-support-cms/
|-- wsgi.py                     entry point: creates the app (used by flask and waitress)
|-- requirements.txt            pinned runtime packages
|-- requirements-dev.txt        runtime packages plus test and scan tools
|-- pytest.ini                  pytest settings (test folder, e2e marker)
|-- .env.example                template for the secret settings (copy to .env)
|-- Dockerfile, .dockerignore   optional container image
|
|-- app/
|   |-- __init__.py             application factory create_app(): config, logging, extensions, blueprints
|   |-- config.py               development, testing and production settings; checks secrets at start
|   |-- extensions.py           Flask-Login, CSRFProtect, Flask-Limiter, Flask-Talisman and the CSP
|   |-- db.py                   connections to the three SQLite databases, transactions, schema set-up
|   |-- models.py               User class and allowed values (roles, categories, statuses, priorities)
|   |-- security.py             user loader with session version, role guard, timeouts, safe redirects
|   |-- forms.py                WTForms classes with server-side validation
|   |-- errors.py               safe error pages (no internal details)
|   |-- cli.py                  operator commands (init-db, seed-demo, verify-audit, rotate-keys, ...)
|   |
|   |-- schema/
|   |   |-- users.sql           users table and constraints
|   |   |-- cases.sql           support_cases, case_events, case_notes, CHECK rules and indexes
|   |   |-- audit.sql           audit_log table and append-only triggers
|   |
|   |-- repositories/           all SQL, always parameterised
|   |   |-- users.py            account queries, lockout counters, session version
|   |   |-- cases.py            case queries with ownership and assignment inside the WHERE clause
|   |
|   |-- services/               business and security rules
|   |   |-- crypto.py           Fernet / MultiFernet field encryption and key rotation
|   |   |-- passwords.py        bcrypt hashing, password policy and blocklist
|   |   |-- audit.py            HMAC-chained audit log and chain verification
|   |   |-- workflow.py         case rules: scope, status transitions, notes, messages, archive
|   |   |-- accounts.py         registration, staff accounts, roles, activation
|   |   |-- mfa.py              TOTP two-step verification with replay protection
|   |
|   |-- blueprints/             routes, one blueprint per area
|   |   |-- main.py             home and privacy notice
|   |   |-- auth.py             register, login, logout, account, two-step verification
|   |   |-- student.py          student dashboard, new request, own case pages
|   |   |-- staff.py            staff dashboard and assigned case pages
|   |   |-- admin.py            overview, all cases, assignment, archive, users, audit log
|   |
|   |-- templates/              Jinja2 pages (base layout, macros, one folder per area)
|   |-- static/                 css/app.css, js/app.js, img/favicon.svg
|
|-- tests/
|   |-- conftest.py             test app with temporary databases, browser helper, demo people
|   |-- unit/                   rules in isolation (crypto, passwords, audit, workflow, forms, mfa, ...)
|   |-- integration/            routes with the Flask test client (auth, student, staff, admin, cli)
|   |-- security/               one file per STRIDE category (S, T, R, I, D, E)
|   |-- e2e/                    Playwright journeys in a real Chromium browser
|
|-- scripts/
|   |-- generate_env.py         writes a .env file with new random keys
|   |-- show_encrypted_data.py  prints raw database rows to show encryption at rest
|   |-- measure_response_times.py   page timing evidence
|   |-- capture_screenshots.py  screenshots used in the documents
|
|-- docs/                       SSDLC documents, diagrams, screenshots and test evidence (section 12)
```

Files that are created when the application runs (`instance/` with the databases, `logs/`, `.env`)
are listed in `.gitignore` and are never committed.

## 5. How to run the application

### 5.1 What you need

- **Python 3.12**. Check with `python --version`.
- **Git**, to clone the repository.

### 5.2 Step by step (Windows PowerShell)

```
git clone https://github.com/yaseenshaik0888-create/2611794_COM7033_Artefact.git
cd 2611794_COM7033_Artefact
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
python scripts/generate_env.py
flask --app wsgi init-db
flask --app wsgi seed-demo
flask --app wsgi run
```

### 5.3 Step by step (macOS or Linux)

```
git clone https://github.com/yaseenshaik0888-create/2611794_COM7033_Artefact.git
cd 2611794_COM7033_Artefact
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
python scripts/generate_env.py
flask --app wsgi init-db
flask --app wsgi seed-demo
flask --app wsgi run
```

### 5.4 What each step does

| Step | Purpose |
|---|---|
| `python -m venv .venv` and activate | Creates and switches on a private Python environment for this project |
| `pip install -r requirements-dev.txt` | Installs Flask, the security libraries and the test tools at fixed versions |
| `python scripts/generate_env.py` | Creates `.env` with a new random `SECRET_KEY`, Fernet key and audit HMAC key. Keep this file private; never commit it |
| `flask --app wsgi init-db` | Creates `instance/users.db`, `instance/cases.db` and `instance/audit.db` (safe to run again) |
| `flask --app wsgi seed-demo` | Loads the synthetic demo accounts and cases from section 6 |
| `flask --app wsgi run` | Starts the development server |

Then open **http://127.0.0.1:5000** in a browser and log in with one of the demo accounts.
Stop the server with `Ctrl+C`.

### 5.5 Starting again with fresh demo data

The `instance` folder holds only demo data in development. To reset it, stop the server and run:

```
Remove-Item -Recurse -Force instance      (Windows PowerShell)
rm -rf instance                           (macOS or Linux)
flask --app wsgi init-db
flask --app wsgi seed-demo
```

### 5.6 Production

The development server is for local use only. For production, run Waitress behind an HTTPS reverse
proxy with `APP_CONFIG=production`. The production settings turn on Secure cookies, HTTPS redirect,
HSTS and admin two-step verification, refuse example or short secrets, and refuse to load demo data.
Full steps, including key generation and the proxy settings, are in the
[Deployment Guide](docs/06_Deployment_Guide.md).

## 6. Demo accounts

All demo accounts use the password **`Demo-Passphrase-2026`**. Every name, email address and case is
synthetic; the `.example` domain is reserved and cannot belong to a real person.

| Role | Email | What to look at |
|---|---|---|
| Administrator | kavya.rao@staff.sscms.example | Overview, all cases, users, audit log |
| Support staff | daniel.okafor@staff.sscms.example | Academic case in progress; closed and archived cases |
| Support staff | sarah.collins@staff.sscms.example | Wellbeing and disability cases with internal notes |
| Student | arjun.mehta@student.sscms.example | One case in progress, one waiting for assignment |
| Student | emily.clarke@student.sscms.example | Wellbeing case, archived accommodation case |
| Student | liam.turner@student.sscms.example | Disability case (High priority), closed case |
| Student | aisha.khan@student.sscms.example | Two new cases |

`flask seed-demo` refuses to run with the production configuration, so these accounts cannot exist on a
live system. Five wrong passwords lock an account for 15 minutes; an administrator can unlock it from
the user's page.

## 7. How to run the tests and scans

Run these with the virtual environment active:

```
python -m playwright install chromium       (first time only, for the end-to-end tests)
python -m pytest                             (all 225 tests)
python -m pytest tests/security -v           (only the STRIDE security tests)
python -m pytest -m "not e2e"                (skip the browser tests)
python -m pytest --cov=app --cov-report=term-missing
bandit -r app scripts wsgi.py
pip-audit -r requirements-dev.txt
```

The tests create their own temporary databases, so they never touch the data in `instance/`.

Latest results: 225 passed (115 unit, 43 integration, 61 security, 6 end-to-end), 95 percent statement
coverage, Bandit no issues, pip-audit no known vulnerabilities. See the
[Test Report](docs/05_Test_Report.md) and the saved output in `docs/evidence/`.

## 8. Operator commands

| Command | Purpose |
|---|---|
| `flask --app wsgi init-db` | Create the three databases (safe to repeat) |
| `flask --app wsgi create-admin` | Create the first administrator (interactive, password policy applies) |
| `flask --app wsgi seed-demo` | Load synthetic demo data (refused in production) |
| `flask --app wsgi verify-audit` | Check the audit log HMAC chain (exit code 1 if it was changed) |
| `flask --app wsgi rotate-keys` | Re-encrypt all encrypted fields with the first key in `FIELD_ENCRYPTION_KEYS` |
| `flask --app wsgi purge-expired [--dry-run]` | Delete archived cases older than `RETENTION_DAYS` |
| `python scripts/show_encrypted_data.py` | Show how the encrypted fields look inside the database files |

## 9. Configuration

Settings come from environment variables or the `.env` file (see `.env.example`):

| Variable | Meaning |
|---|---|
| `APP_CONFIG` | `development`, `testing` or `production` |
| `SECRET_KEY` | Signs the session cookie |
| `FIELD_ENCRYPTION_KEYS` | Comma separated Fernet keys; the first encrypts, all can decrypt |
| `AUDIT_HMAC_KEY` | Key for the audit log HMAC chain |
| `DATA_DIR` | Folder for `users.db`, `cases.db` and `audit.db` (default `instance`) |
| `TRUSTED_HOSTS` | Production host names (Host header check) |
| `REQUIRE_ADMIN_MFA` | Force two-step verification for admins (on by default in production) |
| `RETENTION_DAYS` | How long archived cases are kept (default 2190 days, about 6 years) |
| `TRUST_PROXY` | 1 only for a server that passes proxy headers through; keep 0 with Waitress |
| `RATELIMIT_STORAGE_URI` | `memory://` for one process, `redis://...` for several |

## 10. Troubleshooting

| Problem | Fix |
|---|---|
| PowerShell says running scripts is disabled when activating | Run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`, then `.venv\Scripts\Activate.ps1` again (or use `.venv\Scripts\activate.bat` in Command Prompt) |
| `flask` is not recognised | The virtual environment is not active; activate it, or use `python -m flask --app wsgi run` |
| "Missing required settings: SECRET_KEY, ..." at start | Run `python scripts/generate_env.py` to create `.env` |
| "Too many requests" page | The login rate limiter is working; wait one minute |
| "Account locked" after wrong passwords | Wait 15 minutes, or unlock the account as the administrator |
| Port 5000 is already in use | Run `flask --app wsgi run --port 5001` and open http://127.0.0.1:5001 |
| End-to-end tests cannot start a browser | Run `python -m playwright install chromium` once |

## 11. Security considerations

- **Never commit `.env`** or the `instance/` databases; both are in `.gitignore`. Back up the keys
  separately from the database backups: without `FIELD_ENCRYPTION_KEYS` the case text cannot be read.
- Use the development server only on your own computer. Production must run behind HTTPS as described
  in the Deployment Guide.
- Use only synthetic data outside production.
- Known residual risks (Fernet AES-128-CBC, keys in environment variables, password-only student
  login, lockout abuse and others) and their next steps are listed in the
  [Evaluation Report](docs/07_Evaluation_Report.md).
- A data protection impact assessment is required before real student data is processed.

## 12. Documentation

| SSDLC stage | Document |
|---|---|
| Requirements | [01 Requirements Specification](docs/01_Requirements_Specification.md) |
| Planning | [02 Project Plan and Risk Assessment](docs/02_Project_Plan_and_Risk_Assessment.md) |
| Design | [03 Design Document](docs/03_Design_Document.md) and [diagrams](docs/diagrams/README.md) |
| Testing | [04 Test Plan](docs/04_Test_Plan.md), [05 Test Report](docs/05_Test_Report.md) |
| Deployment | [06 Deployment Guide](docs/06_Deployment_Guide.md), `Dockerfile` |
| Evaluation | [07 Evaluation Report](docs/07_Evaluation_Report.md), [08 Ethics and Compliance](docs/08_Ethics_and_Compliance.md) |
| Sources | [09 References](docs/09_References.md) |
| Process | [Task Tracker](docs/Task_Tracker.md) |

## 13. Version control

`main` holds released versions (tags `v1.0`, `v1.1` and `v1.2`), `develop` integrates finished work,
and each task was built on its own `feature/...` or `fix/...` branch and merged with `--no-ff`, so the
history shows each feature as a unit. Every commit message starts with its task ID from the
[Task Tracker](docs/Task_Tracker.md), for example `[T-08]`.
