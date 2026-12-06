# Student Support Case Management System (SSCMS)

A secure Flask web application for a university Student Support Service. Students submit and follow
support requests (academic, financial, wellbeing, disability, accommodation, other), support staff
manage the cases assigned to them, and administrators allocate work, manage accounts, archive closed
cases and review a tamper-evident audit log. It replaces a process based on email and spreadsheets.

**Module:** COM7033 Secure Software Development, Assessment 1

**Student:** Yaseen Shaik (Student ID 2611794)

![Architecture](docs/diagrams/01_architecture.png)

---

## 1. Features by role

| Role | What they can do |
|---|---|
| **Student** | Register with Student ID, name, course and email (after reading the privacy notice); submit a request with category, summary and description (explicit consent for Wellbeing and Disability); see only their own cases with status, assigned caseworker, submission and last updated dates; read updates and reply; change password; set up two-step verification |
| **Support staff** | See only the cases assigned to them, filter by status; change status through the allowed workflow (New, In Progress, Awaiting Student, Closed); add encrypted internal notes that students never see; message the student; set priority; see the full case history |
| **Administrator** | Service overview (cases by status and category, unassigned queue, locked accounts, failed logins); list and filter all cases; assign or reassign cases to active staff; archive Closed cases (read-only afterwards); create staff and admin accounts, change roles between staff and admin, deactivate, reactivate and unlock accounts; view, filter and verify the integrity of the audit log |
| **Operator (command line)** | Initialise databases, create the first administrator, load synthetic demo data, verify the audit chain, rotate encryption keys, purge archived cases after the retention period |

## 2. Security at a glance

| Control | Library or technique | Threat (STRIDE) |
|---|---|---|
| Password hashing | bcrypt, cost 12, 15 to 64 character policy with blocklist (NIST SP 800-63B-4) | Spoofing |
| Login protection | Lockout after 5 failures for 15 minutes, Flask-Limiter (10 login posts per minute per address), generic messages, equal timing | Spoofing, Denial of service, Information disclosure |
| Sessions | Flask-Login; HttpOnly, SameSite=Lax, Secure and `__Host-` cookies in production; new session at login; 15 minute idle and 8 hour absolute timeout; server-side revocation by session version | Spoofing |
| Two-step verification | TOTP (PyOTP) with replay protection; required for admins in production | Spoofing, Elevation of privilege |
| Access control | Role check on every request for each blueprint (deny by default); ownership and assignment inside the SQL; random case references; 404 for other people's cases | Elevation of privilege, Information disclosure |
| CSRF | Flask-WTF synchroniser tokens on every form; POST for all changes | Tampering, Spoofing |
| Input and output | WTForms allow-lists and length limits; Jinja2 autoescaping; database CHECK constraints | Tampering, Information disclosure |
| SQL | Parameterised queries only (`?` placeholders) | Tampering |
| Encryption at rest | Fernet (`cryptography`) for summaries, descriptions, messages, internal notes and TOTP secrets; MultiFernet key rotation | Information disclosure, Tampering |
| Separate databases | `users.db`, `cases.db` (no identities), `audit.db` | Information disclosure |
| Audit log | Append-only (triggers), HMAC-SHA256 chain, integrity check | Repudiation, Tampering |
| Headers | Flask-Talisman: strict CSP (no inline script or style), HSTS, frame blocking, nosniff, Referrer-Policy, Permissions-Policy; `no-store` caching | Information disclosure |
| Errors and logs | Generic error pages with incident reference; no stack traces; log injection prevented | Information disclosure |
| Secrets | `.env` (never committed) or environment variables; production refuses missing or weak secrets | Information disclosure |

Full analysis: [Requirements](docs/01_Requirements_Specification.md), [Design and STRIDE model](docs/03_Design_Document.md), [Evaluation and residual risks](docs/07_Evaluation_Report.md).

## 3. Quick start (Windows, macOS or Linux, Python 3.12)

```
git clone <repository-url> student-support-cms
cd student-support-cms
python -m venv .venv
.venv\Scripts\activate                 (Windows)
source .venv/bin/activate              (macOS, Linux)
pip install -r requirements-dev.txt
python scripts/generate_env.py         (creates .env with new random keys; never commit it)
flask --app wsgi init-db
flask --app wsgi seed-demo             (synthetic demo accounts and cases)
flask --app wsgi run
```

Open http://127.0.0.1:5000.

## 4. Demo accounts (synthetic data only)

All demo accounts use the password **`Demo-Passphrase-2026`**. Every name, email address and case is
fictional; the `.example` domain is reserved and cannot belong to a real person.

| Role | Email | Notes |
|---|---|---|
| Administrator | kavya.rao@staff.sscms.example | Overview, all cases, users, audit log |
| Support staff | daniel.okafor@staff.sscms.example | Academic case in progress; closed and archived cases |
| Support staff | sarah.collins@staff.sscms.example | Wellbeing and disability cases with internal notes |
| Student | arjun.mehta@student.sscms.example | One case in progress, one waiting for assignment |
| Student | emily.clarke@student.sscms.example | Wellbeing case Awaiting Student, archived accommodation case |
| Student | liam.turner@student.sscms.example | Disability case (High priority), closed case |
| Student | aisha.khan@student.sscms.example | Two new cases |

`flask seed-demo` refuses to run with the production configuration, so these accounts cannot exist on a
live system. Five wrong passwords lock an account for 15 minutes; an administrator can unlock it from
the user's page.

## 5. Running the tests and scans

```
python -m playwright install chromium   (first time only, for the end-to-end tests)
python -m pytest                         (225 tests: unit, integration, STRIDE security, end-to-end)
python -m pytest tests/security -v       (only the STRIDE security tests)
python -m pytest -m "not e2e"            (skip the browser tests)
python -m pytest --cov=app --cov-report=term
bandit -r app scripts wsgi.py
pip-audit -r requirements-dev.txt
```

Latest results (6 December 2026): 225 passed, 95 percent statement coverage, Bandit 0 open issues,
pip-audit no known vulnerabilities. See the [Test Report](docs/05_Test_Report.md) and `docs/evidence/`.

## 6. Operator commands

| Command | Purpose |
|---|---|
| `flask --app wsgi init-db` | Create the three databases (safe to repeat) |
| `flask --app wsgi create-admin` | Create the first administrator (interactive, password policy applies) |
| `flask --app wsgi seed-demo` | Load synthetic demo data (refused in production) |
| `flask --app wsgi verify-audit` | Check the audit log HMAC chain (exit code 1 if changed) |
| `flask --app wsgi rotate-keys` | Re-encrypt all encrypted fields with the first key in `FIELD_ENCRYPTION_KEYS` |
| `flask --app wsgi purge-expired [--dry-run]` | Delete archived cases older than `RETENTION_DAYS` |

## 7. Configuration

Settings come from environment variables or `.env` (see `.env.example`):

| Variable | Meaning |
|---|---|
| `APP_CONFIG` | `development`, `testing` or `production` |
| `SECRET_KEY` | Signs the session cookie |
| `FIELD_ENCRYPTION_KEYS` | Comma separated Fernet keys; the first encrypts, all can decrypt |
| `AUDIT_HMAC_KEY` | Key for the audit log HMAC chain |
| `DATA_DIR` | Folder for `users.db`, `cases.db`, `audit.db` |
| `TRUSTED_HOSTS` | Production host names (Host header check) |
| `REQUIRE_ADMIN_MFA` | Force two-step verification for admins (default on in production) |
| `RETENTION_DAYS` | Retention of archived cases (default 2190, about 6 years) |
| `TRUST_PROXY` | 1 only for a WSGI server that passes proxy headers through; keep 0 with Waitress |
| `RATELIMIT_STORAGE_URI` | `memory://` for one process, `redis://...` for several |

## 8. Security considerations

- **Never commit `.env`** or the `instance/` databases; both are in `.gitignore`. Back up the keys
  separately from the database backups: without `FIELD_ENCRYPTION_KEYS` the case text cannot be read.
- The development server is for local use only. In production run Waitress behind an HTTPS reverse
  proxy as described in the [Deployment Guide](docs/06_Deployment_Guide.md); the production
  configuration enables Secure cookies, HTTPS redirect, HSTS and admin two-step verification, and
  refuses example or short secrets.
- Only synthetic data may be used outside production.
- Known residual risks (Fernet AES-128-CBC, keys in environment variables, password-only student
  login, lockout abuse and others) and their next steps are listed in the
  [Evaluation Report](docs/07_Evaluation_Report.md).
- A data protection impact assessment is required before real student data is processed.

## 9. Project structure

```
app/
  __init__.py          application factory, logging, template helpers
  config.py            development, testing and production settings
  extensions.py        Flask-Login, CSRFProtect, Flask-Limiter, Flask-Talisman, CSP
  db.py                three SQLite connections, transactions, schema creation
  schema/*.sql         tables, constraints, indexes, audit triggers
  models.py            User class and allowed values (roles, categories, statuses)
  security.py          user loader (session version), role guard, timeouts, safe redirects
  forms.py             WTForms with server-side validation
  errors.py            safe error pages
  cli.py               operator commands
  repositories/        all SQL (parameterised)
  services/            crypto, passwords, audit, workflow, accounts, mfa
  blueprints/          main, auth, student, staff, admin
  templates/, static/  Jinja2 templates, CSS, JavaScript
tests/                 unit, integration, security (one file per STRIDE category), e2e
docs/                  SSDLC documents, diagrams, screenshots, evidence
scripts/               key generation, screenshots, timing and encrypted-data evidence
```

## 10. Documentation

| SSDLC stage | Document |
|---|---|
| Requirements | [01 Requirements Specification](docs/01_Requirements_Specification.md) |
| Planning | [02 Project Plan and Risk Assessment](docs/02_Project_Plan_and_Risk_Assessment.md) |
| Design | [03 Design Document](docs/03_Design_Document.md) and [diagrams](docs/diagrams/README.md) |
| Testing | [04 Test Plan](docs/04_Test_Plan.md), [05 Test Report](docs/05_Test_Report.md) |
| Deployment | [06 Deployment Guide](docs/06_Deployment_Guide.md), `Dockerfile` |
| Evaluation | [07 Evaluation Report](docs/07_Evaluation_Report.md), [08 Ethics and Compliance](docs/08_Ethics_and_Compliance.md) |
| Sources | [09 References](docs/09_References.md) |
| Process | [Task Tracker](docs/Task_Tracker.md), [AI Use Statement](docs/AI_Use_Statement.md) |
| Assessment 2 | [Slides and demonstration script](presentation/README.md) |

## 11. Version control

`main` holds released versions (tag `v1.0`), `develop` integrates finished features, and each task
was built on its own `feature/...` branch and merged with `--no-ff`, so the history shows each feature
as a unit. Commit messages start with the task ID from the [Task Tracker](docs/Task_Tracker.md).
