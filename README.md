# Global OSINT Scanner V3

Local-first FastAPI investigation workspace for lawful, authorized public-information research.

## Features
- Investigator registration/login; password hashes use PBKDF2-SHA256.
- Case management with purpose/reference and Open, In progress, Closed status.
- Phone scans: international validation, region, type, carrier metadata, time zones and public search links for general mentions, scam/spam reports, caller reputation, business listings and indexed public social pages.
- Email scans: syntax, DNS MX/A/AAAA/TXT, SPF and DMARC plus public search links.
- Evidence register: URL, analyst notes, source type and analyst-entered confidence.
- PDF report export.
- SQLite by default; PostgreSQL supported via DATABASE_URL.

Search links are generated for manual review; this app does not crawl search engines or social media. Search hits are unverified leads, not proof of identity, ownership or wrongdoing. No SMTP mailbox probing, account login attempts, password resets, credential stuffing, private-profile scraping, location tracking or access-control bypass. No breach database is queried by default.

## Windows installation
1. Extract ZIP. Open CMD in the folder that directly contains `requirements.txt` and `app`.
2. Check Python: `py -0p`. Python 3.12 is recommended.
3. Create environment: `py -3.12 -m venv .venv`
4. Activate: `.venv\\Scripts\\activate`
5. Install: `python -m pip install --upgrade pip` then `python -m pip install -r requirements.txt`
6. Run: `python -m uvicorn app.main:app --host 127.0.0.1 --port 9700`
7. Open http://127.0.0.1:9700 and create your investigator account (password minimum 12 characters).

Alternatively run `run_windows.bat` from the project root. Health check: http://127.0.0.1:9700/health. API docs: http://127.0.0.1:9700/docs.

## PostgreSQL (optional)
Create a PostgreSQL database and set before launch:
`set DATABASE_URL=postgresql+psycopg://osint_user:password@localhost:5432/osint_v3`
The starter uses SQLAlchemy `create_all`, not Alembic migrations.

## Security limitations
Keep bound to 127.0.0.1. Before remote/multi-user production deployment add HTTPS, CSRF protection, rate limiting, secure cookie settings, audit logging, backups, retention controls, MFA and proper deployment hardening. Set a unique SESSION_SECRET in your environment; fallback is local-development only. Cases are visible only to their owner. No password reset or email verification is included.

Use only identifiers you own, your organization manages, or for which you have lawful authority. Follow privacy law and source/provider terms. Minimize retention and protect investigation records.
