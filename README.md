# Global OSINT Scanner

A small, local-first web application for **lawful public-information research** on phone numbers and email addresses.

## What it does

### Phone
- Parses international phone numbers using Google's libphonenumber metadata (`phonenumbers`).
- Reports possible/valid status, E.164 and national formatting, region, number type, carrier metadata when available, and time-zone metadata.
- Creates links to public web search results for manual review.

### Email and domain
- Performs conservative email syntax validation.
- Queries public DNS for MX, A, AAAA, TXT, SPF and DMARC records.
- Queries the public RDAP service for domain registration metadata.
- Creates public web search links for manual review.

## What it intentionally does not do

- No SMTP recipient verification, mailbox probing, password reset tests, login attempts, credential stuffing, or account enumeration.
- No scraping of private profiles or bypassing access controls.
- No automatic person identification, location tracking, social graph construction, or claims that a phone/email belongs to a particular person.
- No breach database query by default. Add only an authorized provider integration and follow that provider's terms, API limits and applicable law.
- No automated risk verdict. Results are technical indicators and must be independently verified.

## Requirements

- Windows 10/11
- Python 3.10+ (Python 3.12 recommended)
- Internet connection for DNS, RDAP and search links

## Windows installation

1. Extract the ZIP to a folder, e.g. `C:\Tools\global-osint-scanner`.
2. Install Python from https://www.python.org/downloads/windows/ and enable **Add python.exe to PATH**.
3. Open Command Prompt in the project folder.
4. Run:

   ```bat
   py -3 -m venv .venv
   .venv\Scripts\activate
   python -m pip install --upgrade pip
   pip install -r requirements.txt
   ```

5. Start the application:

   ```bat
   python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
   ```

6. Open http://127.0.0.1:8000 in your browser.

Alternatively, double-click `run_windows.bat`. The script creates the virtual environment if needed, installs dependencies and starts the local server.

## Usage

- Choose **Phone + Email**, **Phone only**, or **Email only**.
- For phones, enter international format such as `+442079460123`. If no `+` prefix is supplied, choose a two-letter default region (for example `US`, `GB`, `ID`).
- For email, enter the address. The app queries only the domain's public DNS and RDAP metadata.
- Review public search links manually. Search results are not automatically fetched, stored or treated as verified evidence.
- Use **Print / Save as PDF** to save a report or **Copy summary** to copy a concise text summary.

## API and health check

- `GET /health` returns a basic health response.
- Interactive API documentation: http://127.0.0.1:8000/docs

## Network and privacy

By default, the app binds to `127.0.0.1`, so it is accessible only from the same computer. Do not expose it directly to the public internet. If remote access is needed, put it behind authenticated HTTPS access, rate limiting and appropriate network controls.

Queries sent externally:
- DNS queries for the email domain and `_dmarc` subdomain.
- HTTPS request to `rdap.org` for the domain.
- Search URLs are opened only when the analyst clicks them.

The app does not persist submitted identifiers in a database. The web server may still emit request metadata in local or hosting logs depending on deployment configuration.

## Troubleshooting

### `py` is not recognized
Reinstall Python and enable the PATH option, then reopen Command Prompt. Alternatively use `python` instead of `py`.

### DNS lookup returns no records
This can mean the record is absent, DNS is temporarily unavailable, a resolver blocks the query, or the domain is misconfigured. It does not prove that an email address is fake.

### Carrier is unavailable
Carrier data is not present for every number and may be stale or absent due to number portability. It does not identify the current subscriber.

### Port 8000 is busy
Run with another port:

```bat
python -m uvicorn app.main:app --host 127.0.0.1 --port 8080
```

## Project layout

```text
global_osint_scanner/
├── app/
│   ├── __init__.py
│   ├── main.py
│   ├── templates/
│   │   └── index.html
│   └── static/
│       └── style.css
├── .env.example
├── .gitignore
├── requirements.txt
├── run_windows.bat
└── README.md
```

## Responsible-use note

Use this tool only for identifiers you own, your organization manages, or for which you have a lawful basis and appropriate authorization. Follow applicable privacy and data-protection law, provider terms, retention limits and organizational policies. Do not use results to harass, stalk, dox, discriminate or make consequential decisions without proper verification and due process.
"# gpt-osint" 
