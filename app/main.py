from __future__ import annotations

import os
import re
import socket
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote_plus

import dns.resolver
import phonenumbers
import requests
from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from phonenumbers import PhoneNumberFormat, PhoneNumberType

APP_NAME = "Global OSINT Scanner"
REQUEST_TIMEOUT = 8
USER_AGENT = "GlobalOSINTScanner/1.0 (authorized public-information research)"

app = FastAPI(title=APP_NAME, version="1.0.0")
app.mount("/static", StaticFiles(directory="app/static"), name="static")
templates = Jinja2Templates(directory="app/templates")

SESSION = requests.Session()
SESSION.headers.update({"User-Agent": USER_AGENT, "Accept": "application/json"})


def phone_type_name(number_type: int) -> str:
    mapping = {
        PhoneNumberType.MOBILE: "Mobile",
        PhoneNumberType.FIXED_LINE: "Fixed line",
        PhoneNumberType.FIXED_LINE_OR_MOBILE: "Fixed line or mobile",
        PhoneNumberType.TOLL_FREE: "Toll-free",
        PhoneNumberType.PREMIUM_RATE: "Premium rate",
        PhoneNumberType.SHARED_COST: "Shared cost",
        PhoneNumberType.VOIP: "VoIP",
        PhoneNumberType.PERSONAL_NUMBER: "Personal number",
        PhoneNumberType.PAGER: "Pager",
        PhoneNumberType.UAN: "UAN",
        PhoneNumberType.VOICEMAIL: "Voicemail",
        PhoneNumberType.UNKNOWN: "Unknown",
    }
    return mapping.get(number_type, "Unknown")


def scan_phone(raw: str, default_region: str = "ZZ") -> dict[str, Any]:
    result: dict[str, Any] = {
        "input": raw, "valid": False, "possible": False,
        "e164": None, "international": None, "national": None,
        "country": None, "country_code": None, "number_type": None,
        "carrier": None, "time_zones": [], "public_searches": [],
        "notes": [
            "Carrier labels and number type are numbering-plan metadata, not proof of the current subscriber.",
            "Number portability, reassignment, VoIP routing and stale databases can make metadata incomplete."
        ]
    }
    try:
        parsed = phonenumbers.parse(raw.strip(), None if raw.strip().startswith("+") else default_region)
        result["possible"] = phonenumbers.is_possible_number(parsed)
        result["valid"] = phonenumbers.is_valid_number(parsed)
        result["e164"] = phonenumbers.format_number(parsed, PhoneNumberFormat.E164)
        result["international"] = phonenumbers.format_number(parsed, PhoneNumberFormat.INTERNATIONAL)
        result["national"] = phonenumbers.format_number(parsed, PhoneNumberFormat.NATIONAL)
        result["country"] = phonenumbers.region_code_for_number(parsed)
        result["country_code"] = parsed.country_code
        result["number_type"] = phone_type_name(phonenumbers.number_type(parsed))
        from phonenumbers import carrier, timezone as phone_timezone
        result["carrier"] = carrier.name_for_number(parsed, "en") or "Not available"
        result["time_zones"] = list(phone_timezone.time_zones_for_number(parsed))
        q = result["e164"] or raw
        result["public_searches"] = [
            {"label": "Search exact number", "url": "https://www.google.com/search?q=" + quote_plus('"' + q + '"')},
            {"label": "Search number without spaces", "url": "https://www.google.com/search?q=" + quote_plus(q.replace(" ", ""))},
        ]
    except phonenumbers.NumberParseException as exc:
        result["error"] = f"Could not parse number: {exc}"
    return result


def safe_domain(email: str) -> str | None:
    if "@" not in email:
        return None
    domain = email.rsplit("@", 1)[1].strip().lower().rstrip(".")
    if not domain or len(domain) > 253 or not re.fullmatch(r"[a-z0-9.-]+", domain):
        return None
    if ".." in domain or domain.startswith("-") or domain.endswith("-"):
        return None
    return domain


def dns_records(domain: str, record_type: str) -> list[str]:
    try:
        answers = dns.resolver.resolve(domain, record_type, lifetime=4)
        return [str(answer).rstrip(".") for answer in answers]
    except Exception:
        return []


def lookup_rdap(domain: str) -> dict[str, Any]:
    url = f"https://rdap.org/domain/{quote_plus(domain)}"
    try:
        response = SESSION.get(url, timeout=REQUEST_TIMEOUT)
        if response.status_code == 404:
            return {"status": "No RDAP record found"}
        response.raise_for_status()
        data = response.json()
        events = data.get("events", [])
        selected_events = []
        for event in events:
            action = event.get("eventAction")
            date = event.get("eventDate")
            if action and date:
                selected_events.append({"action": action, "date": date})
        return {
            "status": "Retrieved",
            "registrar": next((e.get("vcardArray", [None, []])[1][0][3] for e in data.get("entities", [])
                               if e.get("roles") and "registrar" in e.get("roles")
                               and e.get("vcardArray") and len(e["vcardArray"]) > 1
                               and e["vcardArray"][1]), None),
            "events": selected_events[:8],
            "nameservers": [n.get("ldhName") for n in data.get("nameservers", []) if n.get("ldhName")],
            "handle": data.get("handle"),
        }
    except requests.RequestException as exc:
        return {"status": "RDAP lookup unavailable", "detail": str(exc)}
    except (ValueError, TypeError, IndexError):
        return {"status": "RDAP response could not be parsed"}


def scan_email(raw: str) -> dict[str, Any]:
    email = raw.strip()
    result: dict[str, Any] = {
        "input": email, "syntax_valid": False, "domain": None,
        "mx": [], "a": [], "aaaa": [], "txt": [],
        "spf": [], "dmarc": [], "rdap": None, "public_searches": [],
        "notes": [
            "This scanner does not attempt mailbox login, SMTP recipient probing or password resets.",
            "DNS records do not establish that a mailbox exists or that a person controls it.",
            "No breach database is queried unless you separately configure an authorized provider integration."
        ]
    }
    # Deliberately conservative syntax check; DNS is checked separately.
    if len(email) > 254 or not re.fullmatch(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+", email):
        result["error"] = "Email syntax does not match the scanner's accepted format."
        return result
    result["syntax_valid"] = True
    domain = safe_domain(email)
    result["domain"] = domain
    if not domain:
        result["error"] = "Domain could not be parsed safely."
        return result

    result["mx"] = dns_records(domain, "MX")
    result["a"] = dns_records(domain, "A")
    result["aaaa"] = dns_records(domain, "AAAA")
    txt = dns_records(domain, "TXT")
    result["txt"] = txt[:20]
    result["spf"] = [record for record in txt if record.lower().startswith("v=spf1")]
    result["dmarc"] = dns_records("_dmarc." + domain, "TXT")
    result["rdap"] = lookup_rdap(domain)
    result["public_searches"] = [
        {"label": "Search exact email", "url": "https://www.google.com/search?q=" + quote_plus('"' + email + '"')},
        {"label": "Search domain", "url": "https://www.google.com/search?q=" + quote_plus(domain)},
    ]
    result["mail_domain_configured"] = bool(result["mx"])
    return result


@app.get("/", response_class=HTMLResponse)
async def home(request: Request):
    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={
            "request": request,
            "report": None,
            "error": None,
            "phone_input": "",
            "email_input": ""
        }
    )


@app.post("/scan", response_class=HTMLResponse)
async def scan(request: Request, target_type: str = Form(...),
               phone: str = Form(""), email: str = Form(""),
               region: str = Form("ZZ")):
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "target_type": target_type,
        "phone": None,
        "email": None,
    }
    error = None
    if target_type in ("phone", "both"):
        if not phone.strip():
            error = "Enter a phone number for the selected scan type."
        else:
            report["phone"] = scan_phone(phone, region.upper() if region else "ZZ")
    if target_type in ("email", "both"):
        if not email.strip():
            error = "Enter an email address for the selected scan type."
        else:
            report["email"] = scan_email(email)
    if error:
        report = None
    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={
            "request": request,
            "report": report,
            "error": error,
            "phone_input": phone,
            "email_input": email
        }
    )

@app.get("/health")
async def health():
    return {"status": "ok", "app": APP_NAME, "version": "1.0.0"}
