"""Phone OSINT search-link builder.

This module does not scrape search engines or social networks. It generates
targeted public search URLs for an analyst to open, review, and document.
"""
from urllib.parse import quote_plus


def build_phone_osint(phone_e164: str) -> list[dict[str, str]]:
    number = (phone_e164 or "").strip()
    compact = number.replace(" ", "").replace("-", "")
    exact = f'"{number}"'
    queries = [
        ("General public mentions", exact, "Google"),
        ("Scam and spam reports", f'{exact} (spam OR scam OR fraud OR "caller report")', "Google"),
        ("Caller reputation references", f'{exact} (caller OR phone number review OR tellows OR shouldianswer)', "Google"),
        ("Public business listings", f'{exact} (business OR contact OR company)', "Google"),
        ("Public Facebook-indexed pages", f'site:facebook.com {exact}', "Google"),
        ("Public Instagram-indexed pages", f'site:instagram.com {exact}', "Google"),
        ("Public LinkedIn-indexed pages", f'site:linkedin.com {exact}', "Google"),
        ("Public Telegram-indexed pages", f'site:t.me {exact}', "Google"),
        ("Independent search engine", exact, "Bing"),
    ]
    links = []
    for label, query, engine in queries:
        base = "https://www.bing.com/search?q=" if engine == "Bing" else "https://www.google.com/search?q="
        links.append({
            "label": label,
            "category": engine,
            "url": base + quote_plus(query),
            "query": query,
        })
    # Also search the normalized compact number to catch differently formatted pages.
    links.append({
        "label": "Search number without separators",
        "category": "Google",
        "url": "https://www.google.com/search?q=" + quote_plus(f'"{compact}"'),
        "query": f'"{compact}"',
    })
    return links
