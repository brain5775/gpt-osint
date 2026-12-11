import base64, hashlib, hmac, os, secrets

def hash_password(password: str) -> str:
    salt=secrets.token_bytes(16); rounds=310000
    digest=hashlib.pbkdf2_hmac('sha256', password.encode(), salt, rounds)
    return f"pbkdf2_sha256${rounds}${base64.b64encode(salt).decode()}${base64.b64encode(digest).decode()}"
def verify_password(password: str, encoded: str) -> bool:
    try:
        scheme, rounds, salt, expected=encoded.split('$',3)
        if scheme!='pbkdf2_sha256': return False
        actual=hashlib.pbkdf2_hmac('sha256', password.encode(), base64.b64decode(salt), int(rounds))
        return hmac.compare_digest(actual, base64.b64decode(expected))
    except Exception: return False
def session_secret(): return os.getenv('SESSION_SECRET') or 'LOCAL-ONLY-CHANGE-THIS-SECRET-BEFORE-DEPLOYMENT'
