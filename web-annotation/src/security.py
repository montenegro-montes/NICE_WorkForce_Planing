"""Server-only identity derivation, request signing, and password verification."""
import hashlib
import hmac
import json
import re
import secrets
import time


def new_recovery_code():
    return secrets.token_urlsafe(32)


def identity(secret, code=None, issuer=None, subject=None):
    if len(secret) < 32:
        raise ValueError("The anonymization secret must contain at least 32 characters.")
    if subject is not None:
        if not issuer or not subject:
            raise ValueError("OIDC issuer and subject are required.")
        value = json.dumps(["oidc", issuer, subject], separators=(",", ":"))
    else:
        if not code or not re.fullmatch(r"[A-Za-z0-9_-]{43}", code):
            raise ValueError("Enter a valid 43-character recovery code.")
        value = "public:" + code
    return hmac.new(secret.encode(), value.encode(), hashlib.sha256).hexdigest()


def signed_request(secret, action, identifier, group, data):
    request_text = json.dumps({"action": action, "identifier": identifier, "group": group,
                               "expires": int(time.time()) + 120, "data": data},
                              sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    signature = hmac.new(secret.encode(), request_text.encode(), hashlib.sha256).hexdigest()
    return {"request_text": request_text, "signature": signature}


def password_hash(password):
    salt = secrets.token_hex(16)
    digest = hashlib.scrypt(password.encode(), salt=salt.encode(), n=16384, r=8, p=1).hex()
    return f"scrypt${salt}${digest}"


def verify_password(password, encoded):
    try:
        kind, salt, expected = encoded.split("$")
        if kind != "scrypt" or len(salt) != 32 or len(expected) != 128:
            return False
        actual = hashlib.scrypt(password.encode(), salt=salt.encode(), n=16384, r=8, p=1).hex()
        return hmac.compare_digest(actual, expected)
    except (ValueError, AttributeError):
        return False
