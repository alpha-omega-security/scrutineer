import base64
import hashlib
import hmac
import json
import time

ALGORITHM = "HS256"


def _b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=")


def _unb64(text):
    return base64.urlsafe_b64decode(text + b"=" * (-len(text) % 4))


def _sign(key, signing_input):
    return hmac.new(key, signing_input, hashlib.sha256).digest()


def issue_token(key, claims, ttl=300, now=None):
    now = int(time.time() if now is None else now)
    header = _b64(json.dumps({"alg": ALGORITHM}, sort_keys=True).encode())
    payload = _b64(json.dumps(dict(claims, exp=now + ttl), sort_keys=True).encode())
    signing_input = header + b"." + payload
    return signing_input + b"." + _b64(_sign(key, signing_input))


def verify_token(key, token, now=None):
    """Return the claims of a token signed with key, or raise ValueError."""
    try:
        header, payload, signature = token.split(b".")
        supplied = _unb64(signature)
    except ValueError as exc:
        raise ValueError("malformed token") from exc
    if not hmac.compare_digest(supplied, _sign(key, header + b"." + payload)):
        raise ValueError("bad signature")
    if json.loads(_unb64(header)).get("alg") != ALGORITHM:
        raise ValueError("unsupported algorithm")
    claims = json.loads(_unb64(payload))
    now = int(time.time() if now is None else now)
    if claims.get("exp", 0) <= now:
        raise ValueError("expired")
    return claims
