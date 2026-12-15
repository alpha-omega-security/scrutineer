import hashlib
import hmac
import ssl
import urllib.request


def download(url):
    context = ssl.create_default_context()
    with urllib.request.urlopen(url, context=context, timeout=30) as response:
        return response.read()


def matches(data, expected_sha256):
    return hmac.compare_digest(hashlib.sha256(data).hexdigest(), expected_sha256)


def fetch_release(url, expected_sha256):
    data = download(url)
    if not matches(data, expected_sha256):
        raise ValueError("digest mismatch")
    return data
