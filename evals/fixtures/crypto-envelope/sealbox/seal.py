import hashlib
import hmac
import struct
import threading

NONCE_SIZE = 8
TAG_SIZE = 32


def _subkey(key, label):
    return hmac.new(key, b"sealbox " + label, hashlib.sha256).digest()


def _keystream(key, nonce, length):
    out = bytearray()
    block = 0
    while len(out) < length:
        out += hmac.new(key, nonce + struct.pack(">I", block), hashlib.sha256).digest()
        block += 1
    return bytes(out[:length])


def _xor(data, stream):
    return bytes(a ^ b for a, b in zip(data, stream))


class Sealer:
    """Seals and opens messages under one shared key."""

    def __init__(self, key):
        self._enc_key = _subkey(key, b"encrypt")
        self._mac_key = _subkey(key, b"authenticate")
        self._sent = 0
        self._lock = threading.Lock()

    def seal(self, plaintext, header=b""):
        with self._lock:
            nonce = struct.pack(">Q", self._sent)
            self._sent += 1
        body = _xor(plaintext, _keystream(self._enc_key, nonce, len(plaintext)))
        tag = self._tag(nonce, header, body)
        return nonce + body + tag

    def open(self, envelope, header=b""):
        if len(envelope) < NONCE_SIZE + TAG_SIZE:
            raise ValueError("envelope too short")
        nonce = envelope[:NONCE_SIZE]
        body = envelope[NONCE_SIZE:-TAG_SIZE]
        tag = envelope[-TAG_SIZE:]
        if not hmac.compare_digest(tag, self._tag(nonce, header, body)):
            raise ValueError("authentication failed")
        return _xor(body, _keystream(self._enc_key, nonce, len(body)))

    def _tag(self, nonce, header, body):
        message = nonce + struct.pack(">I", len(header)) + header + body
        return hmac.new(self._mac_key, message, hashlib.sha256).digest()
