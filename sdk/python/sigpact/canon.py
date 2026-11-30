"""Canonical CBOR for SIGPACT 0.1: RFC 8949 deterministic encoding, restricted profile.
No floats, no tags, definite lengths, shortest integer/length forms, map keys sorted by encoded bytes, no duplicate keys.
Values: None, bool, int, str, bytes, list, dict. Pure standard library."""
import hashlib

MAX_MESSAGE_BYTES = 1 << 20
MAX_DEPTH = 32


class SigpactError(Exception):
    def __init__(self, code, msg=""):
        super().__init__(f"{code}: {msg}")
        self.code = code
        self.msg = msg


def _head(major, n):
    if n < 24:
        return bytes([major << 5 | n])
    for ai, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if n < 1 << (8 * size):
            return bytes([major << 5 | ai]) + n.to_bytes(size, "big")
    raise SigpactError("E_MALFORMED", "integer out of range")


def encode(v, depth=0):
    """Encode to canonical bytes (also validates: depth, no floats/tags, no duplicate keys)."""
    if depth > MAX_DEPTH:
        raise SigpactError("E_TOO_DEEP", "nesting too deep")
    if v is None:
        return b"\xf6"
    if v is True:
        return b"\xf5"
    if v is False:
        return b"\xf4"
    if isinstance(v, int):
        if v >= 0:
            if v >= 1 << 64:
                raise SigpactError("E_MALFORMED", "integer out of range")
            return _head(0, v)
        if v < -(1 << 64):
            raise SigpactError("E_MALFORMED", "integer out of range")
        return _head(1, -1 - v)
    if isinstance(v, float):
        raise SigpactError("E_MALFORMED", "floats not allowed in SIGPACT 0.1")
    if isinstance(v, (bytes, bytearray)):
        return _head(2, len(v)) + bytes(v)
    if isinstance(v, str):
        b = v.encode("utf-8")
        return _head(3, len(b)) + b
    if isinstance(v, (list, tuple)):
        return _head(4, len(v)) + b"".join(encode(x, depth + 1) for x in v)
    if isinstance(v, dict):
        items = sorted(((encode(k, depth + 1), encode(x, depth + 1)) for k, x in v.items()), key=lambda kv: kv[0])
        for a, b in zip(items, items[1:]):
            if a[0] == b[0]:
                raise SigpactError("E_MALFORMED", "duplicate map key")
        return _head(5, len(items)) + b"".join(k + x for k, x in items)
    raise SigpactError("E_MALFORMED", f"unsupported type {type(v).__name__}")


def _read(b, i, depth):
    if depth > MAX_DEPTH:
        raise SigpactError("E_TOO_DEEP", "nesting too deep")
    if i >= len(b):
        raise SigpactError("E_MALFORMED", "truncated")
    ib = b[i]
    major, ai = ib >> 5, ib & 31
    i += 1
    if major == 7:
        if ai == 20:
            return False, i
        if ai == 21:
            return True, i
        if ai == 22:
            return None, i
        raise SigpactError("E_MALFORMED", "floats/simple values not allowed")
    if major == 6:
        raise SigpactError("E_MALFORMED", "tags not allowed in SIGPACT 0.1")
    if ai < 24:
        n = ai
    elif 24 <= ai <= 27:
        size = 1 << (ai - 24)
        if i + size > len(b):
            raise SigpactError("E_MALFORMED", "truncated")
        n = int.from_bytes(b[i:i + size], "big")
        i += size
    else:
        raise SigpactError("E_MALFORMED", "indefinite length not allowed")
    if major == 0:
        return n, i
    if major == 1:
        return -1 - n, i
    if major in (2, 3):
        if i + n > len(b):
            raise SigpactError("E_MALFORMED", "truncated")
        raw = bytes(b[i:i + n])
        i += n
        if major == 2:
            return raw, i
        try:
            return raw.decode("utf-8"), i
        except UnicodeDecodeError:
            raise SigpactError("E_MALFORMED", "invalid utf-8")
    if n > len(b):  # an array/map cannot have more elements than there are bytes
        raise SigpactError("E_MALFORMED", "bad length")
    if major == 4:
        out = []
        for _ in range(n):
            x, i = _read(b, i, depth + 1)
            out.append(x)
        return out, i
    out = {}
    for _ in range(n):
        k, i = _read(b, i, depth + 1)
        x, i = _read(b, i, depth + 1)
        if isinstance(k, (list, dict)):
            raise SigpactError("E_MALFORMED", "unsupported map key type")
        if k in out:
            raise SigpactError("E_MALFORMED", "duplicate map key")
        out[k] = x
    return out, i


def decode(b):
    """Decode untrusted bytes: size limit, no trailing data, and only the canonical byte form is accepted
    (one logical message has exactly one encoding, so a relay cannot re-encode a signed message)."""
    b = bytes(b)
    if len(b) > MAX_MESSAGE_BYTES:
        raise SigpactError("E_TOO_LARGE", f"{len(b)} bytes")
    v, i = _read(b, 0, 0)
    if i != len(b):
        raise SigpactError("E_MALFORMED", "trailing bytes")
    if encode(v) != b:
        raise SigpactError("E_MALFORMED", "non-canonical encoding")
    return v


def sha256(b):
    return hashlib.sha256(b).digest()


def hash_value(v):
    return sha256(encode(v))
