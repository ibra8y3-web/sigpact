"""Signed envelope (SIGPACT 0.1): seal, open, Ed25519 keys. Needs the `cryptography` package for Ed25519."""
import os
import time
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .canon import SigpactError, decode, encode, hash_value

PROTOCOL = "SIGPACT"
VERSION = "0.1"
SUPPORTED_VERSIONS = ("0.1",)
CONTENT_TYPE = "application/sigpact+cbor"
MESSAGE_TYPES = frozenset(
    "SIGPACT_" + n for n in (
        "TRANSACTION_CREATE TRANSACTION_PROPOSE TRANSACTION_ACCEPT TRANSACTION_REJECT TRANSACTION_STATUS TRANSACTION_CANCEL "
        "TRANSACTION_CLOSE PARTICIPANT_REGISTER PARTICIPANT_ACCEPT PARTICIPANT_REJECT PARTICIPANT_HEARTBEAT PARTICIPANT_REVOKE "
        "STEP_ASSIGN STEP_ACCEPT STEP_START STEP_RESULT STEP_FAILURE STEP_RECEIPT TRANSFER_PROPOSE TRANSFER_CHECKPOINT "
        "TRANSFER_ACCEPT TRANSFER_COMMIT TRANSFER_REJECT RECOVER_REQUEST RECONCILE_REQUEST RECONCILE_RESULT RETRY_REQUEST "
        "COMPENSATION_DECLARE COMPENSATION_REQUEST COMPENSATION_ACCEPT COMPENSATION_RESULT COMPENSATION_FAILURE "
        "APPROVAL_REQUEST APPROVAL_GRANT APPROVAL_DENY APPROVAL_EXPIRE APPROVAL_REVOKE").split()
)


class Keypair:
    def __init__(self, participant_id, seed=None):
        self.id = participant_id
        self._sk = Ed25519PrivateKey.from_private_bytes(seed) if seed is not None else Ed25519PrivateKey.generate()

    @property
    def seed(self):
        return self._sk.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())

    @property
    def public(self):
        return self._sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

    def sign(self, msg):
        return self._sk.sign(msg)


def verify_sig(public, msg, sig):
    try:
        Ed25519PublicKey.from_public_bytes(bytes(public)).verify(bytes(sig), msg)
    except (InvalidSignature, ValueError):
        raise SigpactError("E_BAD_SIGNATURE", "signature mismatch")


def _signing_input(env):
    return encode({k: v for k, v in env.items() if k != "signature"})


def now_ms():
    return int(time.time() * 1000)


def seal(kp, tx, mtype, payload, sequence, ttl_ms=600_000, now=None, correlation_id=None, idempotency_key=None):
    """Build, sign and canonically encode an envelope. Returns (envelope dict, bytes)."""
    if mtype not in MESSAGE_TYPES:
        raise SigpactError("E_MALFORMED", "unknown message_type")
    now = now_ms() if now is None else now
    env = {
        "protocol": PROTOCOL, "version": VERSION, "message_id": "msg-" + os.urandom(12).hex(),
        "transaction_id": tx, "participant_id": kp.id, "message_type": mtype,
        "created_at": now, "expires_at": now + ttl_ms, "sequence": sequence,
        "correlation_id": correlation_id, "idempotency_key": idempotency_key,
        "payload": payload, "payload_hash": hash_value(payload), "signature": b"",
    }
    env["signature"] = kp.sign(_signing_input(env))
    return env, encode(env)


def open_message(data, lookup, now=None):
    """Validate and authenticate an untrusted message. `lookup(participant_id) -> public key bytes or None`.
    Same order as the Rust core: canonical form, protocol+version, critical extensions, sender key, signature, payload hash, expiry."""
    v = decode(data)
    if not isinstance(v, dict):
        raise SigpactError("E_MALFORMED", "envelope must be a map")
    if v.get("protocol") != PROTOCOL:
        raise SigpactError("E_MALFORMED", "bad protocol")
    if v.get("version") not in SUPPORTED_VERSIONS:
        raise SigpactError("E_UNSUPPORTED_VERSION", "version not supported")
    for k in v:
        if isinstance(k, str) and k.startswith("crit-"):
            raise SigpactError("E_UNSUPPORTED_CRITICAL", k)
    sender = v.get("participant_id")
    if not isinstance(sender, str):
        raise SigpactError("E_MALFORMED", "missing participant_id")
    key = lookup(sender)
    if key is None:
        raise SigpactError("E_UNKNOWN_SENDER", sender)
    sig = v.get("signature")
    if not isinstance(sig, bytes):
        raise SigpactError("E_BAD_SIGNATURE", "missing signature")
    verify_sig(key, _signing_input(v), sig)
    if v.get("message_type") not in MESSAGE_TYPES:
        raise SigpactError("E_MALFORMED", "unknown message_type")
    if v.get("payload_hash") != hash_value(v.get("payload")):
        raise SigpactError("E_BAD_SIGNATURE", "payload hash mismatch")
    now = now_ms() if now is None else now
    exp = v.get("expires_at")
    if not isinstance(exp, int) or now > exp:
        raise SigpactError("E_EXPIRED", "message expired")
    return v
