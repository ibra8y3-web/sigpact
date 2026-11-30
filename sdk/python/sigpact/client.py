"""HTTP binding client: POST /sigpact with application/sigpact+cbor. Standard library only (urllib + ssl)."""
import ssl
import urllib.error
import urllib.request

from .canon import MAX_MESSAGE_BYTES, SigpactError, decode
from .envelope import CONTENT_TYPE


def ssl_context(ca_pem=None, client_cert=None, client_key=None):
    """TLS context: system roots plus optional private CA (PEM text), optional client certificate files for mutual TLS."""
    ctx = ssl.create_default_context()
    if ca_pem:
        ctx.load_verify_locations(cadata=ca_pem)
    if client_cert:
        ctx.load_cert_chain(client_cert, client_key)
    return ctx


def post(base, body, timeout=5.0, context=None):
    """Returns the response bytes. Raises SigpactError('E_REMOTE_*', ...) for peer protocol errors and
    ConnectionError for transport failures (the request may or may not have been delivered)."""
    req = urllib.request.Request(base.rstrip("/") + "/sigpact", data=body, headers={"Content-Type": CONTENT_TYPE}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=context) as r:
            return r.read(MAX_MESSAGE_BYTES + 1)
    except urllib.error.HTTPError as e:
        raw = e.read(4096)
        try:
            v = decode(raw)
            raise SigpactError(v.get("code", "E_REMOTE"), v.get("message", ""))
        except SigpactError as inner:
            if inner.code.startswith("E_") and inner.code != "E_MALFORMED":
                raise
            raise SigpactError("E_REMOTE", f"HTTP {e.code}")
    except (urllib.error.URLError, OSError) as e:
        raise ConnectionError(str(e))
