"""COSE_Sign1 interop: Rust core <-> pycose (an independent third-party COSE implementation)."""
import os, subprocess, unittest
from pathlib import Path

try:
    from pycose.messages import Sign1Message
    from pycose.keys import OKPKey
    from pycose.keys.curves import Ed25519
    from pycose.headers import Algorithm, KID, ContentType
    from pycose.algorithms import EdDSA
    HAVE = True
except ImportError:
    HAVE = False
from sigpact import Keypair, seal, open_message

HERE = Path(__file__).resolve().parent
BIN = os.environ.get("SIGPACT_BIN", str(HERE.parent.parent.parent / "target" / "release" / "sigpact"))
SEED = bytes(range(32))


def rust(*a):
    return subprocess.run([BIN, *a], capture_output=True, text=True, check=True).stdout.strip()


@unittest.skipUnless(HAVE, "pip install pycose")
class Cose(unittest.TestCase):
    def key(self):
        kp = Keypair("agent-c", SEED)
        k = OKPKey(crv=Ed25519, d=SEED, x=kp.public, optional_params={"KID": b"agent-c"})
        return kp, k

    def test_rust_wrapped_envelope_verifies_in_pycose(self):
        kp, k = self.key()
        _, env = seal(kp, "tx", "SIGPACT_STEP_START", {"a": 1}, 1, now=1_700_000_000_000)
        out = bytes.fromhex(rust("interop-cose-wrap", SEED.hex(), "agent-c", env.hex()))
        m = Sign1Message.decode(out)
        m.key = k
        self.assertTrue(m.verify_signature())
        self.assertEqual(m.payload, env)
        self.assertEqual(m.phdr[KID], b"agent-c")
        self.assertEqual(m.phdr[ContentType], "application/sigpact+cbor")
        # and the inner SIGPACT envelope still opens natively
        self.assertEqual(open_message(m.payload, lambda i: kp.public, now=1_700_000_001_000)["payload"], {"a": 1})

    def test_pycose_message_verifies_in_rust_and_tamper_fails(self):
        kp, k = self.key()
        _, env = seal(kp, "tx", "SIGPACT_STEP_START", {"a": 1}, 1, now=1_700_000_000_000)
        m = Sign1Message(phdr={Algorithm: EdDSA, KID: b"agent-c"}, payload=env)
        m.key = k
        enc = m.encode()
        self.assertEqual(rust("interop-cose-unwrap", kp.public.hex(), enc.hex()), f"OK agent-c {env.hex()}")
        bad = bytearray(enc); bad[-3] ^= 1
        self.assertTrue(rust("interop-cose-unwrap", kp.public.hex(), bytes(bad).hex()).startswith("ERR"))
        other = Keypair("x").public
        self.assertTrue(rust("interop-cose-unwrap", other.hex(), enc.hex()).startswith("ERR"))


if __name__ == "__main__":
    unittest.main()
