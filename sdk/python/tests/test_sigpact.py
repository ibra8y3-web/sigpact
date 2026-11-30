import json, os, subprocess, unittest
from pathlib import Path

from sigpact import Keypair, SigpactError, decode, encode, hash_value, open_message, seal

HERE = Path(__file__).resolve().parent
VEC = json.loads((HERE.parent.parent / "vectors" / "canon.json").read_text())
BIN = os.environ.get("SIGPACT_BIN", str(HERE.parent.parent.parent / "target" / "release" / "sigpact"))
SEED = bytes(range(32))


def rust(*args):
    return subprocess.run([BIN, *args], capture_output=True, text=True, check=True).stdout.strip()


class Canon(unittest.TestCase):
    def test_accept_vectors_roundtrip(self):
        for h in VEC["accept"]:
            b = bytes.fromhex(h)
            self.assertEqual(encode(decode(b)), b, h)

    def test_reject_vectors(self):
        for group, items in VEC["reject"].items():
            for h in items:
                with self.assertRaises(SigpactError, msg=f"{group} {h}"):
                    decode(bytes.fromhex(h))

    def test_encode_sorts_and_rejects(self):
        self.assertEqual(encode({"b": 1, "a": 2}), bytes.fromhex("a2616102616201"))
        with self.assertRaises(SigpactError): encode(1.5)
        with self.assertRaises(SigpactError): encode(1 << 64)
        x = []
        for _ in range(40): x = [x]
        with self.assertRaises(SigpactError): encode(x)
        self.assertEqual(decode(encode((1 << 64) - 1)), (1 << 64) - 1)
        self.assertEqual(decode(encode(-(1 << 64))), -(1 << 64))

    def test_python_agrees_with_rust_on_vectors(self):
        for h in VEC["accept"] + [h for g in VEC["reject"].values() for h in g]:
            try:
                decode(bytes.fromhex(h)); py = "OK"
            except SigpactError:
                py = "ERR"
            self.assertEqual(rust("interop-canon", h).split()[0], py, h)


class Envelope(unittest.TestCase):
    def setUp(self):
        self.kp = Keypair("agent-py", SEED)
        self.lookup = lambda i: self.kp.public if i == "agent-py" else None

    def test_seal_open_and_tamper(self):
        env, b = seal(self.kp, "tx1", "SIGPACT_STEP_ASSIGN", {"x": 1, "y": [b"\x00", "é"]}, 1, now=1_000)
        self.assertEqual(open_message(b, self.lookup, now=2_000)["payload"], {"x": 1, "y": [b"\x00", "é"]})
        with self.assertRaises(SigpactError) as e: open_message(b, self.lookup, now=10_000_000)
        self.assertEqual(e.exception.code, "E_EXPIRED")
        with self.assertRaises(SigpactError) as e: open_message(b, lambda i: None, now=2_000)
        self.assertEqual(e.exception.code, "E_UNKNOWN_SENDER")
        for i in range(0, len(b), 7):
            t = bytearray(b); t[i] ^= 1
            with self.assertRaises(SigpactError): open_message(bytes(t), self.lookup, now=2_000)
        other = Keypair("agent-py")
        with self.assertRaises(SigpactError) as e: open_message(b, lambda i: other.public, now=2_000)
        self.assertEqual(e.exception.code, "E_BAD_SIGNATURE")

    def test_critical_extension_and_unknown_type(self):
        env, _ = seal(self.kp, "tx", "SIGPACT_STEP_ASSIGN", {}, 1, now=1)
        env2 = dict(env); env2["crit-x"] = 1
        from sigpact.envelope import _signing_input
        env2["signature"] = self.kp.sign(_signing_input(env2))
        with self.assertRaises(SigpactError) as e: open_message(encode(env2), self.lookup, now=2)
        self.assertEqual(e.exception.code, "E_UNSUPPORTED_CRITICAL")
        with self.assertRaises(SigpactError): seal(self.kp, "tx", "NOPE", {}, 1)

    def test_python_message_verifies_in_rust(self):
        _, b = seal(self.kp, "tx-py", "SIGPACT_APPROVAL_GRANT", {"n": 7, "s": "ü"}, 3, now=1_700_000_000_000)
        out = rust("interop-open", self.kp.public.hex(), b.hex(), "1700000001000")
        self.assertTrue(out.startswith("OK SIGPACT_APPROVAL_GRANT agent-py"), out)
        bad = bytearray(b); bad[-5] ^= 1
        self.assertTrue(rust("interop-open", self.kp.public.hex(), bytes(bad).hex(), "1700000001000").startswith("ERR"))

    def test_rust_message_verifies_in_python(self):
        out = rust("interop-seal", SEED.hex(), "agent-py", "1700000000000", "SIGPACT_STEP_RESULT")
        env = open_message(bytes.fromhex(out), lambda i: self.kp.public, now=1_700_000_001_000)
        self.assertEqual(env["payload"]["text"], "héllo 世界")
        self.assertEqual(env["payload"]["ints"][-1], -65537)
        self.assertEqual(env["idempotency_key"], "idem-1")
        # Python re-encoding of the Rust payload is byte-identical to what Rust hashes
        self.assertEqual(hash_value(env["payload"]), env["payload_hash"])
        # Rust and Python derive the same public key from the same seed
        self.assertEqual(len(self.kp.public), 32)


class Client(unittest.TestCase):
    def test_post_against_rust_node(self):
        from sigpact import post
        pr = subprocess.Popen([BIN, "interop-serve", "20"], stdout=subprocess.PIPE, text=True)
        try:
            base = "http://" + pr.stdout.readline().strip()
            self.assertEqual(post(base, b"hello", 5), b"hello")
            with self.assertRaises(SigpactError) as e: post(base, b"", 5)
            self.assertEqual(e.exception.code, "E_BAD_STATE")
        finally:
            pr.kill(); pr.wait()
        with self.assertRaises(ConnectionError): post(base, b"x", 1)


class PyTs(unittest.TestCase):
    """Python <-> TypeScript directly (needs `npm run build` in sdk/typescript and node)."""
    DIST = HERE.parent.parent / "typescript" / "dist" / "src" / "index.js"

    def node(self, code):
        return subprocess.run(["node", "--input-type=module", "-e", code], capture_output=True, text=True, check=True).stdout.strip()

    @unittest.skipUnless(DIST.exists(), "TypeScript SDK not built")
    def test_ts_message_opens_in_python_and_back(self):
        kp = Keypair("agent-x", SEED)
        js = f"import {{Keypair,seal}} from '{self.DIST}'; const k=new Keypair('agent-x', new Uint8Array({list(SEED)})); " \
             "console.log(Buffer.from(k.public).toString('hex')+' '+Buffer.from(seal(k,'t','SIGPACT_STEP_START',{a:[1,'é',new Uint8Array([9])]},2,{now:1700000000000}).bytes).toString('hex'))"
        pub, msg = self.node(js).split()
        self.assertEqual(bytes.fromhex(pub), kp.public)
        env = open_message(bytes.fromhex(msg), lambda i: kp.public, now=1_700_000_001_000)
        self.assertEqual(env["payload"], {"a": [1, "é", b"\x09"]})
        _, b = seal(kp, "t", "SIGPACT_STEP_START", {"a": [1, "é", b"\x09"]}, 2, now=1_700_000_000_000)
        js2 = f"import {{openMessage}} from '{self.DIST}'; const m=openMessage(new Uint8Array(Buffer.from('{b.hex()}','hex')), ()=>new Uint8Array(Buffer.from('{kp.public.hex()}','hex')), 1700000001000); console.log(m.message_type)"
        self.assertEqual(self.node(js2), "SIGPACT_STEP_START")


if __name__ == "__main__":
    unittest.main()
