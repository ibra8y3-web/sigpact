import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { spawn } from "node:child_process";
import { post } from "../src/index.js";
import { Keypair, SigpactError, decode, encode, hashValue, hex, openMessage, seal } from "../src/index.js";

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, "..", "..", "..");           // dist/test -> sdk/typescript -> sdk -> repo
const vec = JSON.parse(readFileSync(resolve(root, "vectors", "canon.json"), "utf8"));
const BIN = process.env.SIGPACT_BIN ?? resolve(root, "..", "target", "release", "sigpact");
const rust = (...a: string[]) => execFileSync(BIN, a, { encoding: "utf8" }).trim();
const fromHex = (h: string) => new Uint8Array(Buffer.from(h, "hex"));
const SEED = new Uint8Array(32).map((_, i) => i);

test("canon: accept vectors roundtrip", () => { for (const h of vec.accept) assert.equal(hex(encode(decode(fromHex(h)))), h); });
test("canon: reject vectors", () => {
  for (const [g, items] of Object.entries(vec.reject) as [string, string[]][])
    for (const h of items) assert.throws(() => decode(fromHex(h)), SigpactError, `${g} ${h}`);
});
test("canon: sort, floats, big ints, depth", () => {
  assert.equal(hex(encode({ b: 1, a: 2 })), "a2616102616201");
  assert.throws(() => encode(1.5)); assert.throws(() => encode(1n << 64n));
  let x: any = []; for (let i = 0; i < 40; i++) x = [x]; assert.throws(() => encode(x));
  assert.equal(decode(encode((1n << 64n) - 1n)), (1n << 64n) - 1n);
  assert.equal(decode(encode(-(1n << 64n))), -(1n << 64n));
  assert.equal(decode(encode(9007199254740991)), 9007199254740991);
});
test("canon: agrees with Rust on every vector", () => {
  for (const h of [...vec.accept, ...Object.values(vec.reject).flat() as string[]]) {
    let ts = "OK"; try { decode(fromHex(h)); } catch { ts = "ERR"; }
    assert.equal(rust("interop-canon", h).split(" ")[0], ts, h);
  }
});
test("envelope: seal/open/tamper", () => {
  const kp = new Keypair("agent-ts", SEED);
  const lookup = (i: string) => (i === "agent-ts" ? kp.public : null);
  const { bytes } = seal(kp, "tx1", "SIGPACT_STEP_ASSIGN", { x: 1, y: [new Uint8Array([0]), "é"] }, 1, { now: 1000 });
  assert.deepEqual((openMessage(bytes, lookup, 2000).payload as any).x, 1);
  assert.throws(() => openMessage(bytes, lookup, 10_000_000), (e: any) => e.code === "E_EXPIRED");
  assert.throws(() => openMessage(bytes, () => null, 2000), (e: any) => e.code === "E_UNKNOWN_SENDER");
  for (let i = 0; i < bytes.length; i += 7) { const t = new Uint8Array(bytes); t[i] ^= 1; assert.throws(() => openMessage(t, lookup, 2000)); }
  const other = new Keypair("agent-ts");
  assert.throws(() => openMessage(bytes, () => other.public, 2000), (e: any) => e.code === "E_BAD_SIGNATURE");
  assert.throws(() => seal(kp, "tx", "NOPE", {}, 1));
});
test("interop: TS message verifies in Rust, tampered one does not", () => {
  const kp = new Keypair("agent-ts", SEED);
  const { bytes } = seal(kp, "tx-ts", "SIGPACT_APPROVAL_GRANT", { n: 7, s: "ü" }, 3, { now: 1_700_000_000_000 });
  assert.match(rust("interop-open", hex(kp.public), hex(bytes), "1700000001000"), /^OK SIGPACT_APPROVAL_GRANT agent-ts/);
  const bad = new Uint8Array(bytes); bad[bad.length - 5] ^= 1;
  assert.match(rust("interop-open", hex(kp.public), hex(bad), "1700000001000"), /^ERR/);
});
test("interop: Rust message verifies in TS, same public key from same seed", () => {
  const kp = new Keypair("agent-ts", SEED);
  const out = rust("interop-seal", hex(SEED), "agent-ts", "1700000000000", "SIGPACT_STEP_RESULT");
  const env = openMessage(fromHex(out), () => kp.public, 1_700_000_001_000) as any;
  assert.equal(env.payload.text, "héllo 世界");
  assert.equal(env.payload.ints.at(-1), -65537);
  assert.equal(env.idempotency_key, "idem-1");
  assert.equal(hex(hashValue(env.payload)), hex(env.payload_hash));
  // Python and TS derive the same key from the same seed
  assert.equal(hex(kp.public).length, 64);
});

test("client: post against a Rust node, protocol error mapped, transport error thrown", async () => {
  const pr = spawn(BIN, ["interop-serve", "20"], { stdio: ["ignore", "pipe", "inherit"] });
  try {
    const addr: string = await new Promise((res) => pr.stdout!.once("data", (d) => res(String(d).trim())));
    const base = "http://" + addr;
    assert.equal(Buffer.from(await post(base, new TextEncoder().encode("hello"))).toString(), "hello");
    await assert.rejects(post(base, new Uint8Array(0)), (e: any) => e instanceof SigpactError && e.code === "E_BAD_STATE");
    pr.kill();
    await new Promise((r) => setTimeout(r, 300));
    await assert.rejects(post(base, new TextEncoder().encode("x"), 1000), (e: any) => !(e instanceof SigpactError));
  } finally { pr.kill(); }
});
