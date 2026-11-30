// Canonical CBOR for SIGPACT 0.1 (RFC 8949 deterministic encoding, restricted profile).
// No floats, no tags, definite lengths, shortest forms, map keys sorted by encoded bytes, no duplicate keys.
// Values: null, boolean, number (safe integer), bigint, string, Uint8Array, arrays, plain objects with text keys.
// SDK profile limit: map keys must be text (the Rust core and the Python SDK accept more).
import { createHash } from "node:crypto";

export const MAX_MESSAGE_BYTES = 1 << 20;
export const MAX_DEPTH = 32;
export type Value = null | boolean | number | bigint | string | Uint8Array | Value[] | { [k: string]: Value };

export class SigpactError extends Error {
  constructor(public code: string, public msg = "") {
    super(`${code}: ${msg}`);
  }
}
const U64 = (1n << 64n) - 1n;

function head(major: number, n: bigint): Uint8Array {
  if (n < 24n) return Uint8Array.of((major << 5) | Number(n));
  for (const [ai, size] of [[24, 1], [25, 2], [26, 4], [27, 8]] as const) {
    if (n < 1n << BigInt(8 * size)) {
      const out = new Uint8Array(1 + size);
      out[0] = (major << 5) | ai;
      let x = n;
      for (let i = size; i >= 1; i--) { out[i] = Number(x & 0xffn); x >>= 8n; }
      return out;
    }
  }
  throw new SigpactError("E_MALFORMED", "integer out of range");
}
function cat(parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((a, p) => a + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}
function cmp(a: Uint8Array, b: Uint8Array): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) if (a[i] !== b[i]) return a[i] - b[i];
  return a.length - b.length;
}
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");

export function encode(v: Value, depth = 0): Uint8Array {
  if (depth > MAX_DEPTH) throw new SigpactError("E_TOO_DEEP", "nesting too deep");
  if (v === null) return Uint8Array.of(0xf6);
  if (v === true) return Uint8Array.of(0xf5);
  if (v === false) return Uint8Array.of(0xf4);
  if (typeof v === "number") {
    if (!Number.isSafeInteger(v)) throw new SigpactError("E_MALFORMED", "floats not allowed in SIGPACT 0.1 (use bigint above 2^53)");
    v = BigInt(v);
  }
  if (typeof v === "bigint") {
    if (v >= 0n) { if (v > U64) throw new SigpactError("E_MALFORMED", "integer out of range"); return head(0, v); }
    if (v < -(1n << 64n)) throw new SigpactError("E_MALFORMED", "integer out of range");
    return head(1, -1n - v);
  }
  if (v instanceof Uint8Array) return cat([head(2, BigInt(v.length)), v]);
  if (typeof v === "string") { const b = new TextEncoder().encode(v); return cat([head(3, BigInt(b.length)), b]); }
  if (Array.isArray(v)) return cat([head(4, BigInt(v.length)), ...v.map((x) => encode(x, depth + 1))]);
  if (typeof v === "object") {
    const items = Object.entries(v).map(([k, x]) => [encode(k, depth + 1), encode(x as Value, depth + 1)] as const);
    items.sort((a, b) => cmp(a[0], b[0])); // keys are unique JS properties; sorting by encoded bytes matches the Rust core
    return cat([head(5, BigInt(items.length)), ...items.flatMap(([k, x]) => [k, x])]);
  }
  throw new SigpactError("E_MALFORMED", `unsupported type ${typeof v}`);
}

function read(b: Uint8Array, i: number, depth: number): [Value, number] {
  if (depth > MAX_DEPTH) throw new SigpactError("E_TOO_DEEP", "nesting too deep");
  if (i >= b.length) throw new SigpactError("E_MALFORMED", "truncated");
  const ib = b[i++];
  const major = ib >> 5, ai = ib & 31;
  if (major === 7) {
    if (ai === 20) return [false, i];
    if (ai === 21) return [true, i];
    if (ai === 22) return [null, i];
    throw new SigpactError("E_MALFORMED", "floats/simple values not allowed");
  }
  if (major === 6) throw new SigpactError("E_MALFORMED", "tags not allowed in SIGPACT 0.1");
  let n: bigint;
  if (ai < 24) n = BigInt(ai);
  else if (ai <= 27) {
    const size = 1 << (ai - 24);
    if (i + size > b.length) throw new SigpactError("E_MALFORMED", "truncated");
    n = 0n;
    for (let k = 0; k < size; k++) n = (n << 8n) | BigInt(b[i + k]);
    i += size;
  } else throw new SigpactError("E_MALFORMED", "indefinite length not allowed");
  const small = (x: bigint): Value => (x >= BigInt(Number.MIN_SAFE_INTEGER) && x <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(x) : x);
  if (major === 0) return [small(n), i];
  if (major === 1) return [small(-1n - n), i];
  if (n > BigInt(b.length)) throw new SigpactError("E_MALFORMED", "bad length");
  const len = Number(n);
  if (major === 2 || major === 3) {
    if (i + len > b.length) throw new SigpactError("E_MALFORMED", "truncated");
    const raw = b.slice(i, i + len);
    i += len;
    if (major === 2) return [raw, i];
    try { return [new TextDecoder("utf-8", { fatal: true }).decode(raw), i]; } catch { throw new SigpactError("E_MALFORMED", "invalid utf-8"); }
  }
  if (major === 4) {
    const out: Value[] = [];
    for (let k = 0; k < len; k++) { const [x, j] = read(b, i, depth + 1); out.push(x); i = j; }
    return [out, i];
  }
  const obj: { [k: string]: Value } = Object.create(null);
  for (let k = 0; k < len; k++) {
    const [key, j] = read(b, i, depth + 1);
    const [x, j2] = read(b, j, depth + 1);
    i = j2;
    if (typeof key !== "string") throw new SigpactError("E_MALFORMED", "unsupported map key type (text keys only in this SDK)");
    if (key in obj) throw new SigpactError("E_MALFORMED", "duplicate map key");
    obj[key] = x;
  }
  return [obj, i];
}

/** Decode untrusted bytes: size limit, no trailing data, canonical form only. */
export function decode(input: Uint8Array): Value {
  const b = new Uint8Array(input);
  if (b.length > MAX_MESSAGE_BYTES) throw new SigpactError("E_TOO_LARGE", `${b.length} bytes`);
  const [v, i] = read(b, 0, 0);
  if (i !== b.length) throw new SigpactError("E_MALFORMED", "trailing bytes");
  if (hex(encode(v)) !== hex(b)) throw new SigpactError("E_MALFORMED", "non-canonical encoding");
  return v;
}
export const sha256 = (b: Uint8Array): Uint8Array => new Uint8Array(createHash("sha256").update(b).digest());
export const hashValue = (v: Value): Uint8Array => sha256(encode(v));
export { hex };
