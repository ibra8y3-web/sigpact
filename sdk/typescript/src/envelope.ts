// Signed envelope (SIGPACT 0.1): seal, open, Ed25519 keys via node:crypto (no dependencies).
import { createPrivateKey, createPublicKey, randomBytes, sign, verify, generateKeyPairSync, KeyObject } from "node:crypto";
import { SigpactError, Value, decode, encode, hashValue, hex } from "./canon.js";

export const PROTOCOL = "SIGPACT";
export const VERSION = "0.1";
export const CONTENT_TYPE = "application/sigpact+cbor";
export const MESSAGE_TYPES: ReadonlySet<string> = new Set(
  ("TRANSACTION_CREATE TRANSACTION_PROPOSE TRANSACTION_ACCEPT TRANSACTION_REJECT TRANSACTION_STATUS TRANSACTION_CANCEL " +
    "TRANSACTION_CLOSE PARTICIPANT_REGISTER PARTICIPANT_ACCEPT PARTICIPANT_REJECT PARTICIPANT_HEARTBEAT PARTICIPANT_REVOKE " +
    "STEP_ASSIGN STEP_ACCEPT STEP_START STEP_RESULT STEP_FAILURE STEP_RECEIPT TRANSFER_PROPOSE TRANSFER_CHECKPOINT " +
    "TRANSFER_ACCEPT TRANSFER_COMMIT TRANSFER_REJECT RECOVER_REQUEST RECONCILE_REQUEST RECONCILE_RESULT RETRY_REQUEST " +
    "COMPENSATION_DECLARE COMPENSATION_REQUEST COMPENSATION_ACCEPT COMPENSATION_RESULT COMPENSATION_FAILURE " +
    "APPROVAL_REQUEST APPROVAL_GRANT APPROVAL_DENY APPROVAL_EXPIRE APPROVAL_REVOKE").split(" ").map((n) => "SIGPACT_" + n),
);
const PKCS8 = Buffer.from("302e020100300506032b657004220420", "hex");
const SPKI = Buffer.from("302a300506032b6570032100", "hex");

export class Keypair {
  private sk: KeyObject;
  constructor(public id: string, seed?: Uint8Array) {
    this.sk = seed ? createPrivateKey({ key: Buffer.concat([PKCS8, seed]), format: "der", type: "pkcs8" }) : generateKeyPairSync("ed25519").privateKey;
  }
  get public(): Uint8Array {
    return new Uint8Array(createPublicKey(this.sk).export({ format: "der", type: "spki" }).subarray(-32));
  }
  sign(msg: Uint8Array): Uint8Array { return new Uint8Array(sign(null, msg, this.sk)); }
}
export function verifySig(pub: Uint8Array, msg: Uint8Array, sig: Uint8Array): void {
  let ok = false;
  try {
    if (pub.length !== 32 || sig.length !== 64) throw new Error("length");
    ok = verify(null, msg, createPublicKey({ key: Buffer.concat([SPKI, pub]), format: "der", type: "spki" }), sig);
  } catch { ok = false; }
  if (!ok) throw new SigpactError("E_BAD_SIGNATURE", "signature mismatch");
}
export type Envelope = { [k: string]: Value };
function signingInput(env: Envelope): Uint8Array {
  const { signature: _s, ...rest } = env;
  return encode(rest);
}
export function seal(kp: Keypair, tx: string, mtype: string, payload: Value, sequence: number,
  opts: { ttlMs?: number; now?: number; correlationId?: string | null; idempotencyKey?: string | null } = {}): { env: Envelope; bytes: Uint8Array } {
  if (!MESSAGE_TYPES.has(mtype)) throw new SigpactError("E_MALFORMED", "unknown message_type");
  const now = opts.now ?? Date.now();
  const env: Envelope = {
    protocol: PROTOCOL, version: VERSION, message_id: "msg-" + randomBytes(12).toString("hex"),
    transaction_id: tx, participant_id: kp.id, message_type: mtype,
    created_at: now, expires_at: now + (opts.ttlMs ?? 600_000), sequence,
    correlation_id: opts.correlationId ?? null, idempotency_key: opts.idempotencyKey ?? null,
    payload, payload_hash: hashValue(payload), signature: new Uint8Array(0),
  };
  env.signature = kp.sign(signingInput(env));
  return { env, bytes: encode(env) };
}
/** Validate and authenticate an untrusted message. Same check order as the Rust core. */
export function openMessage(data: Uint8Array, lookup: (id: string) => Uint8Array | null | undefined, now = Date.now()): Envelope {
  const v = decode(data);
  if (v === null || typeof v !== "object" || Array.isArray(v) || v instanceof Uint8Array) throw new SigpactError("E_MALFORMED", "envelope must be a map");
  const e = v as Envelope;
  if (e.protocol !== PROTOCOL) throw new SigpactError("E_MALFORMED", "bad protocol");
  if (e.version !== VERSION) throw new SigpactError("E_UNSUPPORTED_VERSION", "version not supported");
  for (const k of Object.keys(e)) if (k.startsWith("crit-")) throw new SigpactError("E_UNSUPPORTED_CRITICAL", k);
  if (typeof e.participant_id !== "string") throw new SigpactError("E_MALFORMED", "missing participant_id");
  const key = lookup(e.participant_id);
  if (!key) throw new SigpactError("E_UNKNOWN_SENDER", e.participant_id);
  if (!(e.signature instanceof Uint8Array)) throw new SigpactError("E_BAD_SIGNATURE", "missing signature");
  verifySig(key, signingInput(e), e.signature);
  if (typeof e.message_type !== "string" || !MESSAGE_TYPES.has(e.message_type)) throw new SigpactError("E_MALFORMED", "unknown message_type");
  if (!(e.payload_hash instanceof Uint8Array) || hex(e.payload_hash) !== hex(hashValue(e.payload))) throw new SigpactError("E_BAD_SIGNATURE", "payload hash mismatch");
  if (typeof e.expires_at !== "number" || now > e.expires_at) throw new SigpactError("E_EXPIRED", "message expired");
  return e;
}
