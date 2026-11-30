// HTTP binding client: POST /sigpact with application/sigpact+cbor. node:https, optional private CA and mutual TLS.
import https from "node:https";
import http from "node:http";
import { MAX_MESSAGE_BYTES, SigpactError, decode } from "./canon.js";
import { CONTENT_TYPE } from "./envelope.js";

export type TlsOptions = { ca?: string | Buffer; cert?: string | Buffer; key?: string | Buffer };
/** Returns response bytes. Throws SigpactError for peer protocol errors, plain Error for transport failures (delivery unknown). */
export function post(base: string, body: Uint8Array, timeoutMs = 5000, tls: TlsOptions = {}): Promise<Uint8Array> {
  const url = new URL(base.replace(/\/$/, "") + "/sigpact");
  const mod = url.protocol === "https:" ? https : http;
  return new Promise((resolve, reject) => {
    const req = mod.request(url, { method: "POST", timeout: timeoutMs, headers: { "Content-Type": CONTENT_TYPE, "Content-Length": body.length }, ...(url.protocol === "https:" ? tls : {}) }, (res) => {
      const chunks: Buffer[] = [];
      let size = 0;
      res.on("data", (c: Buffer) => { size += c.length; if (size <= MAX_MESSAGE_BYTES + 1) chunks.push(c); else req.destroy(new Error("response too large")); });
      res.on("end", () => {
        const buf = new Uint8Array(Buffer.concat(chunks));
        if ((res.statusCode ?? 0) >= 400) {
          try { const v = decode(buf) as { code?: string; message?: string }; reject(new SigpactError(v.code ?? "E_REMOTE", v.message ?? "")); }
          catch { reject(new SigpactError("E_REMOTE", `HTTP ${res.statusCode}`)); }
        } else resolve(buf);
      });
    });
    req.on("timeout", () => req.destroy(new Error("timeout")));
    req.on("error", reject);
    req.end(Buffer.from(body));
  });
}
