import { ClientFactory, DefaultAgentCardResolver } from "@a2a-js/sdk/client";
import { verifyAgentCardSignature } from "@a2a-js/sdk";
import fs from "fs";
const dir = process.argv[2];
const base = "http://127.0.0.1:18080";
const card = await new DefaultAgentCardResolver().resolve(base);
console.log("card sigs", card.signatures?.length);
const jwk = await (await fetch(base + "/.well-known/sigpact-card-key.json")).json();
await verifyAgentCardSignature(async (kid) => { if (kid !== jwk.kid) throw new Error("kid"); return jwk; })(card);
console.log("card signature VERIFIED by TS SDK");
card.description += "x";
try { await verifyAgentCardSignature(async () => jwk)(card); console.log("TAMPER NOT DETECTED"); } catch (e) { console.log("tampered card rejected"); }
const c = await new ClientFactory().createFromUrl(base);
const msg = (b64, id) => ({ tenant: "", configuration: undefined, metadata: undefined, message: { messageId: id, contextId: "", taskId: "", role: 1, parts: [{ content: { $case: "raw", value: Buffer.from(b64, "base64") }, metadata: undefined, filename: "", mediaType: "application/sigpact+cbor" }], metadata: undefined, extensions: [], referenceTaskIds: [] } });
const rd = f => fs.readFileSync(dir + "/" + f, "utf8");
await c.sendMessage(msg(rd("create_3.b64"), "m3"));
let t = await c.cancelTask({ tenant: "", id: "interop-3", metadata: undefined }, { serviceParameters: { "X-Sigpact-Envelope": rd("cancel_3.b64") } });
console.log("cancel ->", t.status.state);
for (let i = 0; i < 40 && t.status.state !== 5; i++) { await new Promise(r => setTimeout(r, 150)); t = await c.getTask({ tenant: "", id: "interop-3", historyLength: undefined }); }
console.log("task state after cancel", t.status.state, t.metadata?.sigpact?.state);
try { await c.cancelTask({ tenant: "", id: "interop-3", metadata: undefined }, { serviceParameters: { "X-Sigpact-Envelope": rd("cancel_4.b64") } }); } catch (e) { console.log("wrong-task cancel ->", e.constructor.name); }
try { await c.cancelTask({ tenant: "", id: "interop-3", metadata: undefined }); } catch (e) { console.log("no-envelope cancel ->", e.constructor.name); }
