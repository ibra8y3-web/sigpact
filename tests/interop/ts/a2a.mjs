import { ClientFactory } from "@a2a-js/sdk/client";
import fs from "fs";
const dir = process.argv[2];
const f = new ClientFactory();
const c = await f.createFromUrl(process.env.A2A_URL ?? "http://127.0.0.1:18080");
const raw = Buffer.from(fs.readFileSync(dir + "/create_1.b64", "utf8"), "base64");
const res = await c.sendMessage({ tenant: "", configuration: undefined, metadata: undefined, message: { messageId: "m1", contextId: "", taskId: "", role: 1, parts: [{ content: { $case: "raw", value: raw }, metadata: undefined, filename: "", mediaType: "application/sigpact+cbor" }], metadata: undefined, extensions: [], referenceTaskIds: [] } });
console.log("send ->", res.id, res.status?.state);
let t = await c.getTask({ tenant: "", id: "interop-1", historyLength: undefined });
console.log("state", t.status.state);
fs.writeFileSync(dir + "/approve", "interop-1");
for (let i = 0; i < 60; i++) { await new Promise(r => setTimeout(r, 200)); t = await c.getTask({ tenant: "", id: "interop-1", historyLength: undefined }); if (t.status.state === 3) break; }
console.log("final state", t.status.state);
try { await c.getTask({ tenant: "", id: "nope", historyLength: undefined }); } catch (e) { console.log("unknown ->", e.constructor.name, e.message.slice(0, 80)); }
try { await c.cancelTask({ tenant: "", id: "interop-1", metadata: undefined }); } catch (e) { console.log("cancel ->", e.constructor.name, e.message.slice(0, 80)); }
