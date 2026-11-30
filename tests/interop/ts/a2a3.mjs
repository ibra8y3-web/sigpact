import { ClientFactory } from "@a2a-js/sdk/client";
import fs from "fs";
const dir = process.argv[2];
const c = await new ClientFactory().createFromUrl(process.env.A2A_URL ?? "http://127.0.0.1:18080");
const raw = Buffer.from(fs.readFileSync(dir + "/create_1.b64", "utf8"), "base64");
const req = { tenant: "", configuration: undefined, metadata: undefined, message: { messageId: "m1", contextId: "", taskId: "", role: 1, parts: [{ content: { $case: "raw", value: raw }, metadata: undefined, filename: "", mediaType: "application/sigpact+cbor" }], metadata: undefined, extensions: [], referenceTaskIds: [] } };
const seen = [];
for await (const ev of c.sendMessageStream(req)) { const p = ev.payload ?? ev; seen.push(JSON.stringify(Object.keys(ev.payload ?? ev)).slice(0,40) + " " + (ev.payload?.value?.status?.state ?? ev.payload?.$case ?? "")); }
console.log("stream events:", seen.length, seen.at(-1));
const l = await c.listTasks({ tenant: "", contextId: "", status: 0, pageSize: undefined, pageToken: "", historyLength: undefined, statusTimestampAfter: undefined, includeArtifacts: undefined });
console.log("list total", l.totalSize, l.tasks.map(t => t.id));
fs.writeFileSync(dir + "/approve", "interop-1");
await new Promise(r => setTimeout(r, 600));
const t = await c.getTask({ tenant: "", id: "interop-1", historyLength: undefined });
console.log("after approve", t.status.state);
