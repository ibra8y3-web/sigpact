import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import fs from "fs";
const mode = process.argv[2], dir = process.argv[3];
const tr = mode === "stdio"
  ? new StdioClientTransport({ command: "/tmp/sp/sigpact-v0.3-src/target/debug/examples/interop", args: ["mcp", dir] })
  : new StreamableHTTPClientTransport(new URL("http://127.0.0.1:18081/mcp"));
const c = new Client({ name: "ts-test", version: "1" });
await c.connect(tr);
console.log("server", c.getServerVersion()?.name);
console.log((await c.listTools()).tools.map(t => t.name));
const hex = fs.readFileSync(dir + "/create_1.hex", "utf8");
let r = await c.callTool({ name: "sigpact_submit_signed_message", arguments: { envelope_hex: hex } });
console.log("submit isError", r.isError, r.structuredContent?.transaction?.state);
r = await c.callTool({ name: "sigpact_transaction_status", arguments: { transaction_id: "interop-1" } });
console.log("status", r.structuredContent?.state);
r = await c.callTool({ name: "sigpact_transaction_status", arguments: { transaction_id: "nope" } });
console.log("unknown isError", r.isError);
try { await c.callTool({ name: "nope", arguments: {} }); } catch (e) { console.log("unknown tool ->", e.code, e.message.slice(0,60)); }
await c.close();
