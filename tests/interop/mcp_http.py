import asyncio, os
from mcp import Client
async def main():
    async with Client("http://127.0.0.1:18081/mcp") as c:
        print("proto", c.protocol_version, c.server_info.name)
        print([t.name for t in (await c.list_tools()).tools])
        h = open(os.environ.get("MCP_DIR", "/tmp/ext/out3") + "/create_1.hex").read()
        r = await c.call_tool("sigpact_submit_signed_message", {"envelope_hex": h})
        print("submit ok", not r.is_error, r.structured_content["transaction"]["state"])
        r = await c.call_tool("sigpact_transaction_status", {"transaction_id":"interop-1"})
        print("status", r.structured_content["state"])
        r = await c.call_tool("sigpact_transaction_status", {"transaction_id":"zzz"})
        print("unknown tx is_error", r.is_error)
asyncio.run(main())
