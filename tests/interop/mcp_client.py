import asyncio, sys
from mcp import Client, StdioServerParameters
async def main(mode):
    p = StdioServerParameters(command="/tmp/sp/sigpact-v0.3-src/target/debug/examples/interop", args=["mcp","/tmp/ext/out"])
    async with Client(p, mode=mode) as c:
        print("proto", c.protocol_version, c.server_info)
        t = await c.list_tools()
        print([x.name for x in t.tools])
        h = open("/tmp/ext/out/create_1.hex").read()
        r = await c.call_tool("sigpact_transaction_status", {"transaction_id":"interop-1"})
        print("status-before", r.is_error if hasattr(r,'is_error') else r)
        r = await c.call_tool("sigpact_submit_signed_message", {"envelope_hex": h})
        print("submit", r)
        for _ in range(40):
            r = await c.call_tool("sigpact_transaction_status", {"transaction_id":"interop-1"})
            st = (r.structured_content or {}).get("state")
            if st == "WAITING_APPROVAL": break
            await asyncio.sleep(.1)
        print("final", st)
asyncio.run(main(sys.argv[1]))
