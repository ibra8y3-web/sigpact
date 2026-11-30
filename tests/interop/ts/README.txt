Needs: mkdir /tmp/ext/ts && cd /tmp/ext/ts && npm init -y && npm i @modelcontextprotocol/sdk @a2a-js/sdk  (tested: a2a-js 1.3.0, MCP TS SDK 1.32.2)
Copy these .mjs files there. Servers: target/debug/examples/interop {mcp DIR | mcphttp PORT DIR | a2a PORT DIR | a2atls PORT DIR}.
node mcp.mjs stdio DIR ; node mcp.mjs http DIR (server mcphttp on 18081) ; node a2a.mjs DIR ; node a2a2.mjs DIR (card signature + signed cancel) ; A2A_URL=https://localhost:PORT NODE_EXTRA_CA_CERTS=DIR/cert.pem node a2a.mjs DIR (a2atls)
