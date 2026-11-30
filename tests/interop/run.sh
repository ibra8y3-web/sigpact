#!/bin/sh
# Interop check against the OFFICIAL SDKs: python a2a-sdk 1.4.0 + mcp 2.3.0, node @a2a-js/sdk 1.3.0 + @modelcontextprotocol/sdk 1.32.2.
# Setup (outside the source tree):
#   python3 -m venv /tmp/ext/v && . /tmp/ext/v/bin/activate && pip install a2a-sdk mcp httpx PyJWT cryptography
#   mkdir -p /tmp/ext/ts && cp tests/interop/ts/*.mjs /tmp/ext/ts/ && (cd /tmp/ext/ts && npm init -y && npm i @modelcontextprotocol/sdk @a2a-js/sdk)
#   cargo build -p sigpact-node --examples
# Run from the source root with the python venv active.  Each server instance is fresh (the clients reuse transaction ids).
B=$PWD/target/debug/examples/interop; T=/tmp/ext/ts; fail=0
srv() { # mode port dir
  rm -rf "$3"; mkdir -p "$3"; $B "$1" "$2" "$3" >"$3.log" 2>&1 & echo $! > "$3.pid"; sleep 2; }
stop() { touch "$1/stop"; sleep 0.5; kill $(cat "$1.pid") 2>/dev/null; }
run() { echo "--- $*"; "$@" 2>&1 | cut -c1-150 | grep -v "^send ->" || fail=1; }
mkdir -p /tmp/ext/out; rm -rf /tmp/ext/out/*
run python tests/interop/mcp_client.py auto
run python tests/interop/mcp_client.py legacy
(cd $T && run node mcp.mjs stdio /tmp/ext/out)
srv mcphttp 18081 /tmp/ext/i1; MCP_DIR=/tmp/ext/i1 run python tests/interop/mcp_http.py; stop /tmp/ext/i1
srv mcphttp 18081 /tmp/ext/i1b; (cd $T && run node mcp.mjs http /tmp/ext/i1b); stop /tmp/ext/i1b
srv a2a 18080 /tmp/ext/i2; A2A_DIR=/tmp/ext/i2 run python tests/interop/a2a_client.py; stop /tmp/ext/i2
srv a2a 18080 /tmp/ext/i3; A2A_DIR=/tmp/ext/i3 run python tests/interop/a2a_stream.py; stop /tmp/ext/i3
srv a2a 18080 /tmp/ext/i4; A2A_DIR=/tmp/ext/i4 run python tests/interop/a2a_rpc.py; stop /tmp/ext/i4
srv a2a 18080 /tmp/ext/i5; run python tests/interop/card_py.py; (cd $T && run node a2a2.mjs /tmp/ext/i5); stop /tmp/ext/i5
srv a2a 18080 /tmp/ext/i6; (cd $T && run node a2a3.mjs /tmp/ext/i6); stop /tmp/ext/i6
srv a2atls 18082 /tmp/ext/i7; A2A_URL=https://localhost:18082 A2A_DIR=/tmp/ext/i7 A2A_CA=/tmp/ext/i7/cert.pem run python tests/interop/a2a_stream.py; stop /tmp/ext/i7
srv a2atls 18083 /tmp/ext/i8; (cd $T && A2A_URL=https://localhost:18083 NODE_EXTRA_CA_CERTS=/tmp/ext/i8/cert.pem run node a2a.mjs /tmp/ext/i8); stop /tmp/ext/i8
