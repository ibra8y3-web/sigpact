# Security policy

## Status
SIGPACT is a **prototype and has not been security reviewed**. Do not use it for real money or real data.

Known limits:
- TLS uses rustls. Certificate handling is tested only with self-signed loopback certificates. Mutual TLS and certificate reload exist but are tested only on loopback.
- No certificate revocation (CRL/OCSP) and no automatic certificate issuance.
- The A2A and MCP adapters speak plain HTTP unless you use the `_tls` variants.
- The HTTPS server is minimal and not load tested.

## Reporting a vulnerability
Please do **not** open a public issue for a security problem.
Use GitHub's private reporting: the **Security** tab of the repository, then **Report a vulnerability**. If that is not enabled, open a public issue that says only "I have a security report, please contact me", with no details, and wait for a reply.

Include: what you found, how to reproduce it, and which version or commit.
This is a volunteer prototype, so there is no response-time guarantee.
