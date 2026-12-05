# Security policy

FluxByte is an experimental prototype, not approved for protected games or production distribution.

## Non-negotiable boundaries

- Never bypass DRM, ownership checks, anti-cheat, or platform rules.
- No injection, memory access, game executable patching, or credential collection.
- Distribute only explicitly authorized content; peer sharing is opt-in and off by default.
- Treat peers and origins as untrusted byte sources. Verify signed manifests against independently established publisher keys and verify every chunk before use.
- Do not enable commercial game integrations without authorization and compatibility testing. No software can promise zero account-ban risk.

## Reporting

Use GitHub private vulnerability reporting if enabled, or request a private reporting channel from the maintainer without disclosing exploit details publicly. Never include credentials or private game data in reports.

## Prototype limitations

HTTPS retrieval, persistent chunk caching and explicit private-network peer transfer exist; discovery, public peer networking, persistent trust store, key rotation, metadata expiry, OS isolation, secure updater and game execution do not. The caller supplies the trusted key and minimum version; persistent rollback protection is not implemented. Local source and cache directories must be private and controlled by the operator; adversarial local filesystem races are out of scope. Origins are operator-approved HTTPS endpoints, with system-independent bundled web PKI roots via rustls, no redirects or implicit proxies, bounded reads and timeouts. The missing-byte budget excludes retries and existing cache contents. No cache eviction, disk-wide quota or global rate limiter exists. Real TLS integration tests and security review are pending. Public fixture keys are strictly test-only.

## Private peer session limitations

TLS 1.3 with a dedicated out-of-band trusted certificate and validated server name authenticates the sender; a random 32-byte bearer token authorizes the recipient. Tokens and private keys must be stored privately and exchanged securely; there is no automatic pairing, revocation service or entitlement system. Stop the listener and replace the token to revoke access. The operator must verify redistribution rights for the signed package and recipient. Only RFC1918 IPv4 or loopback addresses are permitted; this is not proof of LAN isolation, so use a trusted network and firewall, never port forwarding. A manifest allowlist, content verification, single connection processing, connection count, socket deadline and total payload allowance restrict exposure. The allowance is not a per-second rate limit or total wire-byte limit. Malicious clients can still consume connection slots and deny service; do not expose this experimental service to untrusted networks. No protected games are supported.
