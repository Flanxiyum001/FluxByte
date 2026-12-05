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

HTTPS origin retrieval and persistent chunk caching exist; peer networking, persistent trust store, key rotation, metadata expiry, OS isolation, secure updater and game execution do not. The caller supplies the trusted key and minimum version; persistent rollback protection is not implemented. Local source and cache directories must be private and controlled by the operator; adversarial local filesystem races are out of scope. Origins are operator-approved HTTPS endpoints, with system-independent bundled web PKI roots via rustls, no redirects or implicit proxies, bounded reads and timeouts. The missing-byte budget excludes retries and existing cache contents. No cache eviction, disk-wide quota or global rate limiter exists. Real TLS integration tests and security review are pending. Public fixture keys are strictly test-only.
