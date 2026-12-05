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

No networking, persistent trust store, key rotation, metadata expiry, OS isolation, secure updater, persistent cache, or game execution exists yet. The caller supplies the trusted key and minimum version; persistent rollback protection is not implemented. Local source directories must be private and controlled by the operator; adversarial local filesystem races are out of scope. Public fixture keys are strictly test-only.
