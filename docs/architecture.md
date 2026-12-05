# Architecture and threat model

## Delivery model

Publisher metadata -> signature and schema validation -> startup priority queue -> verified content-addressed chunks -> application-specific loader (future).

The offline prototype separates manifest trust from payload sources. A signed manifest contains package identity, monotonic version, exact chunk sizes, hashes and startup flags. The caller supplies a trusted public key, expected package and minimum allowed version. Signature input is the ASCII domain prefix fluxbyte-manifest-v1 followed by a NUL byte and the exact JSON bytes.

Source directories stand in for cache, peer and origin. Invalid or missing chunks are skipped. Chunk reads are bounded. There are no remote connections, filesystem mounts, writes to installed applications, or game launch operations.

## Threats and release gates

| Threat | Current control | Remaining release gate |
| --- | --- | --- |
| Malicious peer payload | BLAKE3 and exact size | Authenticated transport, rate limits |
| Forged manifest | Ed25519 strict verification | Independent key provisioning and rotation |
| Rollback | Caller-supplied version floor | Durable trusted version and expiry, TUF |
| Memory exhaustion | Manifest and chunk limits | Network quotas, timeouts and concurrency caps |
| Path traversal | Hash-only source filenames | Secure atomic cache, local race hardening |
| Unauthorized sharing | No networking in prototype | Entitlement and publisher authorization |
| Anti-cheat conflict | No game interaction | Publisher-approved integrations only |
| Supply chain | Rust safe-code core | Lockfile, dependency audit, signed releases, SBOM |

## Performance measurement

Use a synthetic package with fixed total bytes and controlled network conditions. Compare full-download baseline with time to verified startup subset, time to actual first playable frame (once a game integration exists), total completion time, cache hits, stalls, CPU, and disk use. Record hardware and bandwidth. Never extrapolate synthetic startup subset verification into actual game performance.
