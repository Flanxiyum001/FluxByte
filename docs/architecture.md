# Architecture and threat model

## Delivery model

Publisher metadata -> signature and schema validation -> startup priority queue -> verified content-addressed chunks -> application-specific loader (future).

The experimental delivery prototype separates manifest trust from payload sources. A signed manifest contains package identity, monotonic version, exact chunk sizes, hashes and startup flags. The caller supplies a trusted public key, expected package and minimum allowed version. Signature input is the ASCII domain prefix fluxbyte-manifest-v1 followed by a NUL byte and the exact JSON bytes.

The HTTPS origin adapter receives raw chunks over certificate-validated HTTPS. It accepts only explicitly configured origin URLs, disables redirects and implicit proxies, bounds response reads to the declared size plus one byte, and verifies content. The scheduler attempts up to two requests per source with a maximum of sixteen sources; requests are sequential. The private persistent cache validates each hit, uses same-directory temporary files and atomic rename after verification, and re-fetches corrupted regular entries. Chunk-level resume works by skipping verified cached chunks. No filesystem mounts, game file assembly or game launch operations exist.

## Threats and release gates

| Threat | Current control | Remaining release gate |
| --- | --- | --- |
| Malicious peer payload | BLAKE3 and exact size | Authenticated transport, rate limits |
| Forged manifest | Ed25519 strict verification | Independent key provisioning and rotation |
| Rollback | Caller-supplied version floor | Durable trusted version and expiry, TUF |
| Memory exhaustion | Manifest and chunk limits, bounded response reads and request timeouts | Global network quotas and parallel scheduling |
| Path traversal | Hash-only filenames, private atomic cache | Local race hardening and permission enforcement |
| Unauthorized sharing | No peer upload or discovery | Entitlement and publisher authorization |
| Anti-cheat conflict | No game interaction | Publisher-approved integrations only |
| Supply chain | Rust safe-code core | Lockfile, dependency audit, signed releases, SBOM |

## Performance measurement

Use a synthetic package with fixed total bytes and controlled network conditions. Compare full-download baseline with time to verified startup subset, time to actual first playable frame (once a game integration exists), total completion time, cache hits, stalls, CPU, and disk use. Record hardware and bandwidth. Never extrapolate synthetic startup subset verification into actual game performance.
