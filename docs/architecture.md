# Architecture and threat model

## Delivery model

Publisher metadata -> signature and schema validation -> startup priority queue -> verified content-addressed chunks -> publisher-integrated asset loader (experimental).

The experimental delivery prototype separates manifest trust from payload sources. A signed manifest contains package identity, monotonic version, exact chunk sizes, hashes and startup flags. The caller supplies a trusted public key, expected package and minimum allowed version. Signature input is the ASCII domain prefix fluxbyte-manifest-v1 followed by a NUL byte and the exact JSON bytes.

The HTTPS origin adapter receives raw chunks over certificate-validated HTTPS. It accepts only explicitly configured origin URLs, disables redirects and implicit proxies, bounds response reads to the declared size plus one byte, and verifies content. The scheduler attempts up to two requests per source with a maximum of sixteen sources; the original sequential API remains available. The CLI and SDK use the bounded parallel pool described below. The private persistent cache validates each hit, uses same-directory temporary files and atomic rename after verification, and re-fetches corrupted regular entries. Chunk-level resume works by skipping verified cached chunks. The optional VFS mount is described below; no external game launch operations exist.

The peer adapter implements an explicit TLS 1.3 session on a private IPv4 address. The receiver trusts a dedicated certificate and server name out of band; the sender checks a random shared token in constant time. Protocol FBP1: client sends four magic bytes, 32 token bytes and 64 lowercase hexadecimal hash bytes after TLS handshake. Server replies with a big-endian u32 payload length followed by verified bytes; zero length uniformly denies unauthorized, missing or unavailable content. A signed-package allowlist constrains sharing; each request is separately authenticated and bounded. The server charges payload allowance before send and accepts one connection at a time. The source pool rotates primary sources across explicitly configured peers and HTTPS origins and falls back on failure. Each sender still accepts one connection at a time. There is no public discovery, NAT traversal or entitlement service.

Optional FBD1 LAN discovery runs alongside an explicit foreground peer session. A directed-broadcast UDP query to port 47771 contains a 4-byte magic, 1-byte type, 16-byte random nonce, zero TCP port field and 9 reserved zero bytes. The 32-byte unicast response echoes the nonce and includes the transfer TCP port. A selected RFC1918 IPv4 interface and /16–/30 prefix restrict eligible source addresses. The recipient constructs endpoint hints from the actual UDP source address and reported TCP port, deduplicates and caps results at 64 within two seconds. The responder attempts at most 16 replies per one-second window and sends no larger payload than the query. UDP hints are unauthenticated and never replace TLS identity verification or recipient token authorization. No automatic connection or package enumeration is performed. The responder is stopped when the sharing session ends.

Instant Play adds a signed-manifest-bound logical asset index. Its startup chunk describes asset IDs and ordered references to verified manifest chunks. Prepared::prepare retrieves startup content, validates the index and exposes only verified startup assets. Prepared::start creates a background coordinator using the bounded source pool. Session::read_asset returns complete verified data or a pending result and queues missing chunk hashes ahead of normal background work at the next batch boundary. The scheduler shares the startup byte budget, verifies before storage, and records completion/failure. No external executable launch, filesystem driver or arbitrary path access. See the integration guide.

The parallel scheduler accepts at most sixteen approved source objects and one to eight workers (default four, capped by source count). A phase barrier completes all startup chunks before deferred chunks are scheduled. The coordinator selects a batch of distinct signed chunks, validates cache hits and reserves the sum of missing payload sizes against the remaining budget. Independent scoped workers fetch and verify chunks, rotate primary source assignments and try alternatives with bounded retries; a mutex permits only one active request per source object. Each verified chunk is atomically stored. Batch completion joins workers and aggregates bytes by source. The Instant Play coordinator prioritizes queued asset requests at the next batch, sharing its startup budget. Cancellation is cooperative; verified in-flight writes may finish. Slow sources can hold up a batch, and configured duplicate endpoints are not deduplicated.

The portable VFS authenticates a separate FileIndex startup chunk selected by trusted metadata. It constructs a bounded immutable inode tree of relative paths, maps file offsets to ordered signed chunks, and resolves ordinary read ranges through the verified cache and SourcePool. It retrieves only the index at preparation, then fetches overlapping missing chunks on reads; all payloads are verified before storage and before range assembly. No file contents are synthesized on failure. The Linux FUSE adapter provides lookup, getattr, open, directory iteration and read operations with an owner-only read-only noexec/nosuid/nodev mount. The source pool can fetch several chunks within a single read, but filesystem requests are serialized; no background prefetch is integrated yet.

## Threats and release gates

| Threat | Current control | Remaining release gate |
| --- | --- | --- |
| Malicious peer payload | TLS 1.3, BLAKE3 and exact size | Rate limits, public network threat review |
| Spoofed LAN discovery | Nonce matching, endpoint hints only, TLS authentication before transfer | Real LAN testing, firewall configuration and abuse review |
| Malicious asset mapping | Signed chunk membership, bounded logical IDs and assembly, startup dependency validation | Asset-parser review and real game integration |
| Forged manifest | Ed25519 strict verification | Independent key provisioning and rotation |
| Rollback | Caller-supplied version floor | Durable trusted version and expiry, TUF |
| Memory exhaustion | Manifest and chunk limits, bounded response reads and request timeouts | Global network quotas and adaptive scheduling |
| Path traversal | Hash-only cache names, strict virtual path validation, immutable namespace | Local race hardening and mount review |
| VFS misuse | Owner-only read-only noexec mount; bounded verified ranges | Actual OS mount tests, authorized app compatibility and audit |
| Unauthorized sharing | Explicit opt-in, signed manifest allowlist, recipient token and session allowance | Automated entitlement and publisher authorization |
| Anti-cheat conflict | No game interaction | Publisher-approved integrations only |
| Supply chain | Rust safe-code core | Lockfile, dependency audit, signed releases, SBOM |

## Performance measurement

Use a synthetic package with fixed total bytes and controlled network conditions. Compare full-download baseline with time to verified startup subset, time to actual first playable frame (once a game integration exists), total completion time, cache hits, stalls, CPU, and disk use. Record hardware and bandwidth. Never extrapolate synthetic startup subset verification into actual game performance.
