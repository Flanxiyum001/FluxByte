# Security policy

FluxByte is an experimental prototype, not approved for protected games or production distribution.

## Platform safety enforcement

External CLI content operations now require an expiring, exact independent-content local approval; unapproved origins, peer endpoints, operation modes, budgets, cache directories and mount targets are rejected. Common gaming infrastructure domains and protected path components are blocked as defense in depth. See [platform policy](docs/platform-safety.md) for scope, known limitations and the future publisher-approval gates. A separate signed independent-content registry is required, with 24-hour maximum validity and durable local registry/package rollback checks. Revocation is checked during external HTTPS/peer fetch and desktop independent downloads; peer servers and mounted drives still require manual stop. Local state and authority provisioning must remain trusted. This is not a signed platform entitlement or a sandbox, and does not certify any game integration.

## Non-negotiable boundaries

- Never bypass DRM, ownership checks, anti-cheat, or platform rules.
- No injection, memory access, game executable patching, or credential collection.
- Distribute only explicitly authorized content; peer sharing is opt-in and off by default.
- Treat peers and origins as untrusted byte sources. Verify signed manifests against independently established publisher keys and verify every chunk before use.
- Do not enable commercial game integrations without authorization and compatibility testing. No software can promise zero account-ban risk.

## Reporting

Use GitHub private vulnerability reporting if enabled, or request a private reporting channel from the maintainer without disclosing exploit details publicly. Never include credentials or private game data in reports.

## Prototype limitations

HTTPS retrieval, persistent chunk caching and explicit private-network peer transfer and opt-in LAN discovery exist; public peer networking, persistent trust store, key rotation, metadata expiry, OS isolation, secure updater and external game launching do not. The low-level SDK caller supplies the trusted key and minimum version; external CLI and desktop add a separate persistent rollback ledger. Local source and cache directories must be private and controlled by the operator; adversarial local filesystem races are out of scope. Origins are operator-approved HTTPS endpoints, with system-independent bundled web PKI roots via rustls, no redirects or implicit proxies, bounded reads and timeouts. The missing-byte budget excludes retries and existing cache contents. No cache eviction, disk-wide quota or global rate limiter exists. Real TLS integration tests and security review are pending. Public fixture keys are strictly test-only.

## Private peer session limitations

TLS 1.3 with a dedicated out-of-band trusted certificate and validated server name authenticates the sender; a random 32-byte bearer token authorizes the recipient. Tokens and private keys must be stored privately and exchanged securely; there is no automatic pairing, revocation service or entitlement system. Stop the listener and replace the token to revoke access. The operator must verify redistribution rights for the signed package and recipient. Only RFC1918 IPv4 or loopback addresses are permitted; this is not proof of LAN isolation, so use a trusted network and firewall, never port forwarding. A manifest allowlist, content verification, single connection processing, connection count, socket deadline and total payload allowance restrict exposure. The allowance is not a per-second rate limit or total wire-byte limit. Malicious clients can still consume connection slots and deny service; do not expose this experimental service to untrusted networks. No protected games are supported.

## LAN discovery limitations

Discovery is an unauthenticated UDP endpoint hint, not identity proof or authorization. It is off by default and starts only with a sharing session's explicit flag. The probe contains a random 128-bit nonce; replies echo it and the TCP port. Neither message contains game titles, package hashes, tokens, keys or hostnames. Source IP addresses and the presence of a sharing session are visible to the LAN. Use only an operator-selected private interface and actual subnet prefix on a trusted network. UDP reception binds wildcard port 47771 for broadcast compatibility; software filters source subnet, and responses originate from a separately bound selected address. A source-subnet filter does not authenticate the sender or establish physical LAN isolation. The firewall must restrict inbound discovery to the intended interface/subnet; never expose the port publicly. Equal-sized replies, global reply-attempt cap, scan deadline and result cap limit abuse, but spoofing and denial of service remain possible. No automatic certificate acceptance, credential exchange or peer connection occurs. Real LAN broadcast tests across OS/firewall combinations remain pending.

## Instant Play limitations

The publisher-integrated SDK treats the asset index as a bounded startup chunk authenticated by the signed manifest. The caller supplies the expected index hash from trusted publisher metadata. It validates logical asset IDs, chunk membership, startup dependencies, sizes and ordered assembly. Every asset read verifies cached chunks; no arbitrary filesystem paths or executable loading are supported. The caller remains responsible for safe parsing of verified asset formats and choosing correct startup dependencies. Background delivery has a bounded demand queue, bounded source pool, shared payload budget and cooperative cancellation. Custom source implementations must be trusted code and bound their own I/O and memory. Cache reads and hashing remain synchronous; the SDK is not a hard real-time interface. A missing or corrupt deferred chunk can cause a loading stall or terminal delivery failure; verified assets remain accessible. The demo uses generated assets and simulated delay only. No protected game integration, filesystem driver, game process modification or ban-free guarantee.

## Parallel delivery limitations

Each batch reserves missing payload bytes before starting workers. Up to eight workers and sixteen configured source objects are supported; each source object has one active request at a time. Source objects are not deduplicated by endpoint, so operators must avoid duplicate configuration. A single delivery/session must exclusively own its private cache writes; independent concurrent sessions and adversarial local filesystem races are not supported. In-flight verified writes may finish on cancellation or another worker's failure. Every fetched chunk is independently verified before atomic storage. Budget counts successful stored bytes, not failed attempts, protocol overhead or existing disk contents. There is no global network-rate limit, adaptive congestion scheduler or per-device connection limit. Sources are trusted implementations with bounded I/O; custom implementations must honor this contract. Real network performance and security review are pending.

## Virtual filesystem limitations

The optional Linux FUSE adapter is foreground, read-only, non-executable, nosuid, nodev, and uses default permissions with no allow_other/allow_root. Use an unprivileged account and an empty private mount directory separate from the private cache. The signed manifest authenticates the file index via its chunk hash; callers must establish the expected hash independently. Paths are strict relative ASCII components, with no symlinks, hardlinks, device nodes or write support. Logical paths are never joined to host cache paths. Read sizes, file count, extent count and namespace depth are bounded; missing chunks are fetched through the existing verified source pool, with shared stored-byte budget including the index. Failure returns an I/O error rather than invented bytes. The mount may stall on network I/O; there is no hard real-time latency guarantee, mmap compatibility certification, persistent trust store, disk quota, or concurrent cache writer support. Kernel page cache may serve previously verified bytes. The adapter is Linux-only; Windows and macOS mounting and independent security review remain outstanding. Do not mount protected commercial games or attempt to bypass DRM/anti-cheat. The noexec option is not a sandbox against applications interpreting data as code.

### Explicit VFS preparation and prefetch

The startup preparation method only warms signed startup chunks referenced by the authenticated file tree. Range prefetch is explicit and synchronous, uses the same validated range planner as demand reads, and has a per-call allowance bounded by the session's remaining payload budget. Partial successful writes are charged even if a later chunk fails. Cache-only readiness verifies chunks but cannot guarantee later availability. No autonomous read-ahead, execution, background speculative requests or additional trust paths are introduced.

## Windows WinFsp experimental adapter

The optional Windows build uses the MIT-licensed winfsp_wrs 0.4.1 wrapper and an external WinFsp installation. WinFsp itself has separate GPLv3 licensing with a FLOSS exception; review distribution terms before release. Use a patched driver only on isolated test systems: CVE-2026-3006 and CVE-2026-7162 affect earlier releases. CI uses the official pinned 2.2.26194 prerelease with SHA-256 and Authenticode verification on a disposable hosted runner; this is not a production recommendation. FluxByte does not install or update drivers on user machines. The Windows namespace rejects ambiguous names, device names, alternate streams and case-fold collisions. The drive is read-only; descriptors permit only an explicitly selected account SID to read files and traverse directories, with write/execute file access denied by open policy. No reparse points, named streams, hardlinks, writes or kernel-mode opens are enabled. This is not a sandbox; administrators and privileged processes are outside the isolation claim, and interpreters may read data as code. Cross-account ACL enforcement, OS mounting and executable/mmap compatibility must be independently tested. The operator must select their own individual SID; no automatic account discovery. Driver version is a documented prerequisite, not programmatically enforced. Filesystem callbacks serialize core reads, and oversized requests fail closed. No protected games or anti-cheat bypass.

## Predictive streaming limitations

Opt-in, session-local transition model; no external AI, persistent history or telemetry. Only known authenticated asset IDs and signed deferred chunks may be prioritized. Bounded model, bounded queue, explicit priority-byte cap and the original session download budget apply. Prediction reorders existing work only, cannot outrank queued demand at a batch boundary, and never relaxes verification or source authorization. Active transfers are not preempted; incorrect predictions can delay useful work or encounter ordinary source failures. No automatic prediction in the OS mount adapters.

## Active transfer authorization and cache leases

External HTTPS and peer-fetch CLI transfers and desktop independent downloads cooperatively recheck local signed registry and approval expiry during transfer. A denied or failed check permanently ends that session. In-flight verified work may finish; peer serving and mounted drives still require manual stop on revocation. All external CLI operations and desktop external transfers hold an exclusive cooperative cache lease. A trusted private parent and Windows ACL provisioning are still required; this does not prevent arbitrary local processes from accessing the cache.

The external cache lease also enforces a signed logical payload ceiling by reserving the full requested download budget against existing cache bytes. This is not a disk-wide quota or eviction system.
