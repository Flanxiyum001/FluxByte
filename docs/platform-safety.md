# Platform safety and account protection

Status: no Steam, Epic, EA, Ubisoft, Battle.net, Riot, GOG, Xbox, Rockstar or other commercial launcher integration is enabled or certified. FluxByte is an independent-content delivery prototype, not a replacement launcher. Do not use it with protected games, account credentials, or anti-cheat-enabled titles. Do not disable, hide from, or modify anti-cheat, DRM, security controls, game files or official launcher protocols.

## Official policy references (reviewed 2026-12-06)

- Valve: [Steam Subscriber Agreement](https://store.steampowered.com/subscriber_agreement/), [Steam local game transfers](https://help.steampowered.com/en/faqs/view/46BD-6BA8-B012-CE43), [SteamPipe developer content server](https://partner.steamgames.com/doc/sdk/uploading/local_content_server).
- Epic: [Terms of Service](https://legal.epicgames.com/epicgames/tos), [Store EULA](https://legal.epicgames.com/store/eula), [EOS entitlement verification](https://dev.epicgames.com/docs/epic-games-store/services/ecom/ecom-overview), [third-party software warning](https://www.epicgames.com/help/c-34254770/c-40491939/will-i-be-banned-if-i-use-third-party-software-with-fortnite-a15028164).
- [EA User Agreement](https://www.ea.com/legal/user-agreement), [Ubisoft Terms of Use](https://www.ubisoft.com/legal/documents/termsofuse/en-INTL), [Blizzard EULA](https://www.blizzard.com/en-us/legal/bfbbb648-bcc6-4b78-a5c7-e2fe20c135df/blizzard-end-user-license-agreement), [Riot Vanguard security requirements](https://support.riotgames.com/en-us/riot/performance/vanguard-security-requirements).

Platform terms and title-specific rules can change. These links inform a conservative design; they do not constitute approval or legal advice. Official local transfers, downloads, updates, ownership checks and game launch remain under the official launcher. Public API availability is not permission to redistribute content. A purchased license is not automatically a redistribution license.

## New local approval gate

External CLI fetch, peer receive, peer serve and external VFS mounts fail closed without a local independent-content approval record. Bundled synthetic examples remain available. Set FLUXBYTE_APPROVAL to an absolute local JSON file selected and reviewed independently by the operator; the desktop GUI exposes the same file selector. Never accept approval files, trusted keys, or endpoints supplied by an untrusted download or peer. This is an operator review record, not cryptographically authenticated platform authorization; it can be edited by its owner and cannot establish rights on its own.

The schema below is illustrative and intentionally unusable until the placeholders are replaced with independently verified information. The record must bind exact manifest bytes (BLAKE3), raw 32-byte publisher verifying key (BLAKE3), package, operation, absolute cache directory, approved source strings, download byte budget, cache payload ceiling, and UTC Unix expiry no more than 30 days ahead. The CLI separately validates the publisher signature and every chunk. No approval is shipped for third-party games.

```json
{
  "schema": 1,
  "distribution": "independent",
  "package": "YOUR_AUTHORIZED_PACKAGE",
  "manifest_blake3": "REVIEWED_MANIFEST_DIGEST",
  "publisher_key_blake3": "REVIEWED_PUBLIC_KEY_DIGEST",
  "expires_unix": 0,
  "operation": "fetch",
  "max_bytes": 0,
  "max_cache_bytes": 0,
  "cache_dir": "ABSOLUTE_PATH_TO_PRIVATE/fluxbyte-cache",
  "origins": [],
  "peer_endpoints": [],
  "redistribution_authorized": false,
  "index_hash": null,
  "mount_target": null
}
```

Operations: fetch, peer-fetch, peer-serve, mount-linux, mount-windows. Peer operations additionally require explicit redistribution permission and exact peer endpoint strings; serve requires the exact bind address, and overlay serve additionally the intended recipient IP. LAN access remains token-authenticated; do not share tokens. No public discovery or account authentication exists. VFS operations require the exact authenticated index hash and mount destination; Linux external mounts must use a dedicated existing empty fluxbyte-mount directory, Windows external mounts only an approved unused drive letter. Approvals are checked at session startup, not continuously; stop the process to revoke an active session.

Use a dedicated existing private directory named fluxbyte-cache, containing only regular lowercase BLAKE3-named chunk files. Known platform path components and common platform origin domains are rejected as additional guards. These lists are deliberately not claimed to be exhaustive; aliases, custom locations and other providers are possible. On Unix, use mode 0700 for cache and 0600 for approval. On Windows, manually ensure owner-only access before testing; ACL verification and local race hardening remain incomplete. Do not run elevated or use real accounts for development tests.

## Signed registry and durable rollback checks

The local approval alone is insufficient. A separately provisioned, trusted independent-content authority must sign a short-lived registry of BLAKE3 digests of exact local approval file bytes. No production authority key is bundled. Never provision trust from the package, peer, or download origin. The operator must establish the authority's identity and authorization out of band. The development setup uses four absolute environment paths:

- FLUXBYTE_REGISTRY: raw UTF-8 registry JSON.
- FLUXBYTE_REGISTRY_SIGNATURE: detached raw 64-byte Ed25519 signature over the ASCII domain prefix fluxbyte-approval-registry-v1 followed by a NUL byte, then exact registry bytes.
- FLUXBYTE_AUTHORITY_KEY: independently trusted raw 32-byte Ed25519 verifying key encoded as exactly 64 hex characters, no newline.
- FLUXBYTE_POLICY_STATE: existing dedicated private directory named fluxbyte-policy-state, separate from the cache; mode 0700 on Unix and manually provisioned owner-only ACL on Windows.

Registry example (not a valid live grant):

```json
{
  "schema": 1,
  "sequence": 1,
  "issued_unix": 0,
  "expires_unix": 0,
  "approval_digests": []
}
```

The signed registry expires within 24 hours of issue. A new sequence that omits an approval revokes it for subsequent operations as soon as the new registry is observed. Until a fresh registry is supplied, the old grant may remain usable until its expiration (fetch sessions recheck expiry while running). HTTPS and peer-fetch CLI sessions and desktop independent downloads now recheck local signed registry files cooperatively during transfer (at most a two-second interval between eligible checks, plus in-flight request/worker delays). A failed, expired or revoked check permanently stops the current fetch session; a new operation must independently authorize. No automatic network registry retrieval, active peer-serve cancellation or mounted-drive revocation is implemented. Stop those sessions immediately when permission is withdrawn. The experimental desktop inherits these authority/state settings from its trusted launch environment; end users must not provision their own platform grants.

The ledger records the authority fingerprint, highest observed registry sequence and digest, latest observed time, and highest accepted version and manifest digest per package. Lower sequences, changed bytes at the same sequence, older versions, changed manifests at the same version, a backward clock relative to the ledger, and authority substitution within the same ledger fail closed. Writes use a lock and atomic replacement; Unix also syncs the directory. A lock left after a crash requires manual recovery after verifying no process is writing. Keep the same private state directory across launches, upgrades and cache changes. Do not delete the ledger to resolve an authorization error. Initial state creation is trust-on-first-use; local administrators, compromised user accounts, state deletion/replacement, alternate state directories, and compromised signing authorities are outside this protection. No hardware-backed anti-rollback or trusted clock is claimed. Authority rotation, automatic registry retrieval and safe revocation of active peer servers and mounts require further design.

## Integration review and release gates

A future title-specific integration requires written approval from the game publisher and relevant distributor/anti-cheat provider as applicable, documented official APIs, title/version-specific redistribution and entitlement rules, revocation and rollback protection, data minimization, an isolated test environment, security and legal review, and a publisher-approved test plan. Do not test on live player accounts. Unknown titles, stores, permissions or policy states stay unsupported. No stealth, process scanning, hooking, injection, executable rewriting, launcher automation, account sharing or credential collection.

The low-level Rust SDK remains a general-purpose developer API; the CLI local approval gate is not a sandbox or a license enforcement system for arbitrary code linking the SDK. Independent publisher integration must implement its own entitlement and distribution controls. The current release is not approved for protected or commercial game accounts; no ban-free guarantee is possible. A passing CI run is not platform approval.

Outstanding: production trust-root provisioning and key rotation, peer-server/mount revocation and automatic registry refresh, stronger rollback-state isolation, cache ACL verification on Windows, secure signed updater/release artifacts, reviewed Cargo.lock, independent security/legal review, real-world network testing and platform-specific approvals. Until these are complete, distribute only as an experimental independent-content prototype.

### Exclusive external cache sessions

All external CLI transfer/mount commands and the native desktop acquire a create-new sibling `.fluxbyte-cache.session.lock` before using their approved cache. The lock is removed on normal scope exit; a crash can leave a stale lock. Never remove it until you have independently confirmed that no process owns the cache. Use a trusted private parent directory, not a shared directory or network filesystem. This cooperatively excludes other updated FluxByte sessions, not arbitrary programs, older binaries or local attackers; it is not Windows ACL enforcement. Existing owner-only ACL and local filesystem race assumptions remain.

The signed approval now requires `max_cache_bytes`. Under the exclusive lease the existing regular chunk file lengths plus the full requested missing-byte allowance must fit within that ceiling (peer serving reserves zero additional cache bytes). Overflow, excess usage or unexpected entries fail closed before transfers. This is a conservative logical payload limit, not a filesystem-wide quota, free-space guarantee or automatic eviction mechanism. Existing approval files must be updated and reauthorized by the independent signing authority; there is no unsigned compatibility fallback.

## Opt-in HTTPS signed registry retrieval

For authorized independent content, an operator may set `FLUXBYTE_REGISTRY_URL` to an exact HTTPS endpoint under their control. This selects remote mode instead of the existing locally provisioned registry and signature files. The authority key and private policy-state directory must still be provisioned locally. Do not use commercial launcher infrastructure, credentials, query parameters, or URLs supplied by packages or peers. The endpoint serves one UTF-8 JSON object with exactly two fields: `registry` (a JSON string containing the exact signed registry document bytes) and `signature` (128 hex characters encoding its raw Ed25519 signature). The existing signature domain, schema, 24-hour maximum validity, local monotonic sequence and package rollback protections are unchanged.

Each authorization in remote mode retrieves the envelope through normal TLS certificate validation, without redirects or implicit proxies, with a three-second connect timeout, five-second total request timeout and eight-MiB envelope cap (two-MiB decoded registry cap). Compressed and non-200 responses are rejected. The response is checked against the locally trusted authority key and current wall time. The existing ledger observes the new registry before any grant is accepted, even when the grant has been revoked. A verified monotonic envelope is saved atomically as `remote-registry.json` in the private policy-state directory for diagnostics. It is never used as offline authorization. No fallback occurs on network, parsing, signature, freshness, storage or rollback failure. The existing local-file mode is unchanged when the variable is absent.

Active HTTPS and peer-fetch transfers use their existing cooperative live authorization checks; in remote mode those checks retrieve the current signed registry. Network latency adds to the check interval, and an already in-flight chunk cannot be recalled. Failure permanently stops that session. There is no background poller, endpoint auto-discovery, active peer-server or mounted-filesystem revocation yet. The local authority, endpoint configuration, policy directory and OS clock are trusted operator inputs, not a commercial platform entitlement. Same-sequence equivocation and previously observed rollback are rejected, but an unseen newer registry cannot be inferred from a valid signed response. Windows ACL enforcement, independent security review and publisher/platform authorization remain required.

## Cooperative revocation of peer serving and mounted data

Authorized peer serving now checks the sticky live grant while waiting for connections, after TLS negotiation, before sending a cached payload and between 64-KiB payload writes. Revocation or a failed registry check ends the session and removes its LAN advertisement. Already accepted socket operations remain bounded by the existing 20-second connection deadline; transmitted data cannot be recalled.

External Linux and Windows mounts now retain an owned sticky grant for the entire mounted session. The portable VFS checks authorization before metadata lookup, index fetch, startup preparation, cache-only range checks, read-ahead and reads, and again before returning assembled bytes. The Linux adapter uses direct I/O and zero metadata TTL; the Windows adapter requests zero file-info timeout. Revoked callbacks return access denied. The offline synthetic demos remain unchanged in scope and require no external registry. This is cooperative callback-level denial, not forced unmount, process termination or recall of data already copied by an application or cached by the OS. An idle mount checks on the next callback; automatic unmount and proof of Windows kernel cache behavior remain open. Do not use these mounts for protected games or as a DRM mechanism. Windows ACL enforcement, signed distribution and independent security/legal/platform approval remain mandatory before any production deployment.

## Experimental direct WAN pairing (not a public swarm)

The CLI supports an explicit `--direct-wan RECIPIENT_IP` serve mode and `--direct-wan` primary fetch mode. Both are denied for existing grants by default. Each operator must obtain a separate exact peer-serve or peer-fetch approval whose bytes are included in the trusted signed registry, with independent distribution and redistribution rights. The optional `direct_wan` object contains `server` (exact public IPv4 socket address including port), `recipient` (one exact public IPv4 address), `server_cert_blake3` (digest of the exact DER leaf certificate) and `token_blake3` (digest of a separately exchanged 32-byte cryptographically random token). Include the canonical server socket and recipient IP strings in peer_endpoints on both grants. Never publish the token, use a human password, or reuse a token across pairings. Existing manifest, byte quota, cache lease, signature, rollback and live-revocation gates still apply.

Direct serve requires the public address to be explicitly assigned to the host, one certificate, an exact recipient IP, and at most 256 accepted connections per session. No wildcard bind, automatic firewall changes, discovery broadcasts, NAT traversal, port forwarding, public directory or relays are performed. The client validates TLS 1.3 with the provisioned certificate and server name, checks the actual leaf digest before sending the recipient token, and independently verifies every chunk. The server checks the remote IP and token before serving authorized manifest chunks. This is server TLS authentication plus recipient bearer-token authentication, not mutual TLS or a global identity infrastructure. The public-address filter conservatively excludes common special-use IPv4 ranges; it is not proof of reachability or ownership. IPv6 and automatic discovery remain disabled for this mode. Other LAN/overlay operations retain their existing restrictions. Tests use synthetic credentials, address parsing and actual loopback TLS; no public internet transfer has been validated. Public exposure still needs an independent threat model, abuse controls, operational review, publisher authorization and Windows ACL enforcement before production use.

## Restricted relay foundation

The experimental `relay::relay_once` primitive joins exactly two distinct loopback listeners for a single paired session, allowing both participants to initiate outbound TCP. It forwards opaque bytes bidirectionally, with one absolute session deadline (maximum 60 seconds), a shared atomic wire-byte budget (maximum 64 MiB), cancellation checks and bounded buffers. Listeners close once a pair is accepted. No public listener, arbitrary destination selection, discovery, dynamic routing, relay credentials or background service is provided. Tests exercise bounded two-way forwarding, cancellation, timeout, quota exhaustion and actual end-to-end peer TLS through the relay. The peer certificate and token remain within the inner TLS session, and manifest chunk verification is unchanged.

This is a local test foundation for eventual NAT-friendly relaying, not deployed NAT traversal. Loopback is not a trust boundary against other local processes; the existing end-to-end protocol must authenticate both participants. Internet-facing relay deployment requires independently authenticated rendezvous, signed endpoint and recipient authorization, replay-safe short-lived pairing, rate limits and abuse controls, secure operator provisioning, publisher rights, native runtime tests and independent threat review. No public relay is available through the CLI. No automatic firewall or router changes are performed.
