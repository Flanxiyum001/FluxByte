# Private peer transfer (experimental)

FluxByte can fetch verified chunks directly from a consenting peer over TLS 1.3. This is a deliberately limited first step, not a global torrent network or Steam integration.

## Prerequisites

Both devices need FluxByte, the same independently trusted publisher manifest/signature/key/package/version floor, and separate private existing cache directories. The sender needs the relevant verified cached chunks and explicit permission to redistribute the package to the recipient. Use synthetic or redistributable open-source content for testing; never use protected commercial game accounts.

Provision a dedicated peer TLS certificate (with a subject alternative name matching SERVER_NAME), its private key and a random 32-byte raw token using a trusted cryptographic tool. Exchange the peer certificate/trust anchor and token with the recipient over an authenticated private channel, verifying the certificate fingerprint separately. Keep the private key only on the sender. Token and private key files must be accessible only to their owner. Do not commit any keys or tokens. Stop the listener and rotate the token to revoke access. Never reuse the same token across unrelated recipients.

Use an explicit RFC1918 IPv4 or loopback interface and a trusted private network with a restrictive firewall. Do not open public ports or use router port forwarding. Addresses and certificates are manual at this stage.

## Start a sharing session

```text
cargo run --bin fluxbyte-peer -- serve --authorized-content MANIFEST SIG_HEX PUBKEY_HEX PACKAGE MIN_VERSION CACHE BIND CERT_PEM KEY_PEM TOKEN_FILE UPLOAD_BYTES MAX_CONNECTIONS
```

BIND is an explicit private socket address (for example 192.168.1.10:7443); choose the actual sender interface. UPLOAD_BYTES is a positive total session payload allowance, including failed writes once charged, and MAX_CONNECTIONS is 1–100000. One connection serves one chunk. Stop the foreground process with Ctrl-C. The service has no background persistence or auto-discovery.

## Receive from a peer

```text
cargo run --bin fluxbyte-peer -- fetch startup MANIFEST SIG_HEX PUBKEY_HEX PACKAGE MIN_VERSION CACHE PEER_ADDR SERVER_NAME TRUST_PEM TOKEN_FILE MAX_MISSING_BYTES
```

Replace startup with all to fetch remaining chunks, reusing the verified cache. Append approved HTTPS origin URLs to fall back when the peer cannot serve a chunk. TRUST_PEM contains exactly one independently trusted peer certificate/anchor. All placeholders are templates; no default certificate, token or remote endpoint is shipped.

## Security and limits

Only hashes in the selected verified manifest can be served. The server rechecks its cached data before sharing; the client independently verifies the received payload. Certificate validation and token checking are mandatory. Connections and chunks have bounded sizes and deadlines. Session allowance and connection limits are not bandwidth throttling or an entitlement system. Sequential connections mean an unresponsive client can delay others. No automatic peer discovery, WAN traversal, simultaneous downloading, installed-game scanning, game execution or anti-cheat integration. An independent security audit and real two-machine LAN benchmark are required before release.

Loopback TLS integration tests exercise successful transfer, incorrect token, unknown chunk, incorrect certificate, session budget and alternate source fallback. Run cargo test --all-targets.
