# Authenticated WAN peer directory

This opt-in feature discovers an available **already authorized** direct-WAN pairing. It does not create a new grant, publish peer records, query a DHT, scan public addresses or allow arbitrary swarm downloads. The existing direct-WAN approval contains one server, recipient, pinned leaf certificate digest and recipient token digest. Each participant must still have independent-content redistribution rights and its own current signed-registry approval.

## Operator configuration

Provision `FLUXBYTE_PEER_DIRECTORY_URL` as an exact trusted HTTPS endpoint. It uses the independently provisioned authority key from `FLUXBYTE_AUTHORITY_KEY`, with the existing private `FLUXBYTE_POLICY_STATE` directory. No URL credentials, query parameters, fragments, implicit proxy or redirects are allowed. Existing platform-host denial and TLS validation apply. The request sends no package identifier, token, certificate, recipient identity or gaming credentials in its body or query; the endpoint operator still sees ordinary connection metadata, including IP address and requested path. Provision a dedicated, access-controlled endpoint for the recipient/package scope; the client does not implement directory login or publication. Do not publish this metadata as a public directory.

The authority returns a UTF-8 JSON envelope with exactly two fields: `directory` (the exact UTF-8 signed directory document as a JSON string) and `signature` (128 hex characters of raw Ed25519 signature). Sign the concatenation of the domain `fluxbyte-peer-directory-v1\0` (trailing NUL byte) and exact directory bytes. The document includes:

- `schema` (1), `sequence` (positive, monotonically increasing within each package/manifest/recipient scope), `issued_unix`, `expires_unix` (maximum validity 300 seconds).
- `distribution` (independent only), `package`, `manifest_blake3`, `recipient` (public IPv4).
- `peers` (zero to 16 unique entries, each containing `approval_digest`, `server` (exact public IPv4 socket), `server_cert_blake3`, `token_blake3`). No raw secrets, paths, URLs or executable content.

The bounded transport accepts HTTP 200 with identity encoding only, using a three-second connect and five-second request timeout, a 512 KiB envelope cap and a 128 KiB decoded document cap. Signature, schema, time, package, manifest and recipient checks precede durable observation. The local private ledger rejects previously observed sequence rollback, same-sequence equivocation, authority changes and observed wall-clock rollback. A newer valid directory with no matching peer is still recorded before the request is denied. No cached fallback. Missing ledger recovery and authority rotation require trusted operator procedures; an unseen newer directory cannot be inferred from an otherwise valid signature.

## Explicit fetch

Use the existing `fluxbyte-peer fetch` syntax with `directory` instead of the primary peer address and `--directory` instead of `--direct-wan`. Keep the separately provisioned server name, trust PEM, raw token file, approved cache and byte budget. The local approval must already bind the exact peer and recipient, and its current registry grant must pass before and after directory resolution. Only the exact matching peer entry is selected. Additional source endpoints are disallowed in this mode. Existing optional worker and adaptive controls remain available.

The selected peer uses the existing TLS 1.3 certificate pin and bearer-token authentication. Directory expiry is checked before connection, after TLS negotiation before credentials are sent, during paced reads, after receiving payload and at delivery boundaries. Expiry permanently stops that session; manually restart with a new directory. Live registry authorization continues independently. Already in-flight blocking operations remain bounded by existing deadlines and cannot be recalled. The directory is not a real-time reachability proof or a substitute for signed redistribution authorization.

## Scope and production gates

This is a client-side signed directory consumer for one locally provisioned pairing per transfer, not an operational global peer network. Directory publishing and authentication service, multi-peer signed approvals, NAT traversal, public relay admission, abuse prevention, independently authorized WAN tests, Windows ACL enforcement, independent security and legal/platform review, and signed distribution are still required. No public infrastructure is deployed and no protected-game integration is supported.
