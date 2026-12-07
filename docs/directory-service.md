# Recipient-authenticated directory service (local validation only)

The experimental `fluxbyte-directory-serve ABSOLUTE_CONFIG_PATH` command serves a single previously signed peer directory on an explicit loopback address using HTTPS with TLS 1.3 mutual authentication. It does not accept peer registrations, sign records, handle arbitrary paths or route requests. The offline authority signing seed is never needed by this process.

Supply a private operator-managed JSON configuration (unknown fields are rejected):

- `bind`: explicit loopback IP and port, not a wildcard.
- `server_cert`, `server_key`: absolute paths to the service certificate chain and private TLS key PEM.
- `recipient_trust`: absolute path to exactly one trusted client certificate or dedicated client CA PEM; `recipient_cert_blake3`: exact 64-character BLAKE3 digest of the recipient leaf certificate in DER form.
- `authority_key`: absolute path to the authority's hex-encoded public verification key. Never supply the signing seed.
- `directory_file`, `registry_file`, `registry_signature`: absolute paths to the offline-published envelope, signed registry bytes and raw registry signature.
- `scope_blake3`: exact directory scope digest used in the published filename; `fetch_approval_digest`, `serve_approval_digest`: exact approved pairing grant digests, provisioned by the trusted operator.
- `state`: existing dedicated private absolute directory named `fluxbyte-directory-service-state`; `max_connections`: 1–64.

Use Unix mode 0700 for private state and 0600 for private TLS keys. Windows ACL enforcement remains pending. Only GET /directory HTTP/1.1 is accepted. The server verifies client TLS authentication and exact leaf pin before accessing the directory. It revalidates both registry grants, signatures, scope, expiry and durable monotonic observations on every request. Expired, missing or revoked inputs produce denial, never stale fallback. Connections are bounded to five seconds of socket I/O; listener lifetime is at most five minutes, with a finite connection budget and 8 KiB request-header cap. Local filesystem operations are not covered by the socket deadline. No directory contents are logged. This is a single sequential service, not a general HTTP framework.

The existing directory client supports optional `FLUXBYTE_PEER_DIRECTORY_IDENTITY` (absolute client certificate and private key combined PEM, private mode on Unix) and `FLUXBYTE_PEER_DIRECTORY_TRUST` (absolute PEM containing exactly one dedicated server trust certificate). Both must be configured together. In this mode the client requires TLS 1.3, normal certificate and hostname verification, exclusive provisioned trust, no proxies or redirects and bounded responses. Without either setting the existing signed-directory HTTPS mode is unchanged. Never reuse gaming credentials, the peer payload token, or an authority signing key as a TLS identity.

The client still checks signed peer directory entries and independent-content authorization before fetching data. The service trusts operator configuration to bind its TLS recipient and grant digests to the intended offline-published scope. This is not automatic identity enrollment, public reachability proof, or a production online discovery network. No reverse proxy, port forwarding or public deployment is authorized. Production multi-peer grants, admission/rate limits, operational review, certificate lifecycle, Windows ACLs, real WAN testing and independent security/legal/platform validation remain required.
