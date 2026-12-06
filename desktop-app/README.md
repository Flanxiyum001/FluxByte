# FluxByte Desktop (experimental)

This is the Windows-first Tauri 2 / React / TypeScript application. It links the Rust engine directly; it does not launch an arbitrary CLI, game process, driver installer or third-party launcher. The old Tk application remains a developer tool. No store games, accounts or anti-cheat integrations are supported.

## Developer build (not end-user instructions)

Use a disposable Windows development environment with Rust stable, Node 22+, Python 3, MSVC C++ build tools and the system WebView2 runtime. See the official [Tauri prerequisites](https://v2.tauri.app/start/prerequisites/). From this directory:

```text
npm install --ignore-scripts
npm audit --audit-level=low
python make_icon.py
npm run build
cargo test --manifest-path src-tauri/Cargo.toml
npm run tauri -- build --no-bundle
```

The native executable is built in src-tauri/target/release (unless CARGO_TARGET_DIR overrides it). No installer, signing certificate, automatic updater or public artifact publishing is configured. A generated development executable is not suitable for distribution. Review and commit the npm and Cargo lockfiles before a release; currently CI resolves and audits the dependency graph at build time.

## What works in this first slice

The overview, library, downloads, security and settings pages use real native IPC. An offline synthetic 4 MiB fixture has 1 MiB startup assets and intentionally simulated local source delay. The Rust engine actually signs, verifies, caches and retrieves the data. Progress is cumulative verified bytes at completed batch boundaries. The average verified new-payload rate and approximate ETA derive from actual elapsed time and stored bytes, not wire speed. Resume is explicit and revalidates permissions. Stop is cooperative; in-flight verified writes may finish. Starting again revalidates and reuses cache chunks. The demo cache is session-local. No Play button is enabled; readiness means data verification, not executable or game compatibility. There is no telemetry or account login.

The webview uses bundled assets and a restrictive CSP, no remote frontend or shell/filesystem/network plugins. Only status, provisioned, start and cancel are permitted. The backend accepts fixed mode and selection strings, never a command, executable, path or URL from the webview. There is one in-process transfer at a time.

## Independent publisher testing

By default only the offline demo is enabled. A trusted developer may provision one independent package using an absolute local JSON profile path in FLUXBYTE_DESKTOP_PROFILE and the five trusted approval/registry/state variables in [platform safety](../docs/platform-safety.md). This is not a consumer onboarding flow. Do not accept profiles or authority keys from unknown sources; no production authority is bundled. A configured profile is not an approved package: every start independently verifies the manifest, local approval, signed registry, rollback state, cache, budget and origins before opening a source. No external game is executed. The operator must maintain a stable private state directory, trusted authority and exclusive cache ownership across processes. Do not run multiple instances against the same cache.

Illustrative profile (intentionally invalid placeholders):

```json
{
  "manifest": "ABSOLUTE_MANIFEST_PATH",
  "signature": "128_HEX_CHARACTERS",
  "publisher_key": "64_HEX_CHARACTERS",
  "package": "REVIEWED_INDEPENDENT_PACKAGE",
  "minimum_version": 1,
  "cache": "ABSOLUTE_PRIVATE_PATH/fluxbyte-cache",
  "max_missing_bytes": 0,
  "origins": []
}
```

The desktop does not expose P2P, discovery, VFS mounts, entitlement/login, installer or game execution commands. Independent downloads cooperatively recheck the local registry, stop on denial and use the shared external cache lease and signed logical payload ceiling. Windows ACL assumptions and peer-server/mount revocation limits still apply. External package support remains developer-only until trusted catalog provisioning, automatic registry refresh, runtime GUI tests, Windows cross-account checks, signed distribution and independent security/legal review are complete.

## Validation and next steps

Windows CI compiles the frontend and native executable, executes native backend tests for startup/full cache reuse and pre-cancellation, and audits npm/Rust dependencies. It does not create a signed installer. Windows GUI CI additionally launches the real WebView app, invokes the offline demo through UI Automation and requires verified completion. The existing cross-platform engine tests and mount/audit gates remain mandatory. Next: validate the new GUI smoke gate, signed catalog provisioning, persistent queue and cache eviction, Windows ACL isolation, automatic registry refresh, signed installers and updates. Linux/macOS desktop packaging remains unvalidated.

## Persistent download queue (experimental)

From Library or Downloads, queue a startup or full transfer. The native engine stores at most 64 pending intents in its application-data directory, using an exclusive OS file lock and atomic replacement. Saved jobs are not automatically started on launch, after a failure, or after a successful preceding job. Select Start saved download to explicitly run one. A verified successful run removes its entry; failed, stopped or interrupted jobs remain available for retry. If queue persistence fails, the entry remains and the UI reports the error. Only one transfer can run at a time. This is a manual queue, not an automatic scheduler.

External intents store only an opaque digest of the operator-provisioned profile, never arbitrary URLs, paths, credentials, or publisher keys. Changed profiles must be reviewed and requeued. On every explicit start the same signed manifest, approval, registry, cache lease and quota gates are rechecked. No protected title support, arbitrary execution, automatic external downloads or unsigned installer is introduced. The offline demo cache is still temporary across app sessions; only queue intent persists. External verified cache reuse follows existing policy.

Corrupt, oversized or non-regular metadata fails closed without being overwritten. A second app instance cannot edit a locked queue. The queue is not a tamper-resistant authorization database; the local OS account and data directory must remain trusted. Windows ACL enforcement, independent security/legal review and signed installers remain outstanding.

## Signed publisher catalog (experimental)

External desktop transfers now require a locally provisioned catalog in addition to the existing profile, publisher manifest signature, signed approval registry, cache lease and quota. Set FLUXBYTE_DESKTOP_CATALOG and FLUXBYTE_DESKTOP_CATALOG_SIGNATURE to absolute regular files, and provision the same trusted FLUXBYTE_AUTHORITY_KEY used for registry verification. The authority signs the exact UTF-8 catalog bytes with the domain prefix `fluxbyte-desktop-catalog-v1\0` (NUL byte); the signature file is 64 raw Ed25519 bytes. Never use the public demo signing key. Schema 1 has issued_unix, expires_unix (maximum 24-hour validity) and entries (maximum 256). Each entry has package, publisher, title, distribution (must be independent), profile_blake3, publisher_key_blake3 (raw 32-byte public key digest) and manifest_blake3. Digests are lowercase hex. Metadata contains no executable commands, source URLs or paths. The Library displays only signature-verified fresh entries; entries do not themselves grant permission or initiate transfers. Every external desktop start rechecks the exact profile, publisher key and manifest binding before existing policy checks and network access. Missing catalog denies external desktop transfers; the offline demo remains available. CLI authorization is unchanged.

This is a local catalog preview, not a remotely hosted store or multi-profile installer. The trusted local authority and files must be protected. Catalog freshness is checked at start, not continuously; registry live checks remain active. The catalog does not maintain its own rollback ledger, so replay within its validity window remains possible; it never overrides the registry's durable rollback checks. Operator review of independent distribution rights, legal/platform authorization, Windows ACL and signed installer gates remain required.
