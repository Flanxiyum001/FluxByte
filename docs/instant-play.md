# Instant Play SDK (experimental)

FluxByte now exposes a cooperative asset loader for publishers who integrate the SDK into their own application. This is not a universal game launcher or cloud gaming. The host application binary is already installed and executes locally; only its authorized assets are delivered progressively.

## Run the original demo

```sh
cargo run --example instant_play
cargo run --example instant_play -- --scripted
```

Cell Quest is a small native terminal game. Collect energy cells with c, move to the next room with n, quit with q. It displays the first playable room after verifying the startup subset, then starts a background worker that retrieves the remaining room and optional assets. Missing content pauses at a loading boundary. The scripted run verifies all three cells can be collected and full delivery completes. It reports elapsed time and verified bytes, with simulated 80 ms per source request. No real network transfer, commercial game or graphical FPS benchmark is represented.

## Integrating a publisher-controlled application

1. Split assets into existing FluxByte chunks of at most 4 MiB. Set startup flags for every chunk needed for the first interactive screen.
2. Construct an AssetIndex (schema 1), with asset entries containing a logical ID, startup flag and ordered array of chunk hashes. Store the serialized index as a startup chunk (maximum 1 MiB).
3. Sign the existing manifest containing the index and all asset chunks. Provide the expected index hash, package identity, public key and version floor independently to the application.
4. Use Prepared::prepare with verified manifest, private Cache, approved boxed ChunkSource implementations (Send) and an explicit missing-byte budget. The existing HttpsSource and PeerSource can be supplied.
5. Load initial assets with startup_asset. Render the first interactive state. Call start to spawn background delivery.
6. Call read_asset from a loading thread or non-frame-critical code. Some(bytes) is fully verified content; None is pending and queues missing chunks ahead of normal background work. Use a loading screen or retry later. Errors must be handled without inventing asset content.
7. Monitor progress, handle failure, call cancel or wait as needed. Verified cached chunks remain after interruptions. The same package can be prepared again with the same cache.

## Optional predictive streaming

Before calling start, opt in with Prepared::enable_prediction(priority_bytes), from 1 byte to 64 MiB. Optionally use seed_transition(from,to) for publisher-known logical asset transitions and observe_asset(initial_id) before starting. Both IDs must exist in the authenticated asset catalog. Session::read_asset observes distinct consecutive accesses; polling the same asset does not train the model repeatedly. Session::prediction_stats exposes local edge count, queued chunks and conservative prioritized logical bytes. Session::disable_prediction clears all guesses and history; it does not stop regular delivery.

The model counts transitions, retains at most 512 recently updated edges and chooses up to two successors with at least two observations (publisher hints count as two). A new access replaces stale guesses. The prediction queue holds at most 256 unique deferred chunk hashes. Demand wins at the next batch boundary, then predictions, then normal background order. Predicted bytes are conservatively charged when selected, including cache hits, and also limited by the remaining session budget. The normal verified source pool still enforces actual missing-byte reservations. This is reordering of the existing full background download, not a separate download budget or bandwidth limiter. It cannot preempt active requests, guarantee stall-free gameplay or prevent the normal worker from encountering a failed chunk. No model persistence or telemetry. The VFS mounts still use explicit read-ahead, not automatic prediction.

Try the synthetic scripted demo with cargo run --example instant_play -- --scripted --predictive. Results are not a network benchmark or proof of speedup.

## Constraints

- Up to 4096 named assets; 256 chunk references and 64 MiB per asset; logical ASCII alphanumeric/underscore/hyphen identifiers only.
- Ordered chunk references may be reused across assets. All references must belong to the signed package. Startup assets may reference only startup chunks; recursive index references are rejected.
- No remote data is treated as executable code by the SDK. Authenticity is not proof of safe format parsing; the integrating publisher must validate asset formats.
- A bounded source pool (default four workers, maximum eight, capped by source count) with demand scheduling between batches; no preemption of in-flight requests. Use Prepared::prepare_with_workers to configure concurrency. Read operations perform synchronous disk I/O and verification. Cancellation waits for current bounded source operations. No eviction, disk-wide quota, frame-time guarantee, or real-time bandwidth limiter.
- A failed batch stops further background delivery after its in-flight workers finish. Restart against the same verified cache to retry. The byte budget counts stored payload during preparation and background delivery, not network overhead or existing data.
- Only authorized, redistributable content; no Steam/DRM/anti-cheat integration. Existing graphical game integration, measured first-frame performance, real network benchmarks and security review are future release gates.
