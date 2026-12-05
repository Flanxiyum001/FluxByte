# Parallel multi-source delivery

FluxByte distributes distinct verified chunks across approved sources. This is a receiver-side batch scheduler, not a public swarm or bandwidth multiplier.

## Use

```text
cargo run -- all MANIFEST SIG_HEX PUBKEY_HEX PACKAGE MIN_VERSION CACHE MAX_MISSING_BYTES --workers 4 https://origin-a.example/chunks/ https://origin-b.example/chunks/
cargo run --bin fluxbyte-peer -- fetch startup MANIFEST SIG_HEX PUBKEY_HEX PACKAGE MIN_VERSION CACHE PEER_A NAME_A TRUST_A TOKEN_A MAX_MISSING_BYTES --workers 4 --peer PEER_B NAME_B TRUST_B TOKEN_B https://origin.example/chunks/
```

These commands are templates. Every origin must be authorized; every peer must be manually paired with its own independently verified certificate/name and token file. Discovery hints do not establish trust. Do not configure duplicate endpoints. The CLI prints successfully stored payload bytes by source position, not wire throughput. Use all instead of startup to retrieve the entire verified inventory. A fully cached package can be verified with no network sources using the main CLI.

For Rust applications, create SourcePool::new with boxed Send ChunkSource implementations and worker count; call its deliver method. Prepared::prepare uses the same pool automatically, or use Prepared::prepare_with_workers for explicit concurrency. The existing sequential delivery API is unchanged for callers that need it.

## Scheduler guarantees and limitations

- One to eight workers (default four), at most sixteen configured source objects. Effective batch width is capped by source count; one source remains sequential. Cache-only verification uses one slot.
- Startup phase completes before deferred work. Instant Play demand requests are prioritized at the next batch boundary.
- Each batch selects unique manifest chunks and reserves missing-byte allowance before launching workers. Cache hits are reverified and not charged. Verified in-flight writes may finish after cancellation or another worker's failure.
- Primary source assignments rotate. A failing or corrupt source is retried at most twice per chunk before alternatives. Only successful verified storage is credited. Source locks serialize requests to each configured object; no lock is held across another source.
- Workers join at batch boundaries. A slow source can delay a batch; this is not a fully adaptive work-stealing scheduler. The sender is still sequential, and duplicate endpoint configurations are not deduplicated.
- Use one active delivery/session with exclusive write ownership of a private cache. Custom sources must have bounded I/O and allocation. No global bandwidth limiter, congestion tuning, WAN traversal or commercial game integration.

Unit tests use synthetic data, including a two-source synchronization test that requires concurrent in-flight requests. They do not establish real network speedup. Benchmark actual authorized LAN peers and HTTPS endpoints at controlled bandwidth before making performance claims.
