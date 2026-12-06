# Automated releases

FluxByte currently ships **experimental source previews**, not signed desktop installers or approved commercial-game integrations.

The Automatic FluxByte alpha releases workflow follows successful **push** runs of Rust prototype CI on main. The release policy independently checks the exact current main commit, originating repository, workflow path, run attempt, every job result, and required platform, actual mount, benchmark and dependency-audit steps. When the modern desktop exists in that commit, it additionally requires its Windows build, backend tests, actual GUI demo smoke test and both dependency audits. Pull requests test the release policy without publishing. Failed, missing, cancelled, skipped required jobs or steps, and stale commits cannot publish. If a newer main commit supersedes a run, only the newer validated head is eligible.

## Versions and notes

The root Cargo.toml package version is the base (currently 0.1.0). The CI run number becomes the alpha build identifier: for example v0.1.0-alpha.42. Numbers can have gaps. Re-running the same CI run uses the same tag; the pipeline will never move an existing tag or overwrite a release. Maintainers intentionally bump the base version for feature milestones (and synchronize other package versions when appropriate). The workflow never infers major/minor compatibility or promotes a stable release.

GitHub generates release notes from actual changes and merged pull requests, organized by labels in .github/release.yml. Use security, account-safety, enhancement, feature, desktop, networking, performance, bug, or fix labels for useful categories. Each release also includes its exact tested commit and CI evidence link. No invented changelog entries.

The publish job has narrowly scoped write permission, no checkout, no untrusted artifact downloads, no personal access token, and no release signing secrets. It creates the tag at the tested SHA, verifies the tag target and creates a prerelease marked not latest. Repository tag protection or permissions may block publication; do not weaken those protections to make a release succeed. If interrupted after tag creation, a rerun may finish publishing only when that tag still points to the same commit. If retrying CI after a failure, rerun all jobs so required evidence is available for the same run attempt.

## Release gates still required

GitHub provides the automatically generated source ZIP and tarball. No executable, installer, auto-update manifest or unreviewed build artifact is uploaded. Alpha releases do not certify platform compatibility, legal rights, anti-cheat compatibility or production safety. Passing advisory audits may still report maintenance warnings. The desktop build pipeline is distinct from signing and distribution.

Before publishing binary beta or stable releases, require reviewed dependency lockfiles, reproducible build inputs, artifact provenance/checksums, code-signed installers, signed update metadata, runtime GUI and cross-account tests, independent security and legal review, and explicit publisher/platform approval for any protected title. Automatic stable publication is disabled.

Release page: https://github.com/Flanxiyum001/FluxByte/releases
