# Windows WinFsp adapter (experimental)

FluxByte now has an optional Windows data-drive adapter using the portable verified VFS. It does not launch games or install drivers. It is not production-ready.

## Prerequisites and security gate

Use an isolated Windows x64 MSVC test machine or disposable VM, stable Rust, MSVC build tools, and an independently installed, security-patched official WinFsp driver plus development libraries. Earlier WinFsp releases have known security vulnerabilities (CVE-2026-3006 and CVE-2026-7162). The hosted CI test fixture pins official 2.2.26194 (2026 Beta3) and verifies its published SHA-256 and Authenticode signature. This is a prerelease, not a recommendation to install a beta driver on a daily-use or gaming PC. Check [official releases](https://github.com/winfsp/winfsp/releases) and security updates before installing anything. Do not disable Windows protections. FluxByte does not enforce the installed driver version itself.

The optional Rust wrapper winfsp_wrs is MIT-licensed. The external WinFsp driver has separate GPLv3 terms with a FLOSS exception; formal project and distribution license review is pending.

## Demo

In PowerShell under your normal test account, select an unused drive letter (R: is an example):

```powershell
$sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
cargo run --features windows-winfsp --bin fluxbyte-winfsp -- demo R: $sid
```

Open a second PowerShell window under the same account:

```powershell
Get-ChildItem R:\assets
Get-Content R:\ASSETS\HELLO.TXT
(Get-Item R:\assets\deferred.bin).Length
```

Use Enter in the first terminal for graceful unmount. The synthetic demo has a temporary cache, a small text file and a deferred 4 MiB asset. No external game or network source is used. Windows may read ahead or inspect content; metadata does not itself request payload. Normal authorized packages can use:

```text
cargo run --features windows-winfsp --bin fluxbyte-winfsp -- mount MANIFEST SIG_HEX PUBKEY_HEX PACKAGE MIN_VERSION PRIVATE_CACHE INDEX_HASH DRIVE ACCOUNT_SID MAX_MISSING_BYTES [--prepare-startup] [HTTPS_ORIGIN ...]
```

Use independently trusted publisher metadata, a private cache and your actual individual account SID. The driver can reject the mount if the letter is occupied. The CLI supports HTTPS origins; SDK users can construct Vfs with paired PeerSource objects. Files are read-only and not intended for execution. The namespace rejects case-insensitive collisions, DOS device names, trailing dots, alternate streams, and malformed paths. The ACL is intended to restrict ordinary access to the selected account; administrators and privileged processes are out of scope. No claim of tested cross-account isolation until a separate security test passes.

The mount callback supports bounded reads (up to 1 MiB), directory listing, metadata, case-insensitive lookup and graceful foreground unmount. No writable overlay, automatic driver installation, protected game integration, executable streaming, or universal mmap compatibility. Windows build, runtime smoke test, cross-account ACL tests, driver and dependency review are required before release.
