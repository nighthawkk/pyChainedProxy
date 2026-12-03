# Changelog

All notable changes to `pyChainedProxy` are documented in this file.

## [2.0.0] - 2026-12-03

### Breaking Changes
- Dropped Python 2 support; now requires **Python 3.9+**.
- Removed the undeclared runtime dependency on `six` (the package now has zero runtime dependencies).
- Removed the unsafe `ctypes.CDLL` OpenSSL compression hack in `DisableSSLCompression()` in favor of native `ssl.OP_NO_COMPRESSION`.

### Added
- **Per-request & thread-safe proxy chains** (resolves [#10](https://github.com/nighthawkk/pyChainedProxy/issues/10)):
  - `proxy_chain(...)` context manager backed by `contextvars.ContextVar` (safe across threads and async tasks).
  - `create_connection(..., proxy_chain=...)` helper requiring no global socket monkey-patching.
  - `ChainedProxyHandler` (`urllib.request` HTTP/HTTPS handler) and `ChainedProxyHTTPConnection` / `ChainedProxyHTTPSConnection`.
  - `make_requests_adapter(chain)` for attaching independent chains to `requests.Session` instances.
  - `socksocket(..., proxy_chain=...)`, `clearproxy()`, and `clearproxies()`.
- **Modern TLS & TLS-in-TLS chaining**:
  - Replaced removed `ssl.wrap_socket` (broken on Python 3.12+) with `ssl.SSLContext` (`PROTOCOL_TLS_CLIENT` / `PROTOCOL_TLS_SERVER`), SNI (`server_hostname`), OpenSSL 3–compatible defaults, and cross-platform default CA store fallback.
  - Added `TLSSocketWrapper` using `ssl.MemoryBIO` so consecutive TLS/HTTPS proxy hops and HTTPS targets over HTTPS proxies work natively.
  - Added SHA-256 certificate fingerprint pinning alongside SHA-1 and enforced RFC 6125 single-label wildcard matching and SAN/IP checking in `SSL_CheckName` / `SSL_CheckPeerName`.
- **IPv6 & modern URL parsing**:
  - Full SOCKS5 IPv6 (`ATYP=0x04`) request and response support.
  - Bracketed IPv6 URLs (`socks5://[::1]:1080/`), `socks5h://`, case-insensitive schemes, and percent-encoded credentials in `parseproxy()`.
- **Working CLI**: Rebuilt `Main()` / `python -m pyChainedProxy` with `argparse` (`--version`, `--debug`, `--proxy`, `--timeout`, `--fetch`, `--no-system-defaults`).
- **Packaging, CI, and Test Suite**:
  - Migrated to PEP 621 `pyproject.toml`, added `py.typed`, `.gitignore`, GitHub Actions CI (Python 3.9–3.13 across Linux/macOS/Windows), and a full local integration test suite under `tests/`.
  - Removed committed `build/`, `dist/`, `*.egg-info/`, and `*.pyc` artifacts from the repository.

### Fixed
- **Double URL bug** ([#5](https://github.com/nighthawkk/pyChainedProxy/issues/5)): Transparent HTTP proxy mode no longer prepends `http://host` when the request target is already an absolute URI (`http://...` or `https://...`).
- **Transparent HTTP proxy corruption**: Replaced string-coerced `str(bytes)` / `.replace("b'", "")` buffer mangling with pure `bytes` buffering, proper `send()` return byte count, binary body preservation, and `PATCH`/`TRACE` method recognition.
- **SOCKS5 bugs**: Fixed `chr(len(...)).encode()` UTF-8 length corruption for lengths >= 128 or multi-byte UTF-8 credentials, fixed `chosenauth[1] == 0xFF` comparison bug, and normalized IPv4/IPv6 bound addresses returned by `getproxysockname()`.
- **SOCKS4 / SOCKS4a Python 3 crash**: Fixed `TypeError: can't concat str to bytes` when sending user ID or remote hostname, and fixed `if rmtrslv != None:` always reporting `0.0.0.1` as peername.
- **EOF infinite loop**: Fixed `__recvall()` checking `d == ''` instead of `not d` (`b''`), which caused a 100% CPU infinite loop if a proxy closed the connection mid-handshake.
- **Authenticated HTTPS proxy bug**: Prevented `https://user:pass@proxy:443` from misinterpreting HTTP auth credentials as TLS client-cert / CA-bundle file paths.
- **Socket & options leaks**: Fixed `__do_connect()` leaking file descriptors and discarding caller timeouts/sockopts, fixed `getproxypeername()` crashing with `OSError`, fixed `connect_ex()` bypassing proxy chains, and fixed `makefile()` printing `"Python 3"` to stdout and failing to return standard buffered/text streams.
- **HTTP CONNECT hardening**: Rejected CRLF injection in host/credentials, added IPv6 bracket formatting and `Host: host:port`, handled reasonless HTTP status lines, and bounded response header reads.
- **`usesystemdefaults()`**: Checked both `no_proxy` and `NO_PROXY`, skipped empty entries, and avoided unexpected mutation of `os.environ` by default.
- **Default chain expansion**: Fixed multi-hop chains containing default ports (`None`) or mid-chain `PROXY_TYPE_DEFAULT` entries.
- **`Main()` crash**: Fixed undefined `args` `NameError` in the CLI entry point.

## [1.3] - 2024-08-14
- Previous release on PyPI (Python 3 SOCKS5 auth fix from PR #8 and cleanup from PR #9).
