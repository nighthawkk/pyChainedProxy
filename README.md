# pyChainedProxy

[![CI](https://github.com/nighthawkk/pyChainedProxy/actions/workflows/ci.yml/badge.svg)](https://github.com/nighthawkk/pyChainedProxy/actions/workflows/ci.yml)
[![PyPI version](https://img.shields.io/pypi/v/pyChainedProxy.svg)](https://pypi.org/project/pyChainedProxy/)
[![Python versions](https://img.shields.io/pypi/pyversions/pyChainedProxy.svg)](https://pypi.org/project/pyChainedProxy/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**A zero-dependency, pure-Python 3 library for chaining multiple proxy servers across SOCKS4/4a, SOCKS5, Tor, HTTP/HTTPS, and TLS/SSL tunnels.**

```text
+--------+      +----------+      +----------+             +----------+      +---------------+
| Client | <--> | Proxy 1  | <--> | Proxy 2  | <--> ... <> | Proxy N  | <--> | Target Server |
+--------+      | (SOCKS5) |      | (HTTPS)  |             | (SOCKS4) |      +---------------+
                +----------+      +----------+             +----------+
```

---

## Highlights

- **Arbitrary Multi-Hop Chaining** — Combine `socks4`, `socks4a`, `socks5`, `socks5h`, `tor`, `http`, `httpc`, `https`, `httpcs`, and `ssl` proxies in any order.
- **Zero Runtime Dependencies** — Pure Python standard library (`Python >= 3.9`, tested through `3.13`). No `six`, no native extensions required.
- **Modern TLS & TLS-in-TLS** — Built on `ssl.SSLContext` (Python 3.12+/3.13+ and OpenSSL 3 ready) with SNI, cross-platform CA store fallback, RFC 6125 wildcard matching, SHA-256 / SHA-1 certificate pinning, and `ssl.MemoryBIO` layering for consecutive HTTPS/SSL hops.
- **Thread-Safe & Per-Request Isolation** — Use isolated chains per thread, session, or request via `proxy_chain(...)`, `ChainedProxyHandler` (`urllib.request`), `make_requests_adapter(...)` (`requests`), or `create_connection(...)` without global socket monkey-patching.
- **IPv4 & IPv6 Support** — Supports bracketed IPv6 URLs (`socks5://[::1]:1080/`), `!`-delimited specs, and SOCKS5 IPv6 (`ATYP=0x04`) requests and replies.
- **Backward Compatible** — Preserves the classic `pyChainedProxy` / SocksiPy API (`socksocket`, `setdefaultproxy`, `adddefaultproxy`, `setproxy`, `wrapmodule`, `parseproxy`).

---

## Installation

```bash
pip install pyChainedProxy
```

With optional `requests` session adapter support:

```bash
pip install "pyChainedProxy[requests]"
```

For local development:

```bash
git clone https://github.com/nighthawkk/pyChainedProxy.git
cd pyChainedProxy
pip install -e ".[dev]"
```

---

## Quick Start & Recipes

### 1. Per-Opener Chain with `urllib.request` (No Monkey-Patching)

```python
import urllib.request
import pyChainedProxy as socks

chain = [
    "socks5://127.0.0.1:9050/",               # Hop 1: Tor / SOCKS5
    "http://user1:pass@proxy.example:8080/",  # Hop 2: Authenticated HTTP proxy
]

opener = urllib.request.build_opener(socks.ChainedProxyHandler(chain))
with opener.open("https://httpbin.org/ip", timeout=15) as resp:
    print(resp.read().decode())
```

### 2. Per-Session Rotating Chains with `requests` (Thread-Safe)

Ideal for multi-threaded workloads where every thread or request routes through a fixed private proxy into a different public proxy:

```python
from concurrent.futures import ThreadPoolExecutor
import requests
import pyChainedProxy as socks

def fetch_via(public_proxy: str) -> dict:
    session = requests.Session()
    adapter = socks.make_requests_adapter([
        "socks5://private-proxy.example:1080",
        public_proxy,
    ])
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    return session.get("https://httpbin.org/ip", timeout=15).json()

public_proxies = [
    "http://proxy-a.example:8080",
    "socks5://proxy-b.example:1080",
    "httpcs://user:pass@proxy-c.example:443",
]

with ThreadPoolExecutor(max_workers=3) as pool:
    for result in pool.map(fetch_via, public_proxies):
        print(result)
```

### 3. Thread-Safe Scoped Chains (`proxy_chain` Context Manager)

`proxy_chain(...)` uses `contextvars.ContextVar`, so chains stay isolated per thread and per async task — even when global `socket.socket` monkey-patching is active:

```python
import socket
import urllib.request
import pyChainedProxy as socks

raw_socket = socket.socket
socket.socket = socks.socksocket

try:
    with socks.proxy_chain(
        ["socks5://127.0.0.1:9050", "httpc://user:pass@proxy.example:8080"],
        routes={"localhost": [socks.PROXY_TYPE_NONE]},
    ):
        with urllib.request.urlopen("http://ip-api.com/json", timeout=15) as resp:
            print(resp.read().decode())
finally:
    socket.socket = raw_socket
```

### 4. Direct TCP Socket Connections (`create_connection` / `socksocket`)

```python
import pyChainedProxy as socks

with socks.create_connection(
    ("example.com", 80),
    timeout=10,
    proxy_chain=[
        "socks5://127.0.0.1:9050",
        "httpc://proxy.example:8080",
    ],
) as sock:
    sock.sendall(b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
    print(sock.recv(4096).decode("utf-8", errors="replace"))
```

You can also configure a `socksocket` directly:

```python
import pyChainedProxy as socks

with socks.socksocket() as s:
    s.setproxy(socks.PROXY_TYPE_SOCKS5, "127.0.0.1", 9050)
    s.addproxy(socks.PROXY_TYPE_HTTP_CONNECT, "proxy.example", 8080, True, "user", "pass")
    s.connect(("example.com", 443))
```

### 5. Global Default Chain, Bypass Routes & System Environment

```python
import socket
import urllib.request
import pyChainedProxy as socks

# Optional verbose handshake logging
socks.DEBUG = print

# Configure a global default chain
socks.setdefaultproxy()
for hop in [
    "socks5://127.0.0.1:9050/",
    "http://user1:pass@proxy.example:8080/",
]:
    socks.adddefaultproxy(*socks.parseproxy(hop))

# Bypass proxies for specific hosts
socks.setproxy("localhost", socks.PROXY_TYPE_NONE)
socks.setproxy("127.0.0.1", socks.PROXY_TYPE_NONE)

# Or populate from ALL_PROXY / HTTPS_PROXY / HTTP_PROXY / NO_PROXY:
# socks.usesystemdefaults()

# Monkey-patch socket globally (or scope to one module via socks.wrapmodule(mod))
raw_socket = socket.socket
socket.socket = socks.socksocket
try:
    with urllib.request.urlopen("http://ip-api.com/json", timeout=15) as resp:
        print(resp.read().decode())
finally:
    socket.socket = raw_socket
```

### 6. HTTPS / TLS Proxies, Custom CAs & Certificate Pinning

```python
import urllib.request
import pyChainedProxy as socks

# Use a custom CA bundle (defaults to system CA store automatically)
socks.setdefaultcertfile("/path/to/custom-ca.pem")

# Pin expected hostname and optional SHA-256 (or SHA-1) fingerprint after a comma:
chain = [
    "httpcs://alice:secret@proxy1.example,proxy1.example/<sha256-hex>:443",
    "httpcs://bob:secret@proxy2.example:443",
]

opener = urllib.request.build_opener(socks.ChainedProxyHandler(chain))
with opener.open("https://example.com", timeout=15) as resp:
    print(resp.status)
```

---

## Proxy Specification Reference

### Supported Schemes

| Scheme | Constant | Default Port | Description |
| :--- | :--- | :---: | :--- |
| `socks5`, `socks5h`, `socks` | `PROXY_TYPE_SOCKS5` | `1080` | SOCKS5 (IPv4, IPv6, remote DNS, username/password auth) |
| `tor` | `PROXY_TYPE_TOR` | `9050` | SOCKS5 with Tor's default port |
| `socks4`, `socks4a` | `PROXY_TYPE_SOCKS4` | `1080` | SOCKS4 / SOCKS4a (remote DNS when `rdns=True`) |
| `http` | `PROXY_TYPE_HTTP` | `8080` | HTTP proxy (uses `CONNECT` automatically for chaining & non-HTTP ports) |
| `httpc` | `PROXY_TYPE_HTTP_CONNECT` | `8080` | Explicit HTTP `CONNECT` tunnel |
| `https` | `PROXY_TYPE_HTTPS` | `443` | HTTP proxy over TLS (supports TLS-in-TLS chaining) |
| `httpcs` | `PROXY_TYPE_HTTPS_CONNECT` | `443` | Explicit HTTP `CONNECT` tunnel over TLS |
| `ssl` | `PROXY_TYPE_SSL` | `443` | Raw TLS tunnel with certificate & hostname verification |
| `ssl-weak` | `PROXY_TYPE_SSL_WEAK` | `443` | TLS tunnel with certificate verification disabled |
| `ssl-anon` | `PROXY_TYPE_SSL_ANON` | `443` | Anonymous-cipher TLS tunnel (when enabled by OpenSSL) |
| `none` | `PROXY_TYPE_NONE` | `0` | Direct connection (bypass proxy) |
| `default`, `defaults` | `PROXY_TYPE_DEFAULT` | `0` | Splice the active default proxy chain |

### Specification Syntax

`parseproxy()` accepts three formats:

| Format | Example |
| :--- | :--- |
| **Standard URL** (recommended) | `socks5://user:p%40ss@proxy.example:1080/` |
| **IPv6 URL** | `socks5://[::1]:1080/` or `socks5://user:pass@[2001:db8::1]:9050` |
| **TLS cert names / pinning** | `https://proxy.example,alt.example/<sha256>:443` |
| **Legacy `!`-delimited** (IPv6-safe) | `socks5!::1!1080!1!user!pass` |
| **Legacy `:` shorthand** | `socks5:127.0.0.1:9050`, `none`, `default` |

> **Note:** Credentials in `scheme://user:pass@host:port` URLs are percent-decoded automatically (`%40` → `@`, `%3A` → `:`), and `rdns` defaults to `True` to prevent local DNS leaks.

---

## Command-Line Interface

`pyChainedProxy` installs both `pyChainedProxy` and `pychainedproxy` console scripts (or invoke via `python -m pyChainedProxy`):

```bash
# Fetch a URL through a two-hop chain with debug output
pyChainedProxy \
  --proxy socks5://127.0.0.1:9050 \
  --proxy httpc://user:pass@proxy.example:8080 \
  --timeout 15 \
  --debug \
  --fetch https://httpbin.org/ip

# Validate and inspect parsed proxy hops
python -m pyChainedProxy -p socks5://[::1]:1080 -p http://proxy.example:8080

# Show version
pyChainedProxy --version
```

| Flag | Description |
| :--- | :--- |
| `-p SPEC`, `--proxy SPEC` | Append a proxy hop to the chain (repeatable). |
| `--fetch URL` | Perform an HTTP(S) GET request through the chain and write the response body to stdout. |
| `--timeout SECONDS` | Connection timeout in seconds (default: `15.0`). |
| `--debug` | Print verbose proxy handshake diagnostics. |
| `--no-system-defaults` | Ignore `ALL_PROXY`, `HTTPS_PROXY`, `HTTP_PROXY`, and `NO_PROXY` environment variables. |
| `--version` | Print installed version and exit. |

---

## API Overview

### Core Functions & Classes

| Symbol | Purpose |
| :--- | :--- |
| `socksocket(family, type, proto, *, proxy_chain=None)` | Drop-in `socket.socket` subclass supporting multi-hop chains, `connect_ex()`, `makefile()`, and context-manager usage. |
| `create_connection(address, timeout=..., source_address=None, proxy_chain=None)` | Open a connected `socksocket` through `proxy_chain` without global state. |
| `proxy_chain(chain, *, dest="*", routes=None, inherit_global=True)` | Thread-safe & async-safe context manager scoping proxy routes. |
| `ChainedProxyHandler(chain=None, *, context=None, debuglevel=0)` | `urllib.request` HTTP/HTTPS opener handler (handles TLS-in-TLS automatically). |
| `make_requests_adapter(chain, **adapter_kwargs)` | Build a `requests.adapters.HTTPAdapter` bound to an independent chain. |
| `parseproxy(spec)` | Parse a proxy URL or legacy spec string into positional arguments for `addproxy` / `adddefaultproxy`. |
| `setdefaultproxy(...)` / `adddefaultproxy(...)` | Set or append hops on the global default chain (`"*"`). |
| `setproxy(dest, ...)` / `addproxy(dest, ...)` | Set or append hops for a specific destination hostname or IP. |
| `clearproxies()` | Remove all globally configured routes. |
| `usesystemdefaults(*, clear_env=False)` | Load routes from `NO_PROXY`, `ALL_PROXY`, `HTTPS_PROXY`, and `HTTP_PROXY`. |
| `setdefaultcertfile(path)` | Override the CA certificate bundle used for TLS proxy verification. |
| `wrapmodule(module)` | Replace `module.socket.socket` and `module.socket.create_connection`. |

### Exception Hierarchy

```text
Exception
 └── ProxyError
      ├── GeneralProxyError   # Protocol framing, EOF, bad input/type, CRLF rejection
      ├── Socks5AuthError     # SOCKS5 auth negotiation or credential failure
      ├── Socks5Error         # SOCKS5 server reply error (RFC 1928)
      ├── Socks4Error         # SOCKS4 / SOCKS4a server rejection
      └── HTTPError           # Non-200 HTTP proxy CONNECT status
```

All custom errors carry a `(code, message)` tuple in `exc.args[0]`.

---

## Upgrading from v1.x to v2.0

| Change | Details |
| :--- | :--- |
| **Python 3.9+ only** | Python 2 support and the undeclared `six` dependency have been removed. |
| **Modern TLS** | `ssl.wrap_socket` (removed in Python 3.12) was replaced with `ssl.SSLContext` and `ssl.MemoryBIO`. |
| **No stdout spam** | `socksocket.makefile()` no longer prints `"Python 3"` and now returns standard buffered/text streams. |
| **Thread-safe chaining** | Prefer `proxy_chain(...)`, `ChainedProxyHandler`, or `make_requests_adapter(...)` for concurrent requests. |

See [CHANGELOG.md](CHANGELOG.md) for the complete list of bug fixes and improvements.

---

## Development & Testing

The test suite runs entirely offline using real loopback TCP/TLS mock proxy servers and requires no third-party packages (OpenSSL CLI is used to generate ephemeral test certificates):

```bash
python3 -W error -m unittest discover -s tests -v
```

See [examples/basic_usage.py](examples/basic_usage.py) for standalone usage snippets.

---

## Attribution & License

Originally derived from **SocksiPy** (© 2006 Dan-Haim) and **PySocksipyChain**.

Licensed under the **MIT License** — see [LICENSE](LICENSE) for details.
