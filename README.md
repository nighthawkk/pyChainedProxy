# pyChainedProxy

A pure-Python 3 library (zero runtime dependencies) for chaining multiple proxy servers across **HTTP**, **HTTP CONNECT**, **HTTPS**, **SOCKS4 / SOCKS4a**, **SOCKS5**, **Tor**, and **TLS/SSL** hops.

```text
Client <--> Proxy(1) <--> Proxy(2) <--> ... <--> Proxy(n) <--> Target Server
```

PyPI: https://pypi.org/project/pyChainedProxy/

## Features

- **Multi-hop proxy chaining**: Mix and match `socks4`, `socks4a`, `socks5`, `socks5h`, `tor`, `http`, `httpc`, `https`, `httpcs`, and `ssl` hops in any order.
- **Python 3.9–3.13+ & OpenSSL 3 ready**: Uses Python's modern `ssl.SSLContext` and `ssl.MemoryBIO` (including TLS-in-TLS chaining across consecutive HTTPS/SSL hops), with no dependency on `six` or the removed `ssl.wrap_socket`.
- **Thread-safe & per-request chains**: Isolate chains per thread or request using the `proxy_chain(...)` context manager, `ChainedProxyHandler` (`urllib.request`), `make_requests_adapter(...)` (`requests.Session`), or `create_connection(...)` — without global monkey-patching.
- **IPv4 & IPv6 support**: Bracketed IPv6 URLs (`socks5://[::1]:1080/`), `!`-delimited specs, and SOCKS5 IPv6 (`ATYP=0x04`) request/response handling.
- **Zero runtime dependencies**: Pure Python standard library.

## Installation

```bash
pip install pyChainedProxy
```

Optional `requests` integration:

```bash
pip install "pyChainedProxy[requests]"
```

## Usage

### 1. Per-Request / No Global Monkey-Patching (`urllib.request`)

```python
import urllib.request
import pyChainedProxy as socks

chain = [
    "socks5://localhost:9050/",             # Hop 1: Tor / SOCKS5
    "http://user1:pass@proxy.example:8080", # Hop 2: Authenticated HTTP proxy
]

opener = urllib.request.build_opener(socks.ChainedProxyHandler(chain))
with opener.open("http://ip-api.com/json", timeout=15) as resp:
    print(resp.read().decode())
```

### 2. Per-Session Chains with `requests` (Thread-Safe)

Attach independent chains to separate `requests.Session` instances — ideal when rotating a second-hop proxy per request across threads:

```python
import requests
import pyChainedProxy as socks

session = requests.Session()
adapter = socks.make_requests_adapter([
    "socks5://private-proxy.example:1080",
    "http://public-proxy.example:8080",
])
session.mount("http://", adapter)
session.mount("https://", adapter)

resp = session.get("https://httpbin.org/ip", timeout=15)
print(resp.json())
```

### 3. Thread-Safe Scoped Chains (`proxy_chain` Context Manager)

When using `socket.socket = socks.socksocket` (or `socks.socksocket()` directly) across threads, scope a chain cleanly to the current thread/context:

```python
import socket
import urllib.request
import pyChainedProxy as socks

socket.socket = socks.socksocket

with socks.proxy_chain([
    "socks5://private-proxy.example:1080",
    "http://random-public-proxy.example:8080",
]):
    with urllib.request.urlopen("http://ip-api.com/json", timeout=15) as resp:
        print(resp.read().decode())
```

### 4. Global Default Chain & Per-Destination Routes (Classic API)

```python
import socket
import urllib.request
import pyChainedProxy as socks

# Optional debug logging
socks.DEBUG = print

chain = [
    "socks5://localhost:9050/",
    "http://user1:pass@example.com:8080/",
]
socks.setdefaultproxy()  # Clear default chain
for hop in chain:
    socks.adddefaultproxy(*socks.parseproxy(hop))

# Bypass proxies for local addresses
socks.setproxy("localhost", socks.PROXY_TYPE_NONE)
socks.setproxy("127.0.0.1", socks.PROXY_TYPE_NONE)

# Or load proxies from ALL_PROXY / HTTPS_PROXY / HTTP_PROXY / NO_PROXY:
# socks.usesystemdefaults()

raw_socket = socket.socket
socket.socket = socks.socksocket
try:
    with urllib.request.urlopen("http://ip-api.com/json", timeout=15) as resp:
        print(resp.read().decode())
finally:
    socket.socket = raw_socket
```

### 5. Direct Socket Connection (`create_connection`)

```python
import pyChainedProxy as socks

with socks.create_connection(
    ("example.com", 80),
    timeout=10,
    proxy_chain=["socks5://127.0.0.1:9050", "httpc://proxy.example:8080"],
) as sock:
    sock.sendall(b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
    print(sock.recv(4096).decode("utf-8", errors="replace"))
```

### 6. CLI

```bash
pyChainedProxy --proxy socks5://127.0.0.1:9050 --proxy http://user:pass@proxy.example:8080 --fetch http://ip-api.com/json
```

## Supported Proxy Specifications

| Scheme | Constant | Default Port | Description |
| --- | --- | --- | --- |
| `socks5` / `socks5h` / `socks` | `PROXY_TYPE_SOCKS5` | `1080` | SOCKS5 (IPv4, IPv6, remote DNS, username/password auth) |
| `tor` | `PROXY_TYPE_TOR` | `9050` | SOCKS5 with Tor's default port |
| `socks4` / `socks4a` | `PROXY_TYPE_SOCKS4` | `1080` | SOCKS4 / SOCKS4a (remote DNS when `rdns=True`) |
| `http` | `PROXY_TYPE_HTTP` | `8080` | Transparent HTTP proxy (automatically uses `CONNECT` for chaining or non-HTTP ports) |
| `httpc` | `PROXY_TYPE_HTTP_CONNECT` | `8080` | Explicit HTTP `CONNECT` tunnel |
| `https` | `PROXY_TYPE_HTTPS` | `443` | HTTP proxy over TLS (supports TLS-in-TLS chaining) |
| `httpcs` | `PROXY_TYPE_HTTPS_CONNECT` | `443` | Explicit HTTP `CONNECT` over TLS |
| `ssl` | `PROXY_TYPE_SSL` | `443` | Raw TLS tunnel with certificate verification |
| `ssl-weak` | `PROXY_TYPE_SSL_WEAK` | `443` | TLS tunnel without certificate verification |
| `ssl-anon` | `PROXY_TYPE_SSL_ANON` | `443` | Anonymous-cipher TLS tunnel (when enabled by OpenSSL) |
| `none` | `PROXY_TYPE_NONE` | `0` | Direct connection (bypass proxy) |
| `default` | `PROXY_TYPE_DEFAULT` | `0` | Splice the active default route |

Both standard URL syntax (`scheme://[user[:pass]@]host[:port]`, IPv6 `socks5://[::1]:1080/`) and legacy `!`-delimited syntax (`socks5!::1!1080`) are supported. For TLS hops, optional expected certificate names or fingerprints (`name/sha256` or `name/sha1`) may be appended after commas on the host: `https://proxy.example.com,alt.example.com:443`.

## Development & Testing

```bash
python -m unittest discover -s tests -v
```

See [examples/basic_usage.py](examples/basic_usage.py) for runnable snippets and [CHANGELOG.md](CHANGELOG.md) for release notes.

## Attribution & License

Originally derived from SocksiPy (© 2006 Dan-Haim) and PySocksipyChain. Licensed under the MIT License — see [LICENSE](LICENSE).
