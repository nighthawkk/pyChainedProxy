"""pyChainedProxy — Chain HTTP, HTTPS, SOCKS4/4a, SOCKS5, Tor, and TLS proxies.

A modernized, pure-Python 3 (3.9+) evolution of SocksiPy with:
- Multi-hop proxy chaining across SOCKS4/4a, SOCKS5 (IPv4/IPv6/domain + auth),
  HTTP / HTTP CONNECT, HTTPS / HTTPS CONNECT, Tor, and TLS/SSL tunnels.
- Modern ``ssl.SSLContext`` TLS support (Python 3.12+/3.13+ and OpenSSL 3
  compatible) including TLS-in-TLS chaining via ``ssl.MemoryBIO``.
- Thread-safe and context-scoped chains (``proxy_chain`` context manager,
  ``create_connection``, ``ChainedProxyHandler``, ``make_requests_adapter``).
- Zero external runtime dependencies.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import contextvars
import errno
import os
import socket
import struct
import sys
import threading
import urllib.parse
import urllib.request
from typing import Any, Callable, Iterator, Optional, Sequence, Tuple, Union

from ._integrations import (
    ChainedProxyHTTPConnection,
    ChainedProxyHTTPSConnection,
    ChainedProxyHandler,
    make_requests_adapter,
)
from ._tls import (
    HAVE_PYOPENSSL,
    HAVE_SSL,
    SSL,
    TLS_CA_CERTS,
    DisableSSLCompression,
    MakeBestEffortSSLContext,
    SSL_CheckName,
    SSL_CheckPeerName,
    SSL_Connect,
    TLSSocketWrapper,
    _make_socket_file,
    sha1hex,
    sha256hex,
)

__version__ = "2.0.0"

DEBUG: Union[bool, Callable[[str], Any]] = False

DEFAULT_HANDSHAKE_TIMEOUT: float = 20.0
_MAX_HTTP_HEADER_BYTES: int = 65536
_MAX_CHAIN_EXPANSIONS: int = 32


def _debug(msg: str) -> None:
    if callable(DEBUG):
        DEBUG(msg)
    elif DEBUG:
        print(msg)


##[ Proxy constants ]#########################################################

PROXY_TYPE_DEFAULT = -1
PROXY_TYPE_NONE = 0
PROXY_TYPE_SOCKS4 = 1
PROXY_TYPE_SOCKS5 = 2
PROXY_TYPE_HTTP = 3
PROXY_TYPE_SSL = 4
PROXY_TYPE_SSL_WEAK = 5
PROXY_TYPE_SSL_ANON = 6
PROXY_TYPE_TOR = 7
PROXY_TYPE_HTTPS = 8
PROXY_TYPE_HTTP_CONNECT = 9
PROXY_TYPE_HTTPS_CONNECT = 10

PROXY_SSL_TYPES = (
    PROXY_TYPE_SSL,
    PROXY_TYPE_SSL_WEAK,
    PROXY_TYPE_SSL_ANON,
    PROXY_TYPE_HTTPS,
    PROXY_TYPE_HTTPS_CONNECT,
)
PROXY_HTTP_TYPES = (PROXY_TYPE_HTTP, PROXY_TYPE_HTTPS)
PROXY_HTTPC_TYPES = (PROXY_TYPE_HTTP_CONNECT, PROXY_TYPE_HTTPS_CONNECT)
PROXY_SOCKS5_TYPES = (PROXY_TYPE_SOCKS5, PROXY_TYPE_TOR)

PROXY_DEFAULTS: dict[int, int] = {
    PROXY_TYPE_NONE: 0,
    PROXY_TYPE_DEFAULT: 0,
    PROXY_TYPE_HTTP: 8080,
    PROXY_TYPE_HTTP_CONNECT: 8080,
    PROXY_TYPE_SOCKS4: 1080,
    PROXY_TYPE_SOCKS5: 1080,
    PROXY_TYPE_TOR: 9050,
}

PROXY_TYPES: dict[str, int] = {
    "none": PROXY_TYPE_NONE,
    "default": PROXY_TYPE_DEFAULT,
    "defaults": PROXY_TYPE_DEFAULT,
    "http": PROXY_TYPE_HTTP,
    "httpc": PROXY_TYPE_HTTP_CONNECT,
    "socks": PROXY_TYPE_SOCKS5,
    "socks4": PROXY_TYPE_SOCKS4,
    "socks4a": PROXY_TYPE_SOCKS4,
    "socks5": PROXY_TYPE_SOCKS5,
    "socks5h": PROXY_TYPE_SOCKS5,
    "tor": PROXY_TYPE_TOR,
}

if HAVE_SSL:
    PROXY_DEFAULTS.update(
        {
            PROXY_TYPE_HTTPS: 443,
            PROXY_TYPE_HTTPS_CONNECT: 443,
            PROXY_TYPE_SSL: 443,
            PROXY_TYPE_SSL_WEAK: 443,
            PROXY_TYPE_SSL_ANON: 443,
        }
    )
    PROXY_TYPES.update(
        {
            "https": PROXY_TYPE_HTTPS,
            "httpcs": PROXY_TYPE_HTTPS_CONNECT,
            "ssl": PROXY_TYPE_SSL,
            "ssl-anon": PROXY_TYPE_SSL_ANON,
            "ssl-weak": PROXY_TYPE_SSL_WEAK,
        }
    )

P_TYPE = 0
P_HOST = 1
P_PORT = 2
P_RDNS = 3
P_USER = 4
P_PASS = P_CACERTS = 5
P_CERTS = 6

ProxyTuple = Tuple[
    Optional[int],
    Optional[str],
    Optional[int],
    bool,
    Optional[str],
    Optional[str],
    Optional[list[str]],
]

DEFAULT_ROUTE = "*"
_routes_lock = threading.RLock()
_proxyroutes: dict[str, list[ProxyTuple]] = {}
_context_routes: contextvars.ContextVar[Optional[dict[str, list[ProxyTuple]]]] = (
    contextvars.ContextVar("pychainedproxy_routes", default=None)
)
_orgsocket = socket.socket
_orgcreateconn = getattr(socket, "create_connection", None)
_thread_locals = threading.local()


##[ Exceptions ]##############################################################


class ProxyError(Exception):
    """Base exception for all proxy-related errors."""


class GeneralProxyError(ProxyError):
    """General or protocol-framing proxy error."""


class Socks5AuthError(ProxyError):
    """SOCKS5 authentication failure."""


class Socks5Error(ProxyError):
    """SOCKS5 connection failure."""


class Socks4Error(ProxyError):
    """SOCKS4 / SOCKS4a connection failure."""


class HTTPError(ProxyError):
    """HTTP proxy error."""


_generalerrors = (
    "success",
    "invalid data",
    "not connected",
    "not available",
    "bad proxy type",
    "bad input",
)

_socks5errors = (
    "succeeded",
    "general SOCKS server failure",
    "connection not allowed by ruleset",
    "Network unreachable",
    "Host unreachable",
    "Connection refused",
    "TTL expired",
    "Command not supported",
    "Address type not supported",
    "Unknown error",
)

_socks5autherrors = (
    "succeeded",
    "authentication is required",
    "all offered authentication methods were rejected",
    "unknown username or invalid password",
    "unknown error",
)

_socks4errors = (
    "request granted",
    "request rejected or failed",
    "request rejected because SOCKS server cannot connect to identd on the client",
    "request rejected because the client program and identd report different user-ids",
    "unknown error",
)


##[ Proxy specification parsing & route management ]##########################


def _validate_port(port: int) -> int:
    if not isinstance(port, int) or isinstance(port, bool) or not (0 <= port <= 65535):
        raise ValueError(f"Invalid port number: {port!r}")
    return port


def _parse_bool_flag(val: Any) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, str):
        return val.strip().lower() not in ("0", "false", "no", "off", "")
    return bool(val)


def _split_host_port(hostport: str, default_port: int) -> tuple[str, int]:
    """Split ``host[:port]`` or ``[ipv6][:port]`` into ``(host, port)``."""
    if hostport.startswith("["):
        end_bracket = hostport.find("]")
        if end_bracket == -1:
            raise ValueError(f"Invalid IPv6 bracket notation in {hostport!r}")
        host = hostport[1:end_bracket]
        remainder = hostport[end_bracket + 1 :]
        if not remainder:
            return host, default_port
        if remainder.startswith(":"):
            return host, _validate_port(int(remainder[1:]))
        raise ValueError(f"Unexpected trailing characters in {hostport!r}")

    if ":" in hostport:
        host, port_str = hostport.rsplit(":", 1)
        if not port_str:
            return host, default_port
        return host, _validate_port(int(port_str))
    return hostport, default_port


def parseproxy(arg: str) -> list[Any]:
    """Parse a proxy specification string into positional arguments for ``addproxy``.

    Supported formats:
    - Standard URL: ``scheme://[user[:pass]@]host[:port][/]``
      (including IPv6 literals like ``socks5://[::1]:1080/``, ``socks5h://``,
      ``socks4a://``, percent-encoded credentials, and SSL cert names like
      ``https://proxy.example.com,alt.example.com:443``).
    - Exclamation-delimited (IPv6-safe legacy format):
      ``scheme!host[!port[!rdns[!user[!pass]]]]``
    - Colon-delimited legacy shorthand:
      ``scheme:host[:port]`` or ``none`` / ``default``.
    """
    if not isinstance(arg, str) or not arg.strip():
        raise ValueError("Proxy specification must be a non-empty string")

    raw = arg.strip()

    if "!" in raw:
        parts: list[Any] = raw.split("!")
        scheme = (parts[0] or "http").lower()
        if scheme not in PROXY_TYPES:
            raise ValueError(f"Unknown proxy type: {scheme!r}")
        ptype = PROXY_TYPES[scheme]
        args: list[Any] = [ptype] + parts[1:]

        if len(args) >= 2 and isinstance(args[1], str) and "@" in args[1]:
            userinfo, host = args[1].rsplit("@", 1)
            args[1] = host
            if ":" in userinfo:
                user, pwd = userinfo.split(":", 1)
            else:
                user, pwd = userinfo, None
            if len(args) == 2:
                args.append(PROXY_DEFAULTS[ptype])
            if len(args) == 3:
                args.append(True)
            args.append(user)
            if pwd is not None:
                args.append(pwd)

        if len(args) == 2:
            args.append(PROXY_DEFAULTS[ptype])
        if len(args) > 2:
            args[2] = _validate_port(int(args[2]))
        if len(args) > 3:
            args[3] = _parse_bool_flag(args[3])

    elif "://" in raw:
        scheme_raw, rest = raw.split("://", 1)
        scheme = (scheme_raw or "http").lower()
        if scheme not in PROXY_TYPES:
            raise ValueError(f"Unknown proxy type: {scheme!r}")
        ptype = PROXY_TYPES[scheme]
        rest = rest.rstrip("/")

        if not rest:
            args = [ptype, None, PROXY_DEFAULTS[ptype]]
        else:
            user: Optional[str] = None
            pwd: Optional[str] = None
            if "@" in rest:
                userinfo, hostport = rest.rsplit("@", 1)
                if ":" in userinfo:
                    u_raw, p_raw = userinfo.split(":", 1)
                    user = urllib.parse.unquote(u_raw)
                    pwd = urllib.parse.unquote(p_raw)
                else:
                    user = urllib.parse.unquote(userinfo)
            else:
                hostport = rest

            host, port = _split_host_port(hostport, PROXY_DEFAULTS[ptype])
            args = [ptype, host, port]
            if user is not None:
                args.append(True)  # rdns
                args.append(user)
                if pwd is not None:
                    args.append(pwd)

    else:
        trimmed = raw.rstrip("/")
        if trimmed.lower() in PROXY_TYPES:
            ptype = PROXY_TYPES[trimmed.lower()]
            args = [ptype]
        elif ":" in trimmed:
            scheme_raw, rest = trimmed.split(":", 1)
            scheme = (scheme_raw or "http").lower()
            if scheme not in PROXY_TYPES:
                raise ValueError(f"Unknown proxy type: {scheme!r}")
            ptype = PROXY_TYPES[scheme]
            rest = rest.replace("/:", ":")

            user = None
            pwd = None
            if "@" in rest:
                userinfo, hostport = rest.rsplit("@", 1)
                if ":" in userinfo:
                    user, pwd = userinfo.split(":", 1)
                else:
                    user = userinfo
            else:
                hostport = rest

            host, port = _split_host_port(hostport, PROXY_DEFAULTS[ptype])
            args = [ptype, host, port]
            if user is not None:
                args.append(True)  # rdns
                args.append(user)
                if pwd is not None:
                    args.append(pwd)
        else:
            raise ValueError(f"Invalid proxy specification: {arg!r}")

    if args[P_TYPE] in PROXY_SSL_TYPES and len(args) > P_HOST and args[P_HOST]:
        names = str(args[P_HOST]).split(",")
        args[P_HOST] = names[0]
        while len(args) <= P_CERTS:
            args.append(True if len(args) == P_RDNS else None)
        args[P_CERTS] = names[1:] if len(names) > 1 else [names[0]]

    return args


def _normalize_proxy(spec: Any) -> ProxyTuple:
    """Convert a proxy URL string or positional tuple/list into a 7-tuple."""
    if isinstance(spec, str):
        items = list(parseproxy(spec))
    elif isinstance(spec, (tuple, list)):
        items = list(spec)
    else:
        raise TypeError(f"Unsupported proxy specification: {spec!r}")

    defaults: list[Any] = [None, None, None, True, None, None, None]
    for i, val in enumerate(items[:7]):
        defaults[i] = val
    return tuple(defaults)  # type: ignore[return-value]


def _normalize_chain(chain: Any) -> list[ProxyTuple]:
    """Normalize a chain argument (str, single proxy tuple, or sequence of hops)."""
    if chain is None:
        return []
    if isinstance(chain, str):
        return [_normalize_proxy(chain)]
    if isinstance(chain, tuple) and chain and isinstance(chain[0], int):
        return [_normalize_proxy(chain)]
    return [_normalize_proxy(hop) for hop in chain]


def addproxy(
    dest: str,
    proxytype: Optional[int] = None,
    addr: Optional[str] = None,
    port: Optional[int] = None,
    rdns: bool = True,
    username: Optional[str] = None,
    password: Optional[str] = None,
    certnames: Optional[list[str]] = None,
) -> None:
    """Append a proxy hop to the route for ``dest``."""
    proxy: ProxyTuple = (proxytype, addr, port, rdns, username, password, certnames)
    key = dest.lower()
    with _routes_lock:
        route = _proxyroutes.get(key)
        if route is None:
            route = _proxyroutes.get(DEFAULT_ROUTE, [])[:]
        route.append(proxy)
        _proxyroutes[key] = route
        _debug(f"Routes are: {_proxyroutes}")


def setproxy(dest: str, *args: Any, **kwargs: Any) -> None:
    """Replace (or clear, when called with no proxy args) the route for ``dest``."""
    key = dest.lower()
    with _routes_lock:
        if args or kwargs:
            _proxyroutes[key] = []
            addproxy(key, *args, **kwargs)
        elif key in _proxyroutes:
            del _proxyroutes[key]


def setdefaultcertfile(path: Optional[str]) -> None:
    """Override the default CA certificate bundle path used for TLS proxy hops."""
    global TLS_CA_CERTS
    TLS_CA_CERTS = path


def setdefaultproxy(*args: Any, **kwargs: Any) -> None:
    """Set or clear the default proxy chain for all ``socksocket`` objects."""
    if args and args[P_TYPE] == PROXY_TYPE_DEFAULT:
        raise ValueError("Circular reference to default proxy.")
    setproxy(DEFAULT_ROUTE, *args, **kwargs)


def adddefaultproxy(*args: Any, **kwargs: Any) -> None:
    """Append a proxy hop to the default proxy chain."""
    if args and args[P_TYPE] == PROXY_TYPE_DEFAULT:
        raise ValueError("Circular reference to default proxy.")
    addproxy(DEFAULT_ROUTE, *args, **kwargs)


def clearproxies() -> None:
    """Remove all globally configured proxy routes."""
    with _routes_lock:
        _proxyroutes.clear()


@contextlib.contextmanager
def proxy_chain(
    chain: Any,
    *,
    dest: str = DEFAULT_ROUTE,
    routes: Optional[dict[str, Any]] = None,
    inherit_global: bool = True,
) -> Iterator[None]:
    """Context manager scoping a proxy chain to the current thread / async context.

    Ideal for multi-threaded clients or per-request chain rotation (Issue #10)::

        with socks.proxy_chain(["socks5://private:1080", "http://public:8080"]):
            # Connections created here use this thread-isolated chain.
            ...
    """
    current = _context_routes.get()
    if current is not None:
        scoped = {k: v[:] for k, v in current.items()}
    elif inherit_global:
        with _routes_lock:
            scoped = {k: v[:] for k, v in _proxyroutes.items()}
    else:
        scoped = {}

    if chain is not None:
        scoped[dest.lower()] = _normalize_chain(chain)

    if routes:
        for route_dest, route_chain in routes.items():
            scoped[route_dest.lower()] = _normalize_chain(route_chain)

    token = _context_routes.set(scoped)
    try:
        yield
    finally:
        _context_routes.reset(token)


def usesystemdefaults(*, clear_env: bool = False) -> bool:
    """Configure proxy routes from ``NO_PROXY`` and ``ALL_PROXY``/``HTTPS_PROXY``/``HTTP_PROXY``.

    Returns ``True`` if a default proxy was configured from the environment.
    """
    no_proxy = ["localhost", "localhost.localdomain", "127.0.0.1", "::1"]
    env_no_proxy = os.environ.get("no_proxy") or os.environ.get("NO_PROXY") or ""
    for entry in env_no_proxy.split(","):
        cleaned = entry.strip()
        if cleaned:
            no_proxy.append(cleaned)
    for host in no_proxy:
        setproxy(host, PROXY_TYPE_NONE)

    for var in ("ALL_PROXY", "HTTPS_PROXY", "HTTP_PROXY"):
        val = os.environ.get(var.lower()) or os.environ.get(var)
        if val and val.strip():
            setdefaultproxy(*parseproxy(val.strip()))
            if clear_env:
                os.environ.pop(var.lower(), None)
                os.environ.pop(var, None)
            return True
    return False


def sockcreateconn(*args: Any, **kwargs: Any) -> Any:
    """Wrapper for ``socket.create_connection`` preserving hostnames for remote DNS."""
    if _orgcreateconn is None:
        raise RuntimeError("socket.create_connection is not available")
    prev = getattr(_thread_locals, "create_conn", None)
    _thread_locals.create_conn = args[0]
    try:
        return _orgcreateconn(*args, **kwargs)
    finally:
        if prev is None:
            if hasattr(_thread_locals, "create_conn"):
                del _thread_locals.create_conn
        else:
            _thread_locals.create_conn = prev


def create_connection(
    address: tuple[str, int],
    timeout: Any = socket._GLOBAL_DEFAULT_TIMEOUT,
    source_address: Optional[tuple[str, int]] = None,
    proxy_chain: Optional[Any] = None,
) -> "socksocket":
    """Connect to ``address`` via ``proxy_chain`` without global monkey-patching."""
    sock = socksocket(socket.AF_INET, socket.SOCK_STREAM, 0, proxy_chain=proxy_chain)
    try:
        if timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:
            sock.settimeout(timeout)
        if source_address is not None:
            sock.bind(source_address)
        sock.connect(address)
        return sock
    except BaseException:
        sock.close()
        raise


##[ Core socksocket ]#########################################################


def _reject_crlf(value: str, label: str) -> None:
    if "\r" in value or "\n" in value:
        raise GeneralProxyError((5, f"invalid control character in {label}"))


def _format_host_port(host: str, port: int) -> str:
    if ":" in host and not host.startswith("["):
        return f"[{host}]:{port}"
    return f"{host}:{port}"


_HTTP_METHODS = (
    b"get",
    b"pos",
    b"hea",
    b"put",
    b"del",
    b"opt",
    b"pro",
    b"pat",
    b"tra",
)


class socksocket(socket.socket):
    """Socket subclass supporting single-hop and multi-hop proxy chains.

    Parameters match ``socket.socket``, plus optional keyword ``proxy_chain``
    to bind a per-socket chain without touching global defaults.
    """

    def __init__(
        self,
        family: int = socket.AF_INET,
        type: int = socket.SOCK_STREAM,
        proto: int = 0,
        *args: Any,
        **kwargs: Any,
    ) -> None:
        initial_chain = kwargs.pop("proxy_chain", None)
        self.__family = family
        self.__type = type
        self.__proto = proto
        self.__args = args
        self.__kwargs = kwargs
        self.__sock: Any = _orgsocket(
            family, self.__type, self.__proto, *self.__args, **self.__kwargs
        )
        self.__proxy: Optional[list[ProxyTuple]] = (
            _normalize_chain(initial_chain) if initial_chain is not None else None
        )
        self.__proxysockname: Optional[tuple[Any, int]] = None
        self.__proxypeername: Optional[tuple[str, int]] = None
        self.__io_refs: int = 0
        self.__closed: bool = False
        self.__buffer: bytes = b""
        self.__negotiating: Optional[tuple[str, int, ProxyTuple]] = None
        self.__encrypted: bool = False
        self.__override = frozenset(
            (
                "addproxy",
                "setproxy",
                "clearproxy",
                "getproxysockname",
                "getproxypeername",
                "close",
                "connect",
                "connect_ex",
                "getpeername",
                "makefile",
                "recv",
                "recv_into",
                "send",
                "sendall",
                "is_encrypted",
                "_decref_socketios",
                "_io_refs",
            )
        )

    def __getattribute__(self, name: str) -> Any:
        if name.startswith("_socksocket__"):
            return object.__getattribute__(self, name)
        if name in object.__getattribute__(self, "_socksocket__override"):
            return object.__getattribute__(self, name)
        return getattr(object.__getattribute__(self, "_socksocket__sock"), name)

    def __setattr__(self, name: str, value: Any) -> None:
        if name.startswith("_socksocket__"):
            object.__setattr__(self, name, value)
        elif name == "_io_refs":
            object.__setattr__(self, "_socksocket__io_refs", value)
        else:
            setattr(object.__getattribute__(self, "_socksocket__sock"), name, value)

    @property
    def _io_refs(self) -> int:
        return self.__io_refs

    @_io_refs.setter
    def _io_refs(self, value: int) -> None:
        self.__io_refs = value

    @property
    def is_encrypted(self) -> bool:
        """Whether at least one outer hop in the active connection uses TLS."""
        return self.__encrypted

    def __enter__(self) -> "socksocket":
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()

    def __repr__(self) -> str:
        return f"<socksocket wrapping {self.__sock!r}>"

    def _decref_socketios(self) -> None:
        if self.__io_refs > 0:
            self.__io_refs -= 1
        if self.__closed and self.__io_refs <= 0:
            self.__sock.close()

    def close(self) -> None:
        self.__closed = True
        if self.__io_refs <= 0:
            self.__sock.close()

    def makefile(
        self,
        mode: str = "r",
        buffering: Optional[int] = None,
        *,
        encoding: Optional[str] = None,
        errors: Optional[str] = None,
        newline: Optional[str] = None,
    ) -> Any:
        """Return a standard buffered/text I/O stream bound to this socket."""
        return _make_socket_file(
            self,
            mode,
            buffering,
            encoding=encoding,
            errors=errors,
            newline=newline,
        )

    def addproxy(
        self,
        proxytype: Optional[int] = None,
        addr: Optional[str] = None,
        port: Optional[int] = None,
        rdns: bool = True,
        username: Optional[str] = None,
        password: Optional[str] = None,
        certnames: Optional[list[str]] = None,
    ) -> None:
        """Append a proxy hop to this socket's explicit proxy chain."""
        proxy: ProxyTuple = (proxytype, addr, port, rdns, username, password, certnames)
        if self.__proxy is None:
            self.__proxy = []
        self.__proxy.append(proxy)

    def setproxy(self, *args: Any, **kwargs: Any) -> None:
        """Replace this socket's explicit proxy chain with a single hop."""
        self.__proxy = []
        self.addproxy(*args, **kwargs)

    def clearproxy(self) -> None:
        """Clear per-socket proxy overrides so default/scoped routes apply."""
        self.__proxy = None

    def __raw_recv(self, count: int, flags: int = 0) -> bytes:
        while True:
            try:
                return self.__sock.recv(count, flags)
            except SSL.SysCallError:
                return b""
            except SSL.WantReadError:
                continue

    def __recvall(self, count: int) -> bytes:
        """Receive exactly ``count`` bytes from the underlying socket."""
        orig_timeout = self.__sock.gettimeout()
        temp_timeout_set = False
        if orig_timeout is None or orig_timeout == 0.0:
            self.__sock.settimeout(DEFAULT_HANDSHAKE_TIMEOUT)
            temp_timeout_set = True
        try:
            chunks = bytearray()
            while len(chunks) < count:
                chunk = self.__raw_recv(count - len(chunks))
                if not chunk:
                    raise GeneralProxyError((0, "connection closed unexpectedly"))
                chunks.extend(chunk)
            return bytes(chunks)
        finally:
            if temp_timeout_set:
                try:
                    self.__sock.settimeout(orig_timeout)
                except OSError:
                    pass

    def __negotiatesocks5(
        self, destaddr: str, destport: int, proxy: ProxyTuple
    ) -> None:
        """Negotiate a connection through a SOCKS5 server (RFC 1928 / RFC 1929)."""
        user = proxy[P_USER]
        passwd = proxy[P_PASS]
        if user is not None and passwd is not None:
            self.__sock.sendall(struct.pack("BBBB", 0x05, 0x02, 0x00, 0x02))
        else:
            self.__sock.sendall(struct.pack("BBB", 0x05, 0x01, 0x00))

        chosenauth = self.__recvall(2)
        if chosenauth[0] != 0x05:
            self.close()
            raise GeneralProxyError((1, _generalerrors[1]))

        if chosenauth[1] == 0x00:
            pass
        elif chosenauth[1] == 0x02:
            if user is None or passwd is None:
                self.close()
                raise Socks5AuthError((1, _socks5autherrors[1]))
            user_b = user.encode("utf-8") if isinstance(user, str) else bytes(user)
            pass_b = (
                passwd.encode("utf-8") if isinstance(passwd, str) else bytes(passwd)
            )
            if len(user_b) > 255 or len(pass_b) > 255:
                self.close()
                raise Socks5AuthError(
                    (4, "SOCKS5 username and password must each be <= 255 bytes")
                )
            self.__sock.sendall(
                b"\x01"
                + bytes([len(user_b)])
                + user_b
                + bytes([len(pass_b)])
                + pass_b
            )
            authstat = self.__recvall(2)
            if authstat[0] != 0x01:
                self.close()
                raise GeneralProxyError((1, _generalerrors[1]))
            if authstat[1] != 0x00:
                self.close()
                raise Socks5AuthError((3, _socks5autherrors[3]))
        else:
            self.close()
            if chosenauth[1] == 0xFF:
                raise Socks5AuthError((2, _socks5autherrors[2]))
            raise GeneralProxyError((1, _generalerrors[1]))

        req = bytearray(struct.pack("BBB", 0x05, 0x01, 0x00))
        resolved_addr: Optional[str] = None

        # Detect literal IPv4, literal IPv6, or domain name.
        packed_ip: Optional[bytes] = None
        atyp: Optional[int] = None
        try:
            packed_ip = socket.inet_pton(socket.AF_INET, destaddr)
            atyp = 0x01
            resolved_addr = destaddr
        except OSError:
            try:
                packed_ip = socket.inet_pton(socket.AF_INET6, destaddr)
                atyp = 0x04
                resolved_addr = destaddr
            except OSError:
                pass

        if packed_ip is not None and atyp is not None:
            req.append(atyp)
            req.extend(packed_ip)
        elif proxy[P_RDNS]:
            host_b = destaddr.encode("idna")
            if len(host_b) > 255:
                self.close()
                raise GeneralProxyError((5, "hostname exceeds 255 bytes for SOCKS5"))
            req.append(0x03)
            req.append(len(host_b))
            req.extend(host_b)
        else:
            infos = socket.getaddrinfo(destaddr, destport, 0, socket.SOCK_STREAM)
            af, _, _, _, sockaddr = infos[0]
            resolved_addr = sockaddr[0]
            if af == socket.AF_INET:
                req.append(0x01)
                req.extend(socket.inet_pton(socket.AF_INET, resolved_addr))
            else:
                req.append(0x04)
                req.extend(socket.inet_pton(socket.AF_INET6, resolved_addr))

        req.extend(struct.pack(">H", destport))
        self.__sock.sendall(bytes(req))

        resp = self.__recvall(4)
        if resp[0] != 0x05:
            self.close()
            raise GeneralProxyError((1, _generalerrors[1]))
        if resp[1] != 0x00:
            self.close()
            code = resp[1]
            if code <= 8:
                raise Socks5Error((code, _socks5errors[code]))
            raise Socks5Error((9, _socks5errors[9]))

        resp_atyp = resp[3]
        if resp_atyp == 0x01:
            boundaddr = socket.inet_ntop(socket.AF_INET, self.__recvall(4))
        elif resp_atyp == 0x03:
            alen = self.__recvall(1)[0]
            boundaddr = self.__recvall(alen).decode("utf-8", errors="replace")
        elif resp_atyp == 0x04:
            boundaddr = socket.inet_ntop(socket.AF_INET6, self.__recvall(16))
        else:
            self.close()
            raise GeneralProxyError((1, _generalerrors[1]))

        boundport = struct.unpack(">H", self.__recvall(2))[0]
        self.__proxysockname = (boundaddr, boundport)
        self.__proxypeername = (
            resolved_addr if resolved_addr is not None else destaddr,
            destport,
        )

    def getproxysockname(self) -> Optional[tuple[Any, int]]:
        """Return the bound IP address and port reported by the proxy."""
        return self.__proxysockname

    def getproxypeername(self) -> Any:
        """Return the IP address and port of the connected first-hop proxy."""
        return self.__sock.getpeername()

    def getpeername(self) -> Any:
        """Return the destination address/port (or underlying peer if unproxied)."""
        if self.__proxypeername is not None:
            return self.__proxypeername
        return self.__sock.getpeername()

    def __negotiatesocks4(
        self, destaddr: str, destport: int, proxy: ProxyTuple
    ) -> None:
        """Negotiate a connection through a SOCKS4 / SOCKS4a server."""
        rmtrslv = False
        try:
            ipaddr = socket.inet_aton(destaddr)
        except OSError:
            if proxy[P_RDNS]:
                ipaddr = b"\x00\x00\x00\x01"
                rmtrslv = True
            else:
                ipaddr = socket.inet_aton(socket.gethostbyname(destaddr))

        req = bytearray(struct.pack(">BBH", 0x04, 0x01, destport))
        req.extend(ipaddr)
        if proxy[P_USER] is not None:
            user = proxy[P_USER]
            req.extend(user.encode("utf-8") if isinstance(user, str) else bytes(user))
        req.append(0x00)
        if rmtrslv:
            req.extend(destaddr.encode("idna"))
            req.append(0x00)
        self.__sock.sendall(bytes(req))

        resp = self.__recvall(8)
        if resp[0] != 0x00:
            self.close()
            raise GeneralProxyError((1, _generalerrors[1]))
        if resp[1] != 0x5A:
            self.close()
            code = resp[1]
            if code in (91, 92, 93):
                raise Socks4Error((code, _socks4errors[code - 90]))
            raise Socks4Error((94, _socks4errors[4]))

        self.__proxysockname = (
            socket.inet_ntoa(resp[4:8]),
            struct.unpack(">H", resp[2:4])[0],
        )
        if not rmtrslv:
            self.__proxypeername = (socket.inet_ntoa(ipaddr), destport)
        else:
            self.__proxypeername = (destaddr, destport)

    def __getproxyauthheader(self, proxy: ProxyTuple) -> bytes:
        user = proxy[P_USER]
        passwd = proxy[P_PASS]
        if user and passwd is not None:
            _reject_crlf(user, "proxy username")
            _reject_crlf(passwd, "proxy password")
            token = base64.b64encode(f"{user}:{passwd}".encode("utf-8"))
            return b"Proxy-Authorization: Basic " + token + b"\r\n"
        return b""

    def __stop_http_negotiation(self) -> tuple[bytes, str, int, ProxyTuple]:
        assert self.__negotiating is not None
        buf = self.__buffer
        host, port, proxy = self.__negotiating
        self.__buffer = b""
        self.__negotiating = None
        return buf, host, port, proxy

    def recv(self, count: int, flags: int = 0) -> bytes:
        if self.__negotiating:
            _debug("*** Not HTTP, falling back to HTTP CONNECT.")
            buf, host, port, proxy = self.__stop_http_negotiation()
            self.__negotiatehttpconnect(host, port, proxy)
            if buf:
                self.__sock.sendall(buf)
        return self.__raw_recv(count, flags)

    def recv_into(self, buf: Any, nbytes: int = 0, flags: int = 0) -> int:
        if self.__negotiating:
            _debug("*** Not HTTP, falling back to HTTP CONNECT.")
            pending, host, port, proxy = self.__stop_http_negotiation()
            self.__negotiatehttpconnect(host, port, proxy)
            if pending:
                self.__sock.sendall(pending)
        while True:
            try:
                return self.__sock.recv_into(buf, nbytes, flags)
            except SSL.SysCallError:
                return 0
            except SSL.WantReadError:
                continue

    def send(self, data: bytes | bytearray | memoryview, flags: int = 0) -> int:
        if self.__negotiating:
            raw = bytes(data)
            self.__buffer += raw
            self.__negotiatehttpproxy()
            return len(raw)
        return self.__sock.send(data, flags)

    def sendall(self, data: bytes | bytearray | memoryview, flags: int = 0) -> None:
        if self.__negotiating:
            self.__buffer += bytes(data)
            self.__negotiatehttpproxy()
            return None
        return self.__sock.sendall(data, flags)

    def __negotiatehttp(
        self, destaddr: str, destport: int, proxy: ProxyTuple
    ) -> None:
        """Negotiate a connection through an HTTP proxy (transparent or CONNECT)."""
        if destport in (21, 22, 23, 25, 109, 110, 143, 220, 443, 993, 995):
            self.__negotiatehttpconnect(destaddr, destport, proxy)
        else:
            _debug("*** Transparent HTTP proxy mode...")
            self.__buffer = b""
            self.__negotiating = (destaddr, destport, proxy)

    def __negotiatehttpproxy(self) -> None:
        """Rewrite a buffered plain-HTTP request for transparent HTTP proxying."""
        assert self.__negotiating is not None
        buf = self.__buffer
        host, port, proxy = self.__negotiating

        if len(buf) < 4:
            return

        if buf[:3].lower() not in _HTTP_METHODS:
            _debug("*** Not HTTP, falling back to HTTP CONNECT.")
            buf, host, port, proxy = self.__stop_http_negotiation()
            self.__negotiatehttpconnect(host, port, proxy)
            self.__sock.sendall(buf)
            return

        if b"\r\n\r\n" in buf:
            crlf = b"\r\n"
            sep = b"\r\n\r\n"
        elif b"\n\n" in buf:
            crlf = b"\n"
            sep = b"\n\n"
        else:
            if len(buf) > _MAX_HTTP_HEADER_BYTES:
                self.close()
                raise GeneralProxyError((1, "HTTP request headers too large"))
            return

        buf, host, port, proxy = self.__stop_http_negotiation()
        head_bytes, body_bytes = buf.split(sep, 1)
        headers = head_bytes.split(crlf)

        effective_host = _format_host_port(host, port).encode("ascii")
        has_proxy_auth = False
        for hdr in headers[1:]:
            lower_hdr = hdr.lower()
            if lower_hdr.startswith(b"host:"):
                val = hdr.split(b":", 1)[1].strip()
                if val:
                    effective_host = val
            elif lower_hdr.startswith(b"proxy-authorization:"):
                has_proxy_auth = True

        req_parts = headers[0].split(b" ", 2)
        if len(req_parts) >= 2:
            method, target = req_parts[0], req_parts[1]
            rest = b" " + req_parts[2] if len(req_parts) == 3 else b""
            target_lower = target.lower()
            # Fix Issue #5: never prepend http://host if target is already absolute.
            if not target_lower.startswith((b"http://", b"https://")) and target != b"*":
                if not target.startswith(b"/"):
                    target = b"/" + target
                headers[0] = method + b" http://" + effective_host + target + rest

        auth_hdr = b"" if has_proxy_auth else self.__getproxyauthheader(proxy)
        if auth_hdr:
            auth_line = auth_hdr.rstrip(b"\r\n")
            headers.insert(1, auth_line)

        out = crlf.join(headers) + sep + body_bytes
        _debug(f"*** Proxy request:\n{crlf.join(headers).decode('latin-1', 'replace')}***")
        self.__sock.sendall(out)

    def __negotiatehttpconnect(
        self, destaddr: str, destport: int, proxy: ProxyTuple
    ) -> None:
        """Negotiate an HTTP CONNECT tunnel through an HTTP/HTTPS proxy."""
        _reject_crlf(destaddr, "destination host")
        if not proxy[P_RDNS]:
            infos = socket.getaddrinfo(destaddr, destport, 0, socket.SOCK_STREAM)
            addr = infos[0][4][0]
        else:
            addr = destaddr

        target_authority = _format_host_port(addr, destport)
        host_header = _format_host_port(destaddr, destport)
        auth_hdr = self.__getproxyauthheader(proxy)
        req = (
            f"CONNECT {target_authority} HTTP/1.1\r\n"
            f"Host: {host_header}\r\n"
        ).encode("ascii") + auth_hdr + b"\r\n"
        self.__sock.sendall(req)

        resp = bytearray()
        while b"\r\n\r\n" not in resp and b"\n\n" not in resp:
            resp.extend(self.__recvall(1))
            if len(resp) > _MAX_HTTP_HEADER_BYTES:
                self.close()
                raise GeneralProxyError((1, "HTTP proxy response headers too large"))

        first_line = bytes(resp).splitlines()[0]
        statusline = first_line.split(b" ", 2)
        if len(statusline) < 2 or statusline[0] not in (b"HTTP/1.0", b"HTTP/1.1"):
            self.close()
            raise GeneralProxyError((1, _generalerrors[1]))
        try:
            statuscode = int(statusline[1])
        except ValueError:
            self.close()
            raise GeneralProxyError((1, _generalerrors[1]))
        reason = (
            statusline[2].decode("latin-1", errors="replace")
            if len(statusline) > 2
            else ""
        )
        if statuscode != 200:
            self.close()
            raise HTTPError((statuscode, reason))

        self.__proxysockname = ("0.0.0.0", 0)
        self.__proxypeername = (addr, destport)

    def __get_ca_certs(self) -> Optional[str]:
        return TLS_CA_CERTS

    def __negotiatessl(
        self,
        destaddr: str,
        destport: int,
        proxy: ProxyTuple,
        weak: bool = False,
        anonymous: bool = False,
    ) -> None:
        """Upgrade the active proxy tunnel to TLS."""
        want_hosts: Optional[list[str]] = None
        ca_certs: Optional[str] = None
        self_cert: Optional[str] = None
        if not weak and not anonymous:
            # For plain SSL hops, P_USER / P_CACERTS historically carry optional
            # client-cert and CA-bundle paths; for HTTPS / HTTPS_CONNECT hops,
            # P_USER / P_PASS carry HTTP Proxy-Authorization credentials instead.
            if proxy[P_TYPE] in (PROXY_TYPE_HTTPS, PROXY_TYPE_HTTPS_CONNECT):
                self_cert = None
                ca_certs = self.__get_ca_certs() or None
            else:
                self_cert = proxy[P_USER] or None
                ca_certs = proxy[P_CACERTS] or self.__get_ca_certs() or None
            want_hosts = (
                list(proxy[P_CERTS])
                if proxy[P_CERTS]
                else ([proxy[P_HOST]] if proxy[P_HOST] else None)
            )

        try:
            ctx = MakeBestEffortSSLContext(weak=weak, anonymous=anonymous)
            if self_cert:
                ctx.use_certificate_chain_file(self_cert)
                ctx.use_privatekey_file(self_cert)
            if ca_certs and want_hosts:
                ctx.load_verify_locations(ca_certs)

            orig_timeout = self.__sock.gettimeout()
            if orig_timeout == 0.0:
                self.__sock.setblocking(True)
            self.__sock = SSL_Connect(
                ctx,
                self.__sock,
                connected=True,
                verify_names=want_hosts,
            )
            if orig_timeout is not None and orig_timeout != 0.0:
                self.__sock.settimeout(orig_timeout)
        except Exception:
            _debug(f"*** SSL problem: {sys.exc_info()}/{self.__sock}/{want_hosts}")
            raise

        self.__encrypted = True
        _debug(f"*** Wrapped {destaddr}:{destport} in {self.__sock}")

    def __active_routes(self) -> dict[str, list[ProxyTuple]]:
        scoped = _context_routes.get()
        if scoped is not None:
            return scoped
        with _routes_lock:
            return {k: v[:] for k, v in _proxyroutes.items()}

    def __default_route(self, dest: str) -> list[ProxyTuple]:
        routes = self.__active_routes()
        route = routes.get(str(dest).lower(), [])[:]
        if not route or route[0][P_TYPE] == PROXY_TYPE_DEFAULT:
            route[0:1] = routes.get(DEFAULT_ROUTE, [])[:]
        while route and route[0][P_TYPE] == PROXY_TYPE_DEFAULT:
            route.pop(0)
        return route

    def __expand_chain(
        self, raw_chain: list[ProxyTuple], default_dest: str
    ) -> list[ProxyTuple]:
        """Expand any ``PROXY_TYPE_DEFAULT`` placeholders before connecting."""
        expanded: list[ProxyTuple] = []
        pending = list(raw_chain)
        expansions = 0
        while pending:
            hop = pending.pop(0)
            if hop[P_TYPE] == PROXY_TYPE_DEFAULT:
                expansions += 1
                if expansions > _MAX_CHAIN_EXPANSIONS:
                    raise GeneralProxyError(
                        (4, "circular default proxy route detected")
                    )
                pending[0:0] = self.__default_route(default_dest)
                continue
            expanded.append(hop)
        return expanded

    def __switch_sock_family(self, family: int) -> None:
        if self.__sock.family == family:
            return
        timeout = self.__sock.gettimeout()
        self.__sock.close()
        self.__family = family
        self.__sock = _orgsocket(
            family, self.__type, self.__proto, *self.__args, **self.__kwargs
        )
        if timeout is not None:
            self.__sock.settimeout(timeout)

    def __do_connect(self, addrspec: tuple[str, int]) -> Any:
        host, port = addrspec[0], addrspec[1]
        # Literal IPv6
        try:
            socket.inet_pton(socket.AF_INET6, host)
            self.__switch_sock_family(socket.AF_INET6)
            return self.__sock.connect((host, port))
        except OSError:
            pass

        # Literal IPv4
        try:
            socket.inet_pton(socket.AF_INET, host)
            self.__switch_sock_family(socket.AF_INET)
            return self.__sock.connect((host, port))
        except OSError:
            pass

        # Hostname resolution with IPv4/IPv6 fallback preserving socket options
        infos = socket.getaddrinfo(host, port, 0, self.__type, self.__proto)
        last_err: Optional[OSError] = None
        for af, _, _, _, sockaddr in infos:
            try:
                self.__switch_sock_family(af)
                return self.__sock.connect(sockaddr)
            except OSError as exc:
                last_err = exc
        if last_err is not None:
            raise last_err
        raise socket.gaierror(f"Could not resolve {host!r}")

    def connect(self, destpair: Any) -> Any:
        """Connect to ``destpair`` ``(host, port)`` through the configured proxy chain."""
        _debug(f"*** Connect: {destpair} / {self.__proxy}")
        destpair = getattr(_thread_locals, "create_conn", destpair)

        if (
            not isinstance(destpair, (list, tuple))
            or len(destpair) < 2
            or not isinstance(destpair[0], str)
            or not isinstance(destpair[1], int)
            or isinstance(destpair[1], bool)
        ):
            raise GeneralProxyError((5, _generalerrors[5]))

        if self.__proxy is not None:
            raw_chain = self.__proxy
            default_dest = destpair[0]
        else:
            raw_chain = self.__default_route(destpair[0])
            default_dest = DEFAULT_ROUTE

        proxy_chain_list = self.__expand_chain(raw_chain, default_dest)

        for proxy in proxy_chain_list:
            ptype = proxy[P_TYPE] if proxy[P_TYPE] is not None else PROXY_TYPE_NONE
            if ptype not in PROXY_DEFAULTS:
                raise GeneralProxyError((4, _generalerrors[4]))

        chain: list[ProxyTuple] = list(proxy_chain_list)
        chain.append((PROXY_TYPE_NONE, destpair[0], destpair[1], True, None, None, None))
        _debug(f"*** Chain: {chain}")

        first = True
        result: Any = None
        while chain:
            proxy = chain.pop(0)
            ptype = proxy[P_TYPE] if proxy[P_TYPE] is not None else PROXY_TYPE_NONE
            portnum = (
                proxy[P_PORT]
                if proxy[P_PORT] is not None
                else PROXY_DEFAULTS[ptype]
            )

            if first and proxy[P_HOST]:
                _debug(f"*** Connect: {proxy[P_HOST]}:{portnum}")
                result = self.__do_connect((proxy[P_HOST], portnum))

            if chain:
                next_hop_spec = chain[0]
                next_ptype = (
                    next_hop_spec[P_TYPE]
                    if next_hop_spec[P_TYPE] is not None
                    else PROXY_TYPE_NONE
                )
                next_port = (
                    next_hop_spec[P_PORT]
                    if next_hop_spec[P_PORT] is not None
                    else PROXY_DEFAULTS[next_ptype]
                )
                nexthop = (next_hop_spec[P_HOST] or "", int(next_port))

                if ptype in PROXY_SSL_TYPES:
                    _debug(f"*** TLS/SSL Setup: {nexthop}")
                    self.__negotiatessl(
                        nexthop[0],
                        nexthop[1],
                        proxy,
                        weak=(ptype == PROXY_TYPE_SSL_WEAK),
                        anonymous=(ptype == PROXY_TYPE_SSL_ANON),
                    )

                if ptype in PROXY_HTTPC_TYPES:
                    _debug(f"*** HTTP CONNECT: {nexthop}")
                    self.__negotiatehttpconnect(nexthop[0], nexthop[1], proxy)
                elif ptype in PROXY_HTTP_TYPES:
                    if len(chain) > 1:
                        _debug(f"*** HTTP CONNECT: {nexthop}")
                        self.__negotiatehttpconnect(nexthop[0], nexthop[1], proxy)
                    else:
                        _debug(f"*** HTTP PROXY: {nexthop}")
                        self.__negotiatehttp(nexthop[0], nexthop[1], proxy)
                elif ptype in PROXY_SOCKS5_TYPES:
                    _debug(f"*** SOCKS5: {nexthop}")
                    self.__negotiatesocks5(nexthop[0], nexthop[1], proxy)
                elif ptype == PROXY_TYPE_SOCKS4:
                    _debug(f"*** SOCKS4: {nexthop}")
                    self.__negotiatesocks4(nexthop[0], nexthop[1], proxy)
                elif ptype == PROXY_TYPE_NONE:
                    if first and nexthop[0] and nexthop[1]:
                        _debug(f"*** Connect: {nexthop[0]}:{nexthop[1]}")
                        result = self.__do_connect(nexthop)
                    else:
                        raise GeneralProxyError((4, _generalerrors[4]))
                elif ptype not in PROXY_SSL_TYPES:
                    raise GeneralProxyError((4, _generalerrors[4]))

            first = False

        _debug(f"*** Connected! ({result})")
        return result

    def connect_ex(self, destpair: Any) -> int:
        """Like ``connect()``, but returns an error indicator instead of raising ``OSError``."""
        try:
            self.connect(destpair)
            return 0
        except OSError as exc:
            return exc.errno if exc.errno is not None else errno.EIO


def wrapmodule(module: Any) -> None:
    """Replace a module's ``socket.socket`` and ``socket.create_connection``."""
    module.socket.socket = socksocket
    module.socket.create_connection = sockcreateconn
    _debug(f"Wrapped: {module.__name__}")


def __make_proxy_chain(args: Sequence[str]) -> list[list[Any]]:
    return [parseproxy(arg) for arg in args]


def DebugPrint(text: str) -> None:
    print(text)


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pyChainedProxy",
        description="Test and inspect chained proxy connections.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        help="Enable verbose proxy handshake debug logging.",
    )
    parser.add_argument(
        "-p",
        "--proxy",
        action="append",
        default=[],
        metavar="SPEC",
        help="Proxy hop specification (repeat for multi-hop chains).",
    )
    parser.add_argument(
        "--no-system-defaults",
        action="store_true",
        help="Ignore ALL_PROXY/HTTPS_PROXY/HTTP_PROXY/NO_PROXY environment variables.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=15.0,
        help="Connection timeout in seconds (default: 15.0).",
    )
    parser.add_argument(
        "--fetch",
        metavar="URL",
        help="Perform an HTTP(S) GET request through the configured chain and print the body.",
    )
    return parser


def Main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entry point for ``pyChainedProxy`` / ``python -m pyChainedProxy``."""
    global DEBUG
    parser = _build_arg_parser()
    parsed = parser.parse_args(list(argv) if argv is not None else None)

    if parsed.debug:
        DEBUG = DebugPrint

    chain: list[Any] = []
    if parsed.proxy:
        try:
            chain = [parseproxy(spec) for spec in parsed.proxy]
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
    elif not parsed.no_system_defaults:
        usesystemdefaults()

    if parsed.fetch:
        try:
            handler = ChainedProxyHandler(chain if chain else None)
            opener = urllib.request.build_opener(handler)
            with opener.open(parsed.fetch, timeout=parsed.timeout) as resp:
                sys.stdout.buffer.write(resp.read())
            return 0
        except Exception as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1

    if chain:
        print(f"Parsed chain ({len(chain)} hop(s)): {chain}")
    else:
        with _routes_lock:
            routes_snapshot = dict(_proxyroutes)
        print(f"pyChainedProxy {__version__} (active routes: {routes_snapshot})")
    return 0


__all__ = [
    "__version__",
    "DEBUG",
    "DEFAULT_HANDSHAKE_TIMEOUT",
    "DEFAULT_ROUTE",
    "HAVE_SSL",
    "HAVE_PYOPENSSL",
    "TLS_CA_CERTS",
    "PROXY_TYPE_DEFAULT",
    "PROXY_TYPE_NONE",
    "PROXY_TYPE_SOCKS4",
    "PROXY_TYPE_SOCKS5",
    "PROXY_TYPE_HTTP",
    "PROXY_TYPE_SSL",
    "PROXY_TYPE_SSL_WEAK",
    "PROXY_TYPE_SSL_ANON",
    "PROXY_TYPE_TOR",
    "PROXY_TYPE_HTTPS",
    "PROXY_TYPE_HTTP_CONNECT",
    "PROXY_TYPE_HTTPS_CONNECT",
    "PROXY_SSL_TYPES",
    "PROXY_HTTP_TYPES",
    "PROXY_HTTPC_TYPES",
    "PROXY_SOCKS5_TYPES",
    "PROXY_DEFAULTS",
    "PROXY_TYPES",
    "P_TYPE",
    "P_HOST",
    "P_PORT",
    "P_RDNS",
    "P_USER",
    "P_PASS",
    "P_CACERTS",
    "P_CERTS",
    "ProxyError",
    "GeneralProxyError",
    "Socks5AuthError",
    "Socks5Error",
    "Socks4Error",
    "HTTPError",
    "SSL",
    "TLSSocketWrapper",
    "SSL_CheckName",
    "SSL_CheckPeerName",
    "SSL_Connect",
    "MakeBestEffortSSLContext",
    "DisableSSLCompression",
    "sha1hex",
    "sha256hex",
    "parseproxy",
    "addproxy",
    "setproxy",
    "setdefaultcertfile",
    "setdefaultproxy",
    "adddefaultproxy",
    "clearproxies",
    "proxy_chain",
    "usesystemdefaults",
    "sockcreateconn",
    "create_connection",
    "wrapmodule",
    "socksocket",
    "ChainedProxyHTTPConnection",
    "ChainedProxyHTTPSConnection",
    "ChainedProxyHandler",
    "make_requests_adapter",
    "DebugPrint",
    "Main",
]
