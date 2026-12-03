"""TLS/SSL helpers for pyChainedProxy using Python 3's standard ``ssl`` module.

Supports:
- Modern ``ssl.SSLContext`` (Python 3.9–3.13+, no removed ``ssl.wrap_socket``).
- System CA store fallback (Linux, macOS, Windows).
- SNI (``server_hostname``) and RFC 6125 hostname/SAN + SHA-256/SHA-1 cert pinning.
- TLS-in-TLS layering via ``ssl.MemoryBIO`` when chaining multiple TLS proxy hops.
"""

from __future__ import annotations

import hashlib
import io
import ipaddress
import os
import socket
import ssl
import sys
from typing import Any, Callable, Iterable, Optional, Sequence

TLS_CA_CERTS: Optional[str] = "/etc/ssl/certs/ca-certificates.crt"
HAVE_PYOPENSSL: bool = False
HAVE_SSL: bool = "--nossl" not in sys.argv


def sha1hex(data: bytes) -> str:
    """Return lowercase hexadecimal SHA-1 digest of ``data``."""
    return hashlib.sha1(data).hexdigest().lower()


def sha256hex(data: bytes) -> str:
    """Return lowercase hexadecimal SHA-256 digest of ``data``."""
    return hashlib.sha256(data).hexdigest().lower()


def _get_debug() -> Optional[Callable[[str], Any]]:
    pkg = sys.modules.get("pyChainedProxy")
    dbg = getattr(pkg, "DEBUG", False) if pkg is not None else False
    return dbg if callable(dbg) else None


def _debug(msg: str) -> None:
    dbg = _get_debug()
    if dbg:
        dbg(msg)


def _wildcard_matches(pattern: str, hostname: str) -> bool:
    """Match an RFC 6125 single-label wildcard pattern against ``hostname``.

    ``*.example.com`` matches ``sub.example.com`` but does NOT match
    ``example.com`` or ``a.b.example.com``.
    """
    pattern = pattern.lower().rstrip(".")
    hostname = hostname.lower().rstrip(".")
    if not pattern.startswith("*."):
        return pattern == hostname
    suffix = pattern[1:]  # ".example.com"
    if not hostname.endswith(suffix):
        return False
    prefix = hostname[: -len(suffix)]
    return bool(prefix) and "." not in prefix


def SSL_CheckName(
    commonName: str,
    digest: Any,
    valid_names: Iterable[str],
    *,
    sha256_digest: Optional[str] = None,
) -> int:
    """Return count of matching entries in ``valid_names`` for cert name + digest.

    Each entry in ``valid_names`` may be:
    - A hostname or IP (e.g. ``"proxy.example.com"``), or
    - A pinned ``"name/digest"`` where ``digest`` is a hex SHA-1 or SHA-256
      fingerprint (colons optional, case-insensitive).
    """
    if isinstance(digest, bytes):
        digest_str = digest.decode("iso-8859-1")
    else:
        digest_str = str(digest)
    digest_norm = digest_str.replace(":", "").lower()
    sha256_norm = (
        sha256_digest.replace(":", "").lower() if sha256_digest else None
    )

    cert_name = commonName.lower().rstrip(".")
    normalized_targets = [
        (
            entry.split("/", 1)[0].lower().rstrip("."),
            entry.split("/", 1)[1].replace(":", "").lower()
            if "/" in entry
            else None,
        )
        for entry in valid_names
    ]

    valid = 0
    for target_host, target_digest in normalized_targets:
        if target_digest is not None:
            digest_ok = target_digest == digest_norm or (
                sha256_norm is not None and target_digest == sha256_norm
            )
            if not digest_ok:
                continue
        if _wildcard_matches(cert_name, target_host):
            valid += 1

    _debug(f"*** Cert score: {valid} ({cert_name} ?= {list(valid_names)})")
    return valid


class SSL:
    """Compatibility namespace mimicking the historic SSL wrapper interface."""

    TLSv1_METHOD = ssl.PROTOCOL_TLS_CLIENT
    SSLv23_METHOD = ssl.PROTOCOL_TLS_CLIENT
    OP_NO_SSLv2 = getattr(ssl, "OP_NO_SSLv2", 0)
    OP_NO_SSLv3 = getattr(ssl, "OP_NO_SSLv3", 0)
    OP_NO_COMPRESSION = getattr(ssl, "OP_NO_COMPRESSION", 0)

    WantReadError = ssl.SSLWantReadError
    WantWriteError = ssl.SSLWantWriteError
    Error = ssl.SSLError
    SysCallError = ssl.SSLSyscallError
    ZeroReturnError = ssl.SSLZeroReturnError

    class Context:
        """Configuration holder translated into an ``ssl.SSLContext`` on connect."""

        def __init__(
            self,
            method: int = ssl.PROTOCOL_TLS_CLIENT,
            *,
            weak: bool = False,
            legacy: bool = False,
            anonymous: bool = False,
        ) -> None:
            self.method = method
            self.weak = weak
            self.legacy = legacy
            self.anonymous = anonymous
            self.privatekey_file: Optional[str] = None
            self.certchain_file: Optional[str] = None
            self.ca_certs: Optional[str] = None
            self.ca_path: Optional[str] = None
            self.ciphers: Optional[str] = None
            self.options: int = SSL.OP_NO_COMPRESSION

        def use_privatekey_file(self, fn: str) -> None:
            self.privatekey_file = fn

        def use_certificate_chain_file(self, fn: str) -> None:
            self.certchain_file = fn

        def set_cipher_list(self, ciphers: Optional[str]) -> None:
            self.ciphers = ciphers

        def load_verify_locations(
            self, pemfile: Optional[str], capath: Optional[str] = None
        ) -> None:
            self.ca_certs = pemfile
            self.ca_path = capath

        def set_options(self, options: int) -> None:
            self.options |= options

        def build_ssl_context(
            self,
            *,
            server_side: bool = False,
            verify: bool = True,
        ) -> ssl.SSLContext:
            protocol = (
                ssl.PROTOCOL_TLS_SERVER if server_side else ssl.PROTOCOL_TLS_CLIENT
            )
            ctx = ssl.SSLContext(protocol)
            ctx.options |= self.options

            if hasattr(ssl, "TLSVersion"):
                if self.weak or self.legacy:
                    ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
                else:
                    ctx.minimum_version = ssl.TLSVersion.TLSv1_2

            if self.certchain_file:
                ctx.load_cert_chain(
                    certfile=self.certchain_file,
                    keyfile=self.privatekey_file,
                )

            if self.ciphers:
                try:
                    ctx.set_ciphers(self.ciphers)
                except ssl.SSLError:
                    if self.anonymous:
                        try:
                            ctx.set_ciphers(f"@SECLEVEL=0:{self.ciphers}")
                        except ssl.SSLError:
                            _debug(
                                f"*** Cipher list {self.ciphers!r} unsupported by OpenSSL"
                            )
                    else:
                        raise

            if server_side:
                if verify:
                    ctx.verify_mode = ssl.CERT_REQUIRED
                    self._load_ca_certs(ctx)
                else:
                    ctx.verify_mode = ssl.CERT_NONE
            else:
                ctx.check_hostname = False
                if verify and not self.weak and not self.anonymous:
                    ctx.verify_mode = ssl.CERT_REQUIRED
                    self._load_ca_certs(ctx)
                else:
                    ctx.verify_mode = ssl.CERT_NONE

            return ctx

        def _load_ca_certs(self, ctx: ssl.SSLContext) -> None:
            if self.ca_certs or self.ca_path:
                if (
                    self.ca_certs == TLS_CA_CERTS
                    and self.ca_path is None
                    and self.ca_certs is not None
                    and not os.path.exists(self.ca_certs)
                ):
                    ctx.load_default_certs()
                else:
                    ctx.load_verify_locations(
                        cafile=self.ca_certs, capath=self.ca_path
                    )
            else:
                ctx.load_default_certs()


class TLSSocketWrapper:
    """MemoryBIO-based TLS socket wrapper supporting arbitrary TLS-in-TLS layering.

    Python's ``ssl.SSLContext.wrap_socket`` operates on raw OS file descriptors,
    so wrapping an already-encrypted ``ssl.SSLSocket`` fails or bypasses the outer
    TLS layer. ``TLSSocketWrapper`` uses ``ssl.MemoryBIO`` to layer TLS cleanly
    over any socket-like object providing ``recv`` / ``sendall``.
    """

    def __init__(
        self,
        ssl_context: ssl.SSLContext,
        underlying: Any,
        *,
        server_side: bool = False,
        server_hostname: Optional[str] = None,
    ) -> None:
        self._sock = underlying
        self._in_bio = ssl.MemoryBIO()
        self._out_bio = ssl.MemoryBIO()
        self._sslobj = ssl_context.wrap_bio(
            self._in_bio,
            self._out_bio,
            server_side=server_side,
            server_hostname=None if server_side else server_hostname,
        )
        self._closed = False
        self._io_refs = 0

    def _flush_out(self) -> None:
        data = self._out_bio.read()
        if data:
            self._sock.sendall(data)

    def _feed_in(self, bufsize: int = 16384) -> bool:
        chunk = self._sock.recv(bufsize)
        if not chunk:
            self._in_bio.write_eof()
            return False
        self._in_bio.write(chunk)
        return True

    def do_handshake(self) -> None:
        while True:
            try:
                self._sslobj.do_handshake()
                self._flush_out()
                return
            except ssl.SSLWantReadError:
                self._flush_out()
                if not self._feed_in():
                    raise ssl.SSLEOFError("EOF occurred in violation of protocol")
            except ssl.SSLWantWriteError:
                self._flush_out()

    def recv(self, bufsize: int = 4096, flags: int = 0) -> bytes:
        if flags != 0:
            raise ValueError("non-zero flags not allowed in calls to recv() on TLS socket")
        while True:
            try:
                return self._sslobj.read(bufsize)
            except ssl.SSLWantReadError:
                self._flush_out()
                if not self._feed_in(max(bufsize, 4096)):
                    return b""
            except ssl.SSLWantWriteError:
                self._flush_out()
            except ssl.SSLZeroReturnError:
                return b""

    def recv_into(self, buffer: Any, nbytes: Optional[int] = None, flags: int = 0) -> int:
        if flags != 0:
            raise ValueError(
                "non-zero flags not allowed in calls to recv_into() on TLS socket"
            )
        view = memoryview(buffer)
        if nbytes is None or nbytes == 0:
            nbytes = view.nbytes
        data = self.recv(nbytes)
        n = len(data)
        view[:n] = data
        return n

    def send(self, data: bytes | bytearray | memoryview, flags: int = 0) -> int:
        if flags != 0:
            raise ValueError("non-zero flags not allowed in calls to send() on TLS socket")
        raw = bytes(data)
        if not raw:
            return 0
        while True:
            try:
                written = self._sslobj.write(raw)
                self._flush_out()
                return written
            except ssl.SSLWantWriteError:
                self._flush_out()
            except ssl.SSLWantReadError:
                self._flush_out()
                if not self._feed_in():
                    raise ssl.SSLEOFError("EOF occurred in violation of protocol")

    def sendall(self, data: bytes | bytearray | memoryview, flags: int = 0) -> None:
        view = memoryview(data)
        total = 0
        while total < view.nbytes:
            sent = self.send(view[total:], flags)
            if sent == 0:
                raise OSError("socket connection broken")
            total += sent

    def getpeercert(self, binary_form: bool = False) -> Any:
        return self._sslobj.getpeercert(binary_form=binary_form)

    def cipher(self) -> Optional[tuple[str, str, int]]:
        return self._sslobj.cipher()

    def version(self) -> Optional[str]:
        return self._sslobj.version()

    def makefile(
        self,
        mode: str = "r",
        buffering: Optional[int] = None,
        *,
        encoding: Optional[str] = None,
        errors: Optional[str] = None,
        newline: Optional[str] = None,
    ) -> Any:
        return _make_socket_file(
            self, mode, buffering, encoding=encoding, errors=errors, newline=newline
        )

    def _decref_socketios(self) -> None:
        if self._io_refs > 0:
            self._io_refs -= 1
        if self._closed and self._io_refs <= 0:
            self._real_close()

    def _real_close(self) -> None:
        try:
            self._sock.close()
        except OSError:
            pass

    def close(self) -> None:
        self._closed = True
        if self._io_refs <= 0:
            self._real_close()

    def shutdown(self, how: int = socket.SHUT_RDWR) -> None:
        try:
            self._sslobj.unwrap()
            self._flush_out()
        except (ssl.SSLError, OSError):
            pass
        if hasattr(self._sock, "shutdown"):
            try:
                self._sock.shutdown(how)
            except OSError:
                pass

    def __enter__(self) -> "TLSSocketWrapper":
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._sock, name)


def _make_socket_file(
    sock: Any,
    mode: str = "r",
    buffering: Optional[int] = None,
    *,
    encoding: Optional[str] = None,
    errors: Optional[str] = None,
    newline: Optional[str] = None,
) -> Any:
    """Replicate CPython ``socket.socket.makefile`` semantics cleanly."""
    if not set(mode) <= {"r", "w", "b"}:
        raise ValueError(f"invalid mode {mode!r} (only r, w, b allowed)")
    writing = "w" in mode
    reading = "r" in mode or not writing
    assert reading or writing
    binary = "b" in mode
    rawmode = ""
    if reading:
        rawmode += "r"
    if writing:
        rawmode += "w"
    raw = socket.SocketIO(sock, rawmode)
    sock._io_refs += 1
    if buffering is None:
        buffering = -1
    if buffering < 0:
        buffering = io.DEFAULT_BUFFER_SIZE
    if buffering == 0:
        if not binary:
            raise ValueError("unbuffered streams must be binary")
        return raw
    if reading and writing:
        buffer: Any = io.BufferedRWPair(raw, raw, buffering)
    elif reading:
        buffer = io.BufferedReader(raw, buffering)
    else:
        buffer = io.BufferedWriter(raw, buffering)
    if binary:
        return buffer
    text = io.TextIOWrapper(buffer, encoding, errors, newline)
    text.mode = mode  # type: ignore[attr-defined]
    return text


def SSL_CheckPeerName(fd: Any, names: Sequence[str]) -> Optional[bool]:
    """Verify the peer certificate's SANs / CN and optional digests against ``names``."""
    cert = fd.getpeercert()
    der_cert = fd.getpeercert(binary_form=True)
    if not cert or not der_cert:
        return None

    certhash_sha1 = sha1hex(der_cert)
    certhash_sha256 = sha256hex(der_cert)

    valid = 0
    san_entries = cert.get("subjectAltName", ())
    has_san_hosts = False
    for san_type, san_value in san_entries:
        san_type_lower = san_type.lower()
        if san_type_lower in ("dns", "ip address"):
            has_san_hosts = True
            valid += SSL_CheckName(
                san_value.lower(),
                certhash_sha1,
                names,
                sha256_digest=certhash_sha256,
            )

    # Per RFC 6125, check Common Name when SANs are absent, or also accept CN
    # for backward compatibility with legacy certificates that lack SANs.
    if not has_san_hosts:
        for rdn in cert.get("subject", ()):
            for attr_name, attr_value in rdn:
                if attr_name.lower() == "commonname":
                    valid += SSL_CheckName(
                        attr_value.lower(),
                        certhash_sha1,
                        names,
                        sha256_digest=certhash_sha256,
                    )

    return valid > 0


def _extract_sni_hostname(verify_names: Optional[Sequence[str]]) -> Optional[str]:
    if not verify_names:
        return None
    first = verify_names[0].split("/", 1)[0].strip()
    if not first:
        return None
    try:
        ipaddress.ip_address(first)
        return None
    except ValueError:
        return first


def SSL_Connect(
    ctx: Any,
    sock: Any,
    server_side: bool = False,
    accepted: bool = False,
    connected: bool = False,
    verify_names: Optional[Sequence[str]] = None,
) -> Any:
    """Wrap ``sock`` with TLS using ``ssl.SSLContext`` (or ``MemoryBIO`` for TLS-in-TLS)."""
    if not HAVE_SSL:
        raise SSL.Error("SSL/TLS support is disabled")

    _debug("*** TLS is provided by native Python ssl")
    if isinstance(ctx, ssl.SSLContext):
        ssl_ctx = ctx
    elif isinstance(ctx, SSL.Context):
        ssl_ctx = ctx.build_ssl_context(
            server_side=server_side,
            verify=bool(verify_names),
        )
    else:
        raise TypeError(f"Unsupported SSL context type: {type(ctx)!r}")

    sni_host = None if server_side else _extract_sni_hostname(verify_names)

    # Layer TLS over an already-encrypted socket using MemoryBIO.
    if isinstance(sock, (ssl.SSLSocket, TLSSocketWrapper)):
        _debug("*** Layering TLS-in-TLS via ssl.MemoryBIO")
        wrapped: Any = TLSSocketWrapper(
            ssl_ctx,
            sock,
            server_side=server_side,
            server_hostname=sni_host,
        )
        wrapped.do_handshake()
    else:
        wrapped = ssl_ctx.wrap_socket(
            sock,
            server_side=server_side,
            do_handshake_on_connect=False,
            server_hostname=sni_host,
        )
        if connected or accepted or verify_names:
            wrapped.do_handshake()

    if verify_names and not SSL_CheckPeerName(wrapped, verify_names):
        wrapped.close()
        raise SSL.Error(f"Cert not in {list(verify_names)!r}")

    return wrapped


def DisableSSLCompression() -> bool:
    """No-op kept for API compatibility.

    Modern ``pyChainedProxy`` disables TLS compression natively via
    ``ssl.OP_NO_COMPRESSION`` on every ``SSLContext`` instead of mutating
    OpenSSL internals with ``ctypes``.
    """
    return True


def MakeBestEffortSSLContext(
    weak: bool = False,
    legacy: bool = False,
    anonymous: bool = False,
    ciphers: Optional[str] = None,
) -> SSL.Context:
    """Create a configured :class:`SSL.Context` for TLS proxy connections."""
    if not ciphers and anonymous:
        ciphers = "aNULL"
    ctx = SSL.Context(
        SSL.TLSv1_METHOD,
        weak=weak,
        legacy=legacy,
        anonymous=anonymous,
    )
    ctx.set_options(SSL.OP_NO_COMPRESSION)
    if ciphers:
        ctx.set_cipher_list(ciphers)
    return ctx
