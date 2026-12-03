"""Pure-stdlib loopback mock proxy and target servers for integration tests."""

from __future__ import annotations

import base64
import http.server
import select
import socket
import ssl
import struct
import threading
from typing import Any, Callable, Optional


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("unexpected EOF")
        buf.extend(chunk)
    return bytes(buf)


def _relay(a: socket.socket, b: socket.socket) -> None:
    """Bidirectionally relay data between two sockets (plain or TLS)."""
    a.settimeout(0.2)
    b.settimeout(0.2)

    def _pipe(src: socket.socket, dst: socket.socket) -> None:
        try:
            while True:
                try:
                    data = src.recv(4096)
                except socket.timeout:
                    continue
                except OSError:
                    break
                if not data:
                    break
                dst.sendall(data)
        except OSError:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    t1 = threading.Thread(target=_pipe, args=(a, b), daemon=True)
    t2 = threading.Thread(target=_pipe, args=(b, a), daemon=True)
    t1.start()
    t2.start()
    t1.join(timeout=5.0)
    t2.join(timeout=5.0)


class _BaseLoopbackServer:
    def __init__(
        self,
        host: str = "127.0.0.1",
        ssl_context: Optional[ssl.SSLContext] = None,
    ) -> None:
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        self._sock = socket.socket(family, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((host, 0))
        self._sock.listen(16)
        self._sock.settimeout(0.1)
        self.host = host
        self.port: int = self._sock.getsockname()[1]
        self._ssl_context = ssl_context
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._workers: list[threading.Thread] = []
        self.connections: list[dict[str, Any]] = []
        self._lock = threading.Lock()

    def start(self) -> "_BaseLoopbackServer":
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=3.0)
        for t in self._workers:
            t.join(timeout=2.0)
        try:
            self._sock.close()
        except OSError:
            pass

    def __enter__(self) -> Any:
        return self.start()

    def __exit__(self, *args: Any) -> None:
        self.stop()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, addr = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(
                target=self._run_client, args=(conn, addr), daemon=True
            )
            self._workers.append(t)
            t.start()

    def _run_client(self, conn: socket.socket, addr: Any) -> None:
        try:
            conn.settimeout(5.0)
            if self._ssl_context is not None:
                conn = self._ssl_context.wrap_socket(conn, server_side=True)
            self.handle_client(conn, addr)
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def handle_client(self, conn: socket.socket, addr: Any) -> None:
        raise NotImplementedError


class EchoTargetServer(_BaseLoopbackServer):
    """Simple TCP target server that replies ``prefix + received`` or echoes."""

    def __init__(
        self,
        prefix: bytes = b"ECHO:",
        host: str = "127.0.0.1",
        ssl_context: Optional[ssl.SSLContext] = None,
    ) -> None:
        super().__init__(host=host, ssl_context=ssl_context)
        self.prefix = prefix
        self.received: list[bytes] = []

    def handle_client(self, conn: socket.socket, addr: Any) -> None:
        data = conn.recv(65536)
        with self._lock:
            self.received.append(data)
        conn.sendall(self.prefix + data)


class SimpleHTTPTargetServer:
    """Loopback HTTP/HTTPS target server recording incoming requests."""

    def __init__(
        self,
        body: bytes = b"OK-TARGET",
        ssl_context: Optional[ssl.SSLContext] = None,
    ) -> None:
        self.body = body
        self.requests: list[tuple[str, str, bytes]] = []
        parent = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            def _handle(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                payload = self.rfile.read(length) if length > 0 else b""
                parent.requests.append((self.command, self.path, payload))
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(parent.body)))
                self.end_headers()
                self.wfile.write(parent.body)

            do_GET = _handle
            do_POST = _handle
            do_PATCH = _handle

            def log_message(self, format: str, *args: Any) -> None:
                pass

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        if ssl_context is not None:
            self._server.socket = ssl_context.wrap_socket(
                self._server.socket, server_side=True
            )
        self.host = "127.0.0.1"
        self.port: int = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> "SimpleHTTPTargetServer":
        self._thread.start()
        return self

    def __exit__(self, *args: Any) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=3.0)


class EOFServer(_BaseLoopbackServer):
    """Drains initial greeting bytes then sends a clean EOF (TCP FIN)."""

    def __init__(self, partial_bytes: bytes = b"") -> None:
        super().__init__()
        self.partial_bytes = partial_bytes

    def handle_client(self, conn: socket.socket, addr: Any) -> None:
        try:
            conn.recv(64)
        except OSError:
            pass
        if self.partial_bytes:
            conn.sendall(self.partial_bytes)


class MockSocks5Server(_BaseLoopbackServer):
    """RFC 1928 / RFC 1929 SOCKS5 loopback proxy server."""

    def __init__(
        self,
        *,
        expected_auth: Optional[tuple[str, str]] = None,
        reject_all_methods: bool = False,
        reply_code: int = 0x00,
        bound_atyp: int = 0x01,
        host_map: Optional[dict[str, str]] = None,
        host: str = "127.0.0.1",
    ) -> None:
        super().__init__(host=host)
        self.expected_auth = expected_auth
        self.reject_all_methods = reject_all_methods
        self.reply_code = reply_code
        self.bound_atyp = bound_atyp
        self.host_map = host_map or {}

    def handle_client(self, conn: socket.socket, addr: Any) -> None:
        ver, nmethods = _recv_exact(conn, 2)
        if ver != 0x05:
            return
        methods = _recv_exact(conn, nmethods)

        if self.reject_all_methods:
            conn.sendall(b"\x05\xff")
            return

        auth_info: Optional[tuple[str, str]] = None
        if self.expected_auth is not None:
            if 0x02 not in methods:
                conn.sendall(b"\x05\xff")
                return
            conn.sendall(b"\x05\x02")
            aver, ulen = _recv_exact(conn, 2)
            user = _recv_exact(conn, ulen).decode("utf-8")
            plen = _recv_exact(conn, 1)[0]
            passwd = _recv_exact(conn, plen).decode("utf-8")
            auth_info = (user, passwd)
            if (user, passwd) != self.expected_auth:
                conn.sendall(b"\x01\x01")
                return
            conn.sendall(b"\x01\x00")
        else:
            conn.sendall(b"\x05\x00")

        ver, cmd, _, atyp = _recv_exact(conn, 4)
        if ver != 0x05 or cmd != 0x01:
            conn.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
            return

        if atyp == 0x01:
            dest_host = socket.inet_ntop(socket.AF_INET, _recv_exact(conn, 4))
        elif atyp == 0x03:
            dlen = _recv_exact(conn, 1)[0]
            dest_host = _recv_exact(conn, dlen).decode("utf-8")
        elif atyp == 0x04:
            dest_host = socket.inet_ntop(socket.AF_INET6, _recv_exact(conn, 16))
        else:
            conn.sendall(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
            return

        dest_port = struct.unpack(">H", _recv_exact(conn, 2))[0]
        with self._lock:
            self.connections.append(
                {
                    "atyp": atyp,
                    "dest_host": dest_host,
                    "dest_port": dest_port,
                    "auth": auth_info,
                }
            )

        if self.reply_code != 0x00:
            conn.sendall(
                struct.pack("BBBB", 0x05, self.reply_code, 0x00, 0x01)
                + b"\x00\x00\x00\x00\x00\x00"
            )
            return

        connect_host = self.host_map.get(dest_host, dest_host)
        upstream = socket.create_connection((connect_host, dest_port), timeout=5.0)
        try:
            if self.bound_atyp == 0x04:
                bnd = b"\x04" + socket.inet_pton(socket.AF_INET6, "::1")
            elif self.bound_atyp == 0x03:
                name = b"proxy.local"
                bnd = b"\x03" + bytes([len(name)]) + name
            else:
                bnd = b"\x01" + socket.inet_pton(socket.AF_INET, "127.0.0.1")
            conn.sendall(b"\x05\x00\x00" + bnd + struct.pack(">H", self.port))
            _relay(conn, upstream)
        finally:
            upstream.close()


class MockSocks4Server(_BaseLoopbackServer):
    """SOCKS4 / SOCKS4a loopback proxy server."""

    def __init__(
        self,
        *,
        reply_code: int = 0x5A,
        host_map: Optional[dict[str, str]] = None,
    ) -> None:
        super().__init__()
        self.reply_code = reply_code
        self.host_map = host_map or {}

    @staticmethod
    def _read_cstr(conn: socket.socket) -> bytes:
        buf = bytearray()
        while True:
            b = _recv_exact(conn, 1)
            if b == b"\x00":
                return bytes(buf)
            buf.extend(b)

    def handle_client(self, conn: socket.socket, addr: Any) -> None:
        hdr = _recv_exact(conn, 8)
        ver, cmd, dest_port = struct.unpack(">BBH", hdr[:4])
        ip_raw = hdr[4:8]
        if ver != 0x04 or cmd != 0x01:
            return
        userid = self._read_cstr(conn).decode("utf-8", errors="replace")
        is_4a = ip_raw[:3] == b"\x00\x00\x00" and ip_raw[3] != 0
        if is_4a:
            dest_host = self._read_cstr(conn).decode("utf-8")
        else:
            dest_host = socket.inet_ntoa(ip_raw)

        with self._lock:
            self.connections.append(
                {
                    "socks4a": is_4a,
                    "dest_host": dest_host,
                    "dest_port": dest_port,
                    "userid": userid,
                }
            )

        if self.reply_code != 0x5A:
            conn.sendall(struct.pack(">BBH4s", 0x00, self.reply_code, 0, b"\x00\x00\x00\x00"))
            return

        connect_host = self.host_map.get(dest_host, dest_host)
        upstream = socket.create_connection((connect_host, dest_port), timeout=5.0)
        try:
            conn.sendall(
                struct.pack(
                    ">BBH4s",
                    0x00,
                    0x5A,
                    self.port,
                    socket.inet_aton("127.0.0.1"),
                )
            )
            _relay(conn, upstream)
        finally:
            upstream.close()


class MockHTTPProxyServer(_BaseLoopbackServer):
    """HTTP / HTTPS proxy server supporting CONNECT tunneling and forward HTTP."""

    def __init__(
        self,
        *,
        expected_auth: Optional[tuple[str, str]] = None,
        status_line: bytes = b"HTTP/1.1 200 Connection established",
        host_map: Optional[dict[str, str]] = None,
        ssl_context: Optional[ssl.SSLContext] = None,
    ) -> None:
        super().__init__(ssl_context=ssl_context)
        self.expected_auth = expected_auth
        self.status_line = status_line
        self.host_map = host_map or {}

    def _check_auth(self, headers: dict[str, str]) -> bool:
        if self.expected_auth is None:
            return True
        auth = headers.get("proxy-authorization", "")
        if not auth.lower().startswith("basic "):
            return False
        decoded = base64.b64decode(auth[6:].strip()).decode("utf-8")
        return decoded == f"{self.expected_auth[0]}:{self.expected_auth[1]}"

    def handle_client(self, conn: socket.socket, addr: Any) -> None:
        buf = bytearray()
        while b"\r\n\r\n" not in buf and b"\n\n" not in buf:
            chunk = conn.recv(4096)
            if not chunk:
                return
            buf.extend(chunk)

        sep = b"\r\n\r\n" if b"\r\n\r\n" in buf else b"\n\n"
        head_raw, body = bytes(buf).split(sep, 1)
        lines = head_raw.splitlines()
        req_line = lines[0].decode("latin-1")
        headers: dict[str, str] = {}
        for line in lines[1:]:
            if b":" in line:
                k, v = line.decode("latin-1").split(":", 1)
                headers[k.strip().lower()] = v.strip()

        parts = req_line.split(" ", 2)
        method, target = parts[0], parts[1]

        if not self._check_auth(headers):
            conn.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
            return

        if method.upper() == "CONNECT":
            if target.startswith("["):
                end = target.index("]")
                dest_host = target[1:end]
                dest_port = int(target[end + 2 :])
            else:
                dest_host, port_s = target.rsplit(":", 1)
                dest_port = int(port_s)

            with self._lock:
                self.connections.append(
                    {
                        "mode": "CONNECT",
                        "target": target,
                        "dest_host": dest_host,
                        "dest_port": dest_port,
                        "headers": headers,
                    }
                )

            if not self.status_line.startswith((b"HTTP/1.1 200", b"HTTP/1.0 200")):
                conn.sendall(self.status_line + b"\r\n\r\n")
                return

            connect_host = self.host_map.get(dest_host, dest_host)
            upstream = socket.create_connection((connect_host, dest_port), timeout=5.0)
            try:
                conn.sendall(self.status_line + b"\r\n\r\n")
                if body:
                    upstream.sendall(body)
                _relay(conn, upstream)
            finally:
                upstream.close()
        else:
            content_len = int(headers.get("content-length", "0"))
            while len(body) < content_len:
                chunk = conn.recv(content_len - len(body))
                if not chunk:
                    break
                body += chunk

            with self._lock:
                self.connections.append(
                    {
                        "mode": "FORWARD",
                        "method": method,
                        "target": target,
                        "request_line": req_line,
                        "headers": headers,
                        "body": body,
                    }
                )

            resp_body = f"PROXIED:{method}:{target}:LEN={len(body)}".encode("utf-8")
            if body:
                resp_body += b":BODY=" + body
            resp = (
                b"HTTP/1.1 200 OK\r\n"
                + f"Content-Length: {len(resp_body)}\r\n".encode("ascii")
                + b"Connection: close\r\n\r\n"
                + resp_body
            )
            conn.sendall(resp)
