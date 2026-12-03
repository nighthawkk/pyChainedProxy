"""End-to-end integration tests over real loopback sockets and TLS servers."""

from __future__ import annotations

import concurrent.futures
import contextlib
import io
import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import unittest
from unittest import mock
import urllib.request

import pyChainedProxy as socks
from tests.mock_servers import (
    EOFServer,
    EchoTargetServer,
    MockHTTPProxyServer,
    MockSocks4Server,
    MockSocks5Server,
    SimpleHTTPTargetServer,
)


def _generate_test_certs(tmpdir: str) -> tuple[str, str, str]:
    """Generate RFC 5280-strict test CA and leaf certs for ``localhost`` / ``127.0.0.1``."""
    ca_key = os.path.join(tmpdir, "ca.key")
    ca_crt = os.path.join(tmpdir, "ca.crt")
    ca_cfg = os.path.join(tmpdir, "ca.cnf")
    srv_key = os.path.join(tmpdir, "server.key")
    srv_csr = os.path.join(tmpdir, "server.csr")
    srv_crt = os.path.join(tmpdir, "server.crt")
    ext_cfg = os.path.join(tmpdir, "ext.cnf")

    with open(ca_cfg, "w", encoding="utf-8") as fh:
        fh.write(
            "[req]\n"
            "distinguished_name = dn\n"
            "x509_extensions = v3_ca\n"
            "prompt = no\n"
            "[dn]\n"
            "CN = TestProxyCA\n"
            "[v3_ca]\n"
            "basicConstraints = critical, CA:TRUE\n"
            "keyUsage = critical, keyCertSign, cRLSign\n"
            "subjectKeyIdentifier = hash\n"
            "authorityKeyIdentifier = keyid:always,issuer\n"
        )

    with open(ext_cfg, "w", encoding="utf-8") as fh:
        fh.write(
            "basicConstraints = critical, CA:FALSE\n"
            "keyUsage = critical, digitalSignature, keyEncipherment\n"
            "extendedKeyUsage = serverAuth\n"
            "subjectKeyIdentifier = hash\n"
            "authorityKeyIdentifier = keyid,issuer\n"
            "subjectAltName = DNS:localhost,IP:127.0.0.1\n"
        )

    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            ca_key,
            "-out",
            ca_crt,
            "-days",
            "2",
            "-config",
            ca_cfg,
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl",
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            srv_key,
            "-out",
            srv_csr,
            "-subj",
            "/CN=localhost",
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl",
            "x509",
            "-req",
            "-in",
            srv_csr,
            "-CA",
            ca_crt,
            "-CAkey",
            ca_key,
            "-CAcreateserial",
            "-out",
            srv_crt,
            "-days",
            "2",
            "-extfile",
            ext_cfg,
        ],
        check=True,
        capture_output=True,
    )
    return ca_crt, srv_crt, srv_key


class CoreSocketTests(unittest.TestCase):
    def setUp(self) -> None:
        socks.clearproxies()

    def tearDown(self) -> None:
        socks.clearproxies()

    def test_direct_socket_makefile_no_stdout_spam(self) -> None:
        with EchoTargetServer(prefix=b"DIRECT:") as target:
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                with socks.socksocket(proxy_chain=[]) as s:
                    s.settimeout(3.0)
                    self.assertEqual(s.connect_ex(("127.0.0.1", target.port)), 0)
                    self.assertEqual(s.gettimeout(), 3.0)
                    self.assertIn("socksocket", repr(s))
                    with s.makefile("rwb") as f:
                        f.write(b"ping")
                        f.flush()
                        self.assertEqual(f.read(11), b"DIRECT:ping")
            self.assertEqual(buf.getvalue(), "")

    def test_eof_during_handshake_raises_immediately(self) -> None:
        with EOFServer() as dead_proxy:
            with socks.socksocket() as s:
                s.setproxy(socks.PROXY_TYPE_SOCKS5, "127.0.0.1", dead_proxy.port)
                s.settimeout(2.0)
                with self.assertRaises(socks.GeneralProxyError):
                    s.connect(("example.com", 80))

    def test_connect_ex_uses_proxy_instead_of_bypassing(self) -> None:
        with EchoTargetServer(prefix=b"VIA_P:") as target, MockSocks5Server() as p:
            with socks.socksocket() as s:
                s.setproxy(socks.PROXY_TYPE_SOCKS5, "127.0.0.1", p.port)
                self.assertEqual(s.connect_ex(("127.0.0.1", target.port)), 0)
                self.assertEqual(s.getproxypeername(), ("127.0.0.1", p.port))
                self.assertEqual(s.getpeername(), ("127.0.0.1", target.port))
                s.sendall(b"hi")
                self.assertEqual(s.recv(64), b"VIA_P:hi")
            self.assertEqual(len(p.connections), 1)


class Socks5Tests(unittest.TestCase):
    def test_socks5_no_auth_and_remote_dns(self) -> None:
        with EchoTargetServer(prefix=b"S5:") as target, MockSocks5Server(
            host_map={"fake.internal": "127.0.0.1"}
        ) as p:
            with socks.create_connection(
                ("fake.internal", target.port),
                timeout=3.0,
                proxy_chain=[f"socks5://127.0.0.1:{p.port}"],
            ) as s:
                s.sendall(b"hello")
                self.assertEqual(s.recv(64), b"S5:hello")
                self.assertEqual(s.getproxysockname(), ("127.0.0.1", p.port))
            self.assertEqual(p.connections[0]["atyp"], 0x03)
            self.assertEqual(p.connections[0]["dest_host"], "fake.internal")

    def test_socks5_auth_long_utf8_credentials(self) -> None:
        # >128-byte UTF-8 credentials used to corrupt SOCKS5 frames via chr(len).encode()
        user = "u" * 140 + "é"
        passwd = "p" * 140 + "Ω"
        with EchoTargetServer(prefix=b"AUTH:") as target, MockSocks5Server(
            expected_auth=(user, passwd)
        ) as p:
            with socks.socksocket() as s:
                s.setproxy(
                    socks.PROXY_TYPE_SOCKS5,
                    "127.0.0.1",
                    p.port,
                    True,
                    user,
                    passwd,
                )
                s.connect(("127.0.0.1", target.port))
                s.sendall(b"secret")
                self.assertEqual(s.recv(64), b"AUTH:secret")
            self.assertEqual(p.connections[0]["auth"], (user, passwd))

    def test_socks5_auth_errors_and_ipv6_bound_reply(self) -> None:
        with MockSocks5Server(expected_auth=("alice", "good")) as p:
            with socks.socksocket() as s:
                s.setproxy(
                    socks.PROXY_TYPE_SOCKS5, "127.0.0.1", p.port, True, "alice", "bad"
                )
                with self.assertRaises(socks.Socks5AuthError):
                    s.connect(("127.0.0.1", 80))

        with MockSocks5Server(reject_all_methods=True) as p:
            with socks.socksocket() as s:
                s.setproxy(socks.PROXY_TYPE_SOCKS5, "127.0.0.1", p.port)
                with self.assertRaises(socks.Socks5AuthError) as ctx:
                    s.connect(("127.0.0.1", 80))
                self.assertEqual(ctx.exception.args[0][0], 2)

        with EchoTargetServer(prefix=b"V6:") as target, MockSocks5Server(
            bound_atyp=0x04
        ) as p:
            with socks.socksocket() as s:
                s.setproxy(socks.PROXY_TYPE_SOCKS5, "127.0.0.1", p.port)
                s.connect(("127.0.0.1", target.port))
                self.assertEqual(s.getproxysockname(), ("::1", p.port))
                s.sendall(b"ok")
                self.assertEqual(s.recv(32), b"V6:ok")


class Socks4Tests(unittest.TestCase):
    def test_socks4a_remote_dns_and_userid(self) -> None:
        with EchoTargetServer(prefix=b"S4A:") as target, MockSocks4Server(
            host_map={"remote.test": "127.0.0.1"}
        ) as p:
            with socks.socksocket() as s:
                s.setproxy(
                    socks.PROXY_TYPE_SOCKS4, "127.0.0.1", p.port, True, "alice"
                )
                s.connect(("remote.test", target.port))
                self.assertEqual(s.getpeername(), ("remote.test", target.port))
                s.sendall(b"ping")
                self.assertEqual(s.recv(64), b"S4A:ping")
            self.assertTrue(p.connections[0]["socks4a"])
            self.assertEqual(p.connections[0]["userid"], "alice")

    def test_socks4_error_code(self) -> None:
        with MockSocks4Server(reply_code=91) as p:
            with socks.socksocket() as s:
                s.setproxy(socks.PROXY_TYPE_SOCKS4, "127.0.0.1", p.port)
                with self.assertRaises(socks.Socks4Error):
                    s.connect(("127.0.0.1", 80))


class HTTPProxyTests(unittest.TestCase):
    def test_http_connect_auth_and_reasonless_200(self) -> None:
        with EchoTargetServer(prefix=b"HC:") as target, MockHTTPProxyServer(
            expected_auth=("bob", "pw"),
            status_line=b"HTTP/1.1 200",
        ) as p:
            with socks.create_connection(
                ("127.0.0.1", target.port),
                proxy_chain=[f"httpc://bob:pw@127.0.0.1:{p.port}"],
            ) as s:
                s.sendall(b"tunnel")
                self.assertEqual(s.recv(64), b"HC:tunnel")
            self.assertEqual(p.connections[0]["mode"], "CONNECT")

    def test_http_connect_rejects_crlf_injection(self) -> None:
        with MockHTTPProxyServer() as p:
            with socks.socksocket() as s:
                s.setproxy(socks.PROXY_TYPE_HTTP_CONNECT, "127.0.0.1", p.port)
                with self.assertRaises(socks.GeneralProxyError):
                    s.connect(("evil.com\r\nX-Injected: 1", 80))

    def test_transparent_http_no_double_url_and_binary_body(self) -> None:
        # Regression test for Issue #5 ("double url") and binary POST bodies.
        with MockHTTPProxyServer(expected_auth=("u1", "p1")) as p:
            # 1) Relative request path rewritten once
            with socks.create_connection(
                ("example.org", 80),
                proxy_chain=[f"http://u1:p1@127.0.0.1:{p.port}"],
            ) as s:
                binary_body = b"\x00\xffb'raw\\r\\n\xfe"
                req = (
                    b"POST /submit HTTP/1.1\r\n"
                    b"Host: example.org\r\n"
                    + f"Content-Length: {len(binary_body)}\r\n".encode("ascii")
                    + b"\r\n"
                    + binary_body
                )
                sent = s.send(req)
                self.assertEqual(sent, len(req))
                resp = s.recv(4096)
                self.assertIn(b"PROXIED:POST:http://example.org/submit", resp)
                self.assertIn(binary_body, resp)

            # 2) Already-absolute request URI must NOT produce http://hosthttp://host
            with socks.create_connection(
                ("example.org", 80),
                proxy_chain=[f"http://u1:p1@127.0.0.1:{p.port}"],
            ) as s:
                s.sendall(
                    b"GET http://example.org/already-abs HTTP/1.1\r\n"
                    b"Host: example.org\r\n\r\n"
                )
                resp = s.recv(4096)
                self.assertIn(b"PROXIED:GET:http://example.org/already-abs", resp)
                self.assertNotIn(b"http://example.orghttp://", resp)

            # 3) Non-HTTP traffic on port 80 falls back cleanly to HTTP CONNECT
            with EchoTargetServer(prefix=b"FB:") as target:
                with socks.create_connection(
                    ("127.0.0.1", target.port),
                    proxy_chain=[f"http://u1:p1@127.0.0.1:{p.port}"],
                ) as s:
                    s.sendall(b"RAW_PROTO_DATA")
                    self.assertEqual(s.recv(64), b"FB:RAW_PROTO_DATA")


class MultiHopAndConcurrencyTests(unittest.TestCase):
    def setUp(self) -> None:
        socks.clearproxies()

    def tearDown(self) -> None:
        socks.clearproxies()

    def test_three_hop_chain_httpc_socks5_socks4a(self) -> None:
        with EchoTargetServer(prefix=b"3HOP:") as target, MockSocks4Server(
            host_map={"final.dest": "127.0.0.1"}
        ) as hop3, MockSocks5Server(
            expected_auth=("s5user", "s5pass")
        ) as hop2, MockHTTPProxyServer(
            expected_auth=("h1user", "h1pass")
        ) as hop1:
            chain = [
                f"httpc://h1user:h1pass@127.0.0.1:{hop1.port}",
                f"socks5://s5user:s5pass@127.0.0.1:{hop2.port}",
                f"socks4a://uid4@127.0.0.1:{hop3.port}",
            ]
            with socks.create_connection(
                ("final.dest", target.port),
                timeout=5.0,
                proxy_chain=chain,
            ) as s:
                s.sendall(b"payload")
                self.assertEqual(s.recv(64), b"3HOP:payload")

            self.assertEqual(hop1.connections[0]["dest_port"], hop2.port)
            self.assertEqual(hop2.connections[0]["dest_port"], hop3.port)
            self.assertEqual(hop3.connections[0]["dest_host"], "final.dest")
            self.assertEqual(hop3.connections[0]["dest_port"], target.port)

    def test_mid_chain_default_route_expansion(self) -> None:
        with EchoTargetServer(prefix=b"DEF:") as target, MockSocks5Server() as hop2, MockHTTPProxyServer() as hop1:
            socks.setdefaultproxy(socks.PROXY_TYPE_SOCKS5, "127.0.0.1", hop2.port)
            with socks.create_connection(
                ("127.0.0.1", target.port),
                timeout=5.0,
                proxy_chain=[f"httpc://127.0.0.1:{hop1.port}", "default"],
            ) as s:
                s.sendall(b"hi")
                self.assertEqual(s.recv(64), b"DEF:hi")
            self.assertEqual(len(hop1.connections), 1)
            self.assertEqual(len(hop2.connections), 1)

    def test_monkey_patch_socket_with_scoped_proxy_chain(self) -> None:
        with SimpleHTTPTargetServer(body=b"PATCHED-OK") as target, MockSocks5Server() as p:
            orig_sock = socket.socket
            buf = io.StringIO()
            try:
                socket.socket = socks.socksocket  # type: ignore[misc]
                with contextlib.redirect_stdout(buf):
                    with socks.proxy_chain([f"socks5://127.0.0.1:{p.port}"]):
                        with urllib.request.urlopen(
                            f"http://127.0.0.1:{target.port}/mp", timeout=5
                        ) as resp:
                            self.assertEqual(resp.read(), b"PATCHED-OK")
            finally:
                socket.socket = orig_sock  # type: ignore[misc]
            self.assertEqual(buf.getvalue(), "")
            self.assertEqual(len(p.connections), 1)

    def test_ipv6_socks5_proxy_and_target(self) -> None:
        try:
            probe = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            probe.bind(("::1", 0))
            probe.close()
        except OSError:
            self.skipTest("IPv6 loopback not available")

        with EchoTargetServer(prefix=b"IP6:", host="::1") as target, MockSocks5Server(
            host="::1", bound_atyp=0x04
        ) as p:
            with socks.create_connection(
                ("::1", target.port),
                timeout=5.0,
                proxy_chain=[f"socks5://[::1]:{p.port}"],
            ) as s:
                s.sendall(b"v6msg")
                self.assertEqual(s.recv(64), b"IP6:v6msg")
            self.assertEqual(p.connections[0]["atyp"], 0x04)
            self.assertEqual(p.connections[0]["dest_host"], "::1")

    def test_concurrent_thread_isolated_proxy_chains_issue_10(self) -> None:
        """Verify Issue #10: concurrent threads use distinct chains without interference."""
        with SimpleHTTPTargetServer(body=b"THREAD-OK") as target, MockSocks5Server() as private_p, MockHTTPProxyServer() as pub_a, MockHTTPProxyServer() as pub_b:

            def worker(idx: int) -> bytes:
                pub = pub_a if idx % 2 == 0 else pub_b
                chain = [
                    f"socks5://127.0.0.1:{private_p.port}",
                    f"httpc://127.0.0.1:{pub.port}",
                ]
                with socks.proxy_chain(chain):
                    opener = urllib.request.build_opener(socks.ChainedProxyHandler())
                    with opener.open(f"http://127.0.0.1:{target.port}/item/{idx}", timeout=5) as r:
                        return r.read()

            with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
                results = list(pool.map(worker, range(12)))

            self.assertEqual(results, [b"THREAD-OK"] * 12)
            self.assertEqual(len(private_p.connections), 12)
            self.assertEqual(len(pub_a.connections), 6)
            self.assertEqual(len(pub_b.connections), 6)

    def test_cli_fetch_through_chain(self) -> None:
        with SimpleHTTPTargetServer(body=b"CLI-FETCH-OK") as target, MockSocks5Server() as p:
            buf = io.BytesIO()

            class _FakeStdout:
                buffer = buf

            with unittest.mock.patch("sys.stdout", _FakeStdout()):
                rc = socks.Main(
                    [
                        "--no-system-defaults",
                        "--proxy",
                        f"socks5://127.0.0.1:{p.port}",
                        "--fetch",
                        f"http://127.0.0.1:{target.port}/cli",
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertEqual(buf.getvalue(), b"CLI-FETCH-OK")
            self.assertEqual(len(p.connections), 1)


@unittest.skipUnless(shutil.which("openssl"), "openssl binary required for TLS tests")
class TLSChainingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmpdir = tempfile.TemporaryDirectory()
        cls.ca_crt, cls.srv_crt, cls.srv_key = _generate_test_certs(cls._tmpdir.name)
        cls.orig_ca = socks.TLS_CA_CERTS
        socks.setdefaultcertfile(cls.ca_crt)

    @classmethod
    def tearDownClass(cls) -> None:
        socks.setdefaultcertfile(cls.orig_ca)
        cls._tmpdir.cleanup()

    def _server_ssl_ctx(self) -> ssl.SSLContext:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=self.srv_crt, keyfile=self.srv_key)
        return ctx

    def _client_ssl_ctx(self) -> ssl.SSLContext:
        return ssl.create_default_context(cafile=self.ca_crt)

    def test_authenticated_https_connect_proxy_verified(self) -> None:
        with EchoTargetServer(prefix=b"TLS1:") as target, MockHTTPProxyServer(
            expected_auth=("alice", "secret"),
            ssl_context=self._server_ssl_ctx(),
        ) as https_proxy:
            with socks.create_connection(
                ("127.0.0.1", target.port),
                timeout=5.0,
                proxy_chain=[f"httpcs://alice:secret@localhost:{https_proxy.port}"],
            ) as s:
                self.assertTrue(s.is_encrypted)
                s.sendall(b"secure")
                self.assertEqual(s.recv(64), b"TLS1:secure")

    def test_tls_hostname_mismatch_rejected(self) -> None:
        with MockHTTPProxyServer(ssl_context=self._server_ssl_ctx()) as https_proxy:
            with self.assertRaises(socks.SSL.Error):
                socks.create_connection(
                    ("127.0.0.1", 80),
                    timeout=5.0,
                    proxy_chain=[f"httpcs://localhost,wrong.example.com:{https_proxy.port}"],
                )

    def test_tls_sha256_pinning_and_ssl_weak(self) -> None:
        with open(self.srv_crt, "r", encoding="utf-8") as fh:
            der = ssl.PEM_cert_to_DER_cert(fh.read())
        pin = socks.sha256hex(der)

        with EchoTargetServer(prefix=b"PIN:") as target, MockHTTPProxyServer(
            ssl_context=self._server_ssl_ctx()
        ) as https_proxy:
            # Matching SHA-256 pin succeeds
            with socks.create_connection(
                ("127.0.0.1", target.port),
                timeout=5.0,
                proxy_chain=[f"httpcs://localhost,localhost/{pin}:{https_proxy.port}"],
            ) as s:
                s.sendall(b"ok")
                self.assertEqual(s.recv(64), b"PIN:ok")

            # Mismatched SHA-256 pin fails
            with self.assertRaises(socks.SSL.Error):
                socks.create_connection(
                    ("127.0.0.1", target.port),
                    timeout=5.0,
                    proxy_chain=[
                        f"httpcs://localhost,localhost/{'0' * 64}:{https_proxy.port}"
                    ],
                )

        # Raw ssl-weak tunnel to TLS echo server succeeds without CA verification
        with EchoTargetServer(
            prefix=b"WEAK:", ssl_context=self._server_ssl_ctx()
        ) as tls_target:
            with socks.create_connection(
                ("127.0.0.1", tls_target.port),
                timeout=5.0,
                proxy_chain=[f"ssl-weak://127.0.0.1:{tls_target.port}"],
            ) as s:
                s.sendall(b"hi")
                self.assertEqual(s.recv(64), b"WEAK:hi")

    def test_tls_in_tls_two_https_proxies_to_https_target(self) -> None:
        """True 3-layer TLS-in-TLS: Client -> HTTPS Proxy 1 -> HTTPS Proxy 2 -> HTTPS Target."""
        with SimpleHTTPTargetServer(
            body=b"TRIPLE-TLS-OK",
            ssl_context=self._server_ssl_ctx(),
        ) as target, MockHTTPProxyServer(
            expected_auth=("p2", "pw2"),
            ssl_context=self._server_ssl_ctx(),
        ) as proxy2, MockHTTPProxyServer(
            expected_auth=("p1", "pw1"),
            ssl_context=self._server_ssl_ctx(),
        ) as proxy1:
            chain = [
                f"httpcs://p1:pw1@localhost:{proxy1.port}",
                f"httpcs://p2:pw2@localhost:{proxy2.port}",
            ]
            handler = socks.ChainedProxyHandler(chain, context=self._client_ssl_ctx())
            opener = urllib.request.build_opener(handler)
            with opener.open(f"https://localhost:{target.port}/deep", timeout=8) as resp:
                self.assertEqual(resp.status, 200)
                self.assertEqual(resp.read(), b"TRIPLE-TLS-OK")

            self.assertEqual(len(proxy1.connections), 1)
            self.assertEqual(len(proxy2.connections), 1)
            self.assertEqual(len(target.requests), 1)


if __name__ == "__main__":
    unittest.main()
