"""Unit tests for proxy specification parsing, routing, TLS name matching, and CLI."""

from __future__ import annotations

import os
import unittest
from unittest import mock

import pyChainedProxy as socks


class ParseProxyTests(unittest.TestCase):
    def test_standard_urls(self) -> None:
        self.assertEqual(
            socks.parseproxy("socks5://localhost:9050/"),
            [socks.PROXY_TYPE_SOCKS5, "localhost", 9050],
        )
        self.assertEqual(
            socks.parseproxy("socks5h://proxy.example.com"),
            [socks.PROXY_TYPE_SOCKS5, "proxy.example.com", 1080],
        )
        self.assertEqual(
            socks.parseproxy("SOCKS4A://127.0.0.1:1081/"),
            [socks.PROXY_TYPE_SOCKS4, "127.0.0.1", 1081],
        )
        self.assertEqual(
            socks.parseproxy("tor://127.0.0.1"),
            [socks.PROXY_TYPE_TOR, "127.0.0.1", 9050],
        )
        self.assertEqual(
            socks.parseproxy("httpc://proxy.local:3128"),
            [socks.PROXY_TYPE_HTTP_CONNECT, "proxy.local", 3128],
        )

    def test_url_auth_and_rdns_default(self) -> None:
        parsed = socks.parseproxy("http://user1:p%40ss%3Aword@example.com:8888/")
        self.assertEqual(
            parsed,
            [socks.PROXY_TYPE_HTTP, "example.com", 8888, True, "user1", "p@ss:word"],
        )

        parsed_no_port = socks.parseproxy("http://user1:pass@example.com/")
        self.assertEqual(
            parsed_no_port,
            [socks.PROXY_TYPE_HTTP, "example.com", 8080, True, "user1", "pass"],
        )

        parsed_user_only = socks.parseproxy("socks4://alice@proxy.local:1080")
        self.assertEqual(
            parsed_user_only,
            [socks.PROXY_TYPE_SOCKS4, "proxy.local", 1080, True, "alice"],
        )

    def test_ipv6_urls_and_bang_syntax(self) -> None:
        self.assertEqual(
            socks.parseproxy("socks5://[::1]:1080/"),
            [socks.PROXY_TYPE_SOCKS5, "::1", 1080],
        )
        self.assertEqual(
            socks.parseproxy("socks5://user:pass@[2001:db8::1]:9050"),
            [socks.PROXY_TYPE_SOCKS5, "2001:db8::1", 9050, True, "user", "pass"],
        )
        self.assertEqual(
            socks.parseproxy("socks5!::1!1080!0!alice!secret"),
            [socks.PROXY_TYPE_SOCKS5, "::1", 1080, False, "alice", "secret"],
        )

    def test_ssl_certnames_and_digests(self) -> None:
        parsed = socks.parseproxy("https://proxy.example.com,alt.example.com/aabbcc:8443/")
        self.assertEqual(parsed[socks.P_TYPE], socks.PROXY_TYPE_HTTPS)
        self.assertEqual(parsed[socks.P_HOST], "proxy.example.com")
        self.assertEqual(parsed[socks.P_PORT], 8443)
        self.assertEqual(parsed[socks.P_RDNS], True)
        self.assertEqual(parsed[socks.P_CERTS], ["alt.example.com/aabbcc"])

    def test_legacy_colon_and_special_tokens(self) -> None:
        self.assertEqual(socks.parseproxy("none"), [socks.PROXY_TYPE_NONE])
        self.assertEqual(socks.parseproxy("default"), [socks.PROXY_TYPE_DEFAULT])
        self.assertEqual(
            socks.parseproxy("socks5:127.0.0.1:9050"),
            [socks.PROXY_TYPE_SOCKS5, "127.0.0.1", 9050],
        )

    def test_invalid_inputs_raise_value_error(self) -> None:
        for bad in ("", "   ", "bogus://host:1080", "http://host:99999", "http://[::1"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    socks.parseproxy(bad)


class RouteManagementTests(unittest.TestCase):
    def setUp(self) -> None:
        socks.clearproxies()

    def tearDown(self) -> None:
        socks.clearproxies()

    def test_circular_default_rejected(self) -> None:
        with self.assertRaises(ValueError):
            socks.setdefaultproxy(socks.PROXY_TYPE_DEFAULT)
        with self.assertRaises(ValueError):
            socks.adddefaultproxy(socks.PROXY_TYPE_DEFAULT)

    def test_usesystemdefaults_no_proxy_and_case_insensitive(self) -> None:
        env = {
            "no_proxy": " internal.local , , 10.0.0.1 ",
            "HTTPS_PROXY": "http://proxy.corp:3128",
        }
        with mock.patch.dict(os.environ, env, clear=True):
            configured = socks.usesystemdefaults()
            self.assertTrue(configured)
            # Does not mutate env unless clear_env=True
            self.assertEqual(os.environ["HTTPS_PROXY"], "http://proxy.corp:3128")

        routes = socks._proxyroutes
        self.assertNotIn("", routes)
        self.assertIn("internal.local", routes)
        self.assertEqual(routes["internal.local"][0][socks.P_TYPE], socks.PROXY_TYPE_NONE)
        self.assertEqual(routes[socks.DEFAULT_ROUTE][0][socks.P_HOST], "proxy.corp")
        self.assertEqual(routes[socks.DEFAULT_ROUTE][0][socks.P_PORT], 3128)


class TLSNameMatchingTests(unittest.TestCase):
    def test_exact_and_rfc6125_wildcard(self) -> None:
        self.assertEqual(socks.SSL_CheckName("example.com", "aabb", ["example.com"]), 1)
        self.assertEqual(socks.SSL_CheckName("*.example.com", "aabb", ["sub.example.com"]), 1)
        # RFC 6125: wildcard must NOT match apex or multi-level subdomain
        self.assertEqual(socks.SSL_CheckName("*.example.com", "aabb", ["example.com"]), 0)
        self.assertEqual(socks.SSL_CheckName("*.example.com", "aabb", ["a.b.example.com"]), 0)

    def test_sha1_and_sha256_pinning(self) -> None:
        self.assertEqual(
            socks.SSL_CheckName(
                "proxy.example.com",
                "aa:bb:cc",
                ["proxy.example.com/aabbcc"],
            ),
            1,
        )
        self.assertEqual(
            socks.SSL_CheckName(
                "proxy.example.com",
                "aa:bb:cc",
                ["proxy.example.com/deadbeef"],
                sha256_digest="DE:AD:BE:EF",
            ),
            1,
        )
        self.assertEqual(
            socks.SSL_CheckName(
                "proxy.example.com",
                "aa:bb:cc",
                ["proxy.example.com/000000"],
                sha256_digest="111111",
            ),
            0,
        )

    def test_disable_ssl_compression_safe(self) -> None:
        self.assertTrue(socks.DisableSSLCompression())


class CLITests(unittest.TestCase):
    def test_cli_parses_chain(self) -> None:
        rc = socks.Main(["--no-system-defaults", "--proxy", "socks5://127.0.0.1:9050"])
        self.assertEqual(rc, 0)

    def test_cli_invalid_proxy_returns_2(self) -> None:
        rc = socks.Main(["--no-system-defaults", "--proxy", "notaproto://127.0.0.1:1"])
        self.assertEqual(rc, 2)


if __name__ == "__main__":
    unittest.main()
