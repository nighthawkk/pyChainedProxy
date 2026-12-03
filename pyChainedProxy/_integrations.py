"""Optional standard-library and third-party HTTP client integrations.

Provides per-opener (``urllib.request``) and per-session (``requests``)
proxy chaining without global ``socket.socket`` monkey-patching, addressing
multi-threaded and per-request chain isolation (GitHub issue #10).
"""

from __future__ import annotations

import http.client
import socket
import ssl
import urllib.request
from typing import Any, Optional, Sequence

from ._tls import TLSSocketWrapper


class ChainedProxyHTTPConnection(http.client.HTTPConnection):
    """``http.client.HTTPConnection`` routed through an explicit proxy chain."""

    def __init__(
        self,
        host: str,
        port: Optional[int] = None,
        timeout: Any = socket._GLOBAL_DEFAULT_TIMEOUT,
        source_address: Optional[tuple[str, int]] = None,
        blocksize: int = 8192,
        *,
        proxy_chain: Optional[Sequence[Any]] = None,
    ) -> None:
        super().__init__(
            host,
            port=port,
            timeout=timeout,
            source_address=source_address,
            blocksize=blocksize,
        )
        self._proxy_chain = proxy_chain

    def connect(self) -> None:
        from . import create_connection

        self.sock = create_connection(
            (self.host, self.port),
            timeout=self.timeout,
            source_address=self.source_address,
            proxy_chain=self._proxy_chain,
        )
        if self._tunnel_host:
            self._tunnel()


class ChainedProxyHTTPSConnection(http.client.HTTPSConnection):
    """``http.client.HTTPSConnection`` routed through an explicit proxy chain.

    Automatically handles TLS-in-TLS via ``TLSSocketWrapper`` when an outer
    hop in the proxy chain is itself encrypted (e.g. ``https://`` or ``ssl://``).
    """

    def __init__(
        self,
        host: str,
        port: Optional[int] = None,
        *,
        timeout: Any = socket._GLOBAL_DEFAULT_TIMEOUT,
        source_address: Optional[tuple[str, int]] = None,
        context: Optional[ssl.SSLContext] = None,
        blocksize: int = 8192,
        proxy_chain: Optional[Sequence[Any]] = None,
    ) -> None:
        super().__init__(
            host,
            port=port,
            timeout=timeout,
            source_address=source_address,
            context=context,
            blocksize=blocksize,
        )
        self._proxy_chain = proxy_chain

    def connect(self) -> None:
        from . import create_connection

        sock = create_connection(
            (self.host, self.port),
            timeout=self.timeout,
            source_address=self.source_address,
            proxy_chain=self._proxy_chain,
        )
        server_hostname = self._tunnel_host if self._tunnel_host else self.host
        try:
            if self._tunnel_host:
                self.sock = sock
                self._tunnel()
                sock = self.sock

            if getattr(sock, "is_encrypted", False):
                wrapped = TLSSocketWrapper(
                    self._context,
                    sock,
                    server_side=False,
                    server_hostname=server_hostname,
                )
                wrapped.do_handshake()
                self.sock = wrapped
            else:
                self.sock = self._context.wrap_socket(
                    sock, server_hostname=server_hostname
                )
        except BaseException:
            sock.close()
            raise


class ChainedProxyHandler(urllib.request.HTTPHandler, urllib.request.HTTPSHandler):
    """``urllib.request`` opener handler using a dedicated proxy chain.

    Example::

        import urllib.request
        import pyChainedProxy as socks

        handler = socks.ChainedProxyHandler([
            "socks5://private-proxy:1080",
            "http://public-proxy:8080",
        ])
        opener = urllib.request.build_opener(handler)
        with opener.open("https://example.com") as resp:
            print(resp.read())
    """

    def __init__(
        self,
        chain: Any = None,
        *,
        context: Optional[ssl.SSLContext] = None,
        debuglevel: int = 0,
    ) -> None:
        urllib.request.HTTPHandler.__init__(self, debuglevel=debuglevel)
        urllib.request.HTTPSHandler.__init__(
            self, debuglevel=debuglevel, context=context
        )
        from . import _normalize_chain

        self._chain = None if chain is None else _normalize_chain(chain)

    def http_open(self, req: urllib.request.Request) -> Any:
        chain = self._chain

        def _factory(host: str, **kwargs: Any) -> ChainedProxyHTTPConnection:
            return ChainedProxyHTTPConnection(host, proxy_chain=chain, **kwargs)

        return self.do_open(_factory, req)

    def https_open(self, req: urllib.request.Request) -> Any:
        chain = self._chain

        def _factory(host: str, **kwargs: Any) -> ChainedProxyHTTPSConnection:
            return ChainedProxyHTTPSConnection(host, proxy_chain=chain, **kwargs)

        return self.do_open(_factory, req, context=self._context)


def make_requests_adapter(chain: Any, **adapter_kwargs: Any) -> Any:
    """Create a ``requests.adapters.HTTPAdapter`` bound to a specific proxy chain.

    Requires ``requests`` (and ``urllib3``) to be installed. Each returned
    adapter is isolated to the ``requests.Session`` it is mounted on, so
    concurrent threads can safely use different chains per session/request.

    Example::

        import requests
        import pyChainedProxy as socks

        session = requests.Session()
        adapter = socks.make_requests_adapter([
            "socks5://private-proxy:1080",
            "http://public-proxy:8080",
        ])
        session.mount("http://", adapter)
        session.mount("https://", adapter)
        resp = session.get("https://httpbin.org/ip")
    """
    try:
        from requests.adapters import HTTPAdapter
        from urllib3.connection import (
            HTTPConnection as Urllib3HTTPConnection,
            HTTPSConnection as Urllib3HTTPSConnection,
        )
        from urllib3.connectionpool import (
            HTTPConnectionPool,
            HTTPSConnectionPool,
        )
        from urllib3.poolmanager import PoolManager
    except ImportError as exc:
        raise ImportError(
            "make_requests_adapter() requires 'requests' and 'urllib3' to be installed."
        ) from exc

    from . import _normalize_chain, create_connection

    normalized = _normalize_chain(chain)

    class _ChainHTTPConnection(Urllib3HTTPConnection):
        def _new_conn(self) -> Any:
            return create_connection(
                (getattr(self, "_dns_host", self.host), self.port),
                timeout=self.timeout,
                source_address=self.source_address,
                proxy_chain=normalized,
            )

    class _ChainHTTPSConnection(Urllib3HTTPSConnection):
        def _new_conn(self) -> Any:
            return create_connection(
                (getattr(self, "_dns_host", self.host), self.port),
                timeout=self.timeout,
                source_address=self.source_address,
                proxy_chain=normalized,
            )

    class _ChainHTTPPool(HTTPConnectionPool):
        ConnectionCls = _ChainHTTPConnection

    class _ChainHTTPSPool(HTTPSConnectionPool):
        ConnectionCls = _ChainHTTPSConnection

    class _ChainedProxyHTTPAdapter(HTTPAdapter):
        def init_poolmanager(
            self,
            connections: int,
            maxsize: int,
            block: bool = False,
            **pool_kwargs: Any,
        ) -> None:
            self._pool_connections = connections
            self._pool_maxsize = maxsize
            self._pool_block = block
            pm = PoolManager(
                num_pools=connections,
                maxsize=maxsize,
                block=block,
                **pool_kwargs,
            )
            pm.pool_classes_by_scheme = {
                "http": _ChainHTTPPool,
                "https": _ChainHTTPSPool,
            }
            self.poolmanager = pm

    return _ChainedProxyHTTPAdapter(**adapter_kwargs)
