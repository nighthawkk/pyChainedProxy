"""Example usage of pyChainedProxy v2.

Replace the proxy addresses below with your own reachable proxy servers.
"""

from __future__ import annotations

import socket
import urllib.request

import pyChainedProxy as socks


def example_urllib_handler() -> None:
    """Use a per-opener proxy chain without monkey-patching socket.socket."""
    chain = [
        "socks5://127.0.0.1:9050/",            # Hop 1: local Tor / SOCKS5
        "http://user1:pass@example.com:8080/", # Hop 2: authenticated HTTP proxy
    ]
    opener = urllib.request.build_opener(socks.ChainedProxyHandler(chain))
    with opener.open("http://ip-api.com/json", timeout=15) as resp:
        print("Via ChainedProxyHandler:", resp.read().decode())


def example_scoped_context() -> None:
    """Use a thread-safe scoped chain with socket monkey-patching."""
    raw_socket = socket.socket
    socket.socket = socks.socksocket
    try:
        with socks.proxy_chain(
            [
                "socks5://127.0.0.1:9050/",
                "http://user1:pass@example.com:8080/",
            ],
            routes={
                "localhost": [socks.PROXY_TYPE_NONE],
                "127.0.0.1": [socks.PROXY_TYPE_NONE],
            },
        ):
            with urllib.request.urlopen("http://ip-api.com/json", timeout=15) as resp:
                print("Via proxy_chain context:", resp.read().decode())
    finally:
        socket.socket = raw_socket


if __name__ == "__main__":
    # Enable verbose proxy handshake logs if desired:
    # socks.DEBUG = print
    example_urllib_handler()
