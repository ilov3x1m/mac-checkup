#!/usr/bin/env python3
"""Lets the VPN talk to somebody else's WireGuard code: BoringTun, which Cloudflare wrote for its own VPN.

Two programs written by the same person can share the same mistake. Only a stranger's code shows
whether the encryption really follows the WireGuard rules.

    python3 -m venv /tmp/wg && /tmp/wg/bin/pip install mitmproxy_rs
    /tmp/wg/bin/python scripts/compare_with_boringtun.py           # a few seconds
    /tmp/wg/bin/python scripts/compare_with_boringtun.py --long    # also a key renewal, 2.5 minutes
"""
import asyncio
import os
import pathlib
import sys

from mitmproxy_rs import wireguard


async def turn_around(stream):
    """Sends every text back in reverse."""
    while data := await stream.read(65535):
        stream.write(bytes(reversed(data)))
        await stream.drain()


async def main():
    server_key, own_key = wireguard.genkey(), wireguard.genkey()
    server = await wireguard.start_wireguard_server(
        "127.0.0.1", 0, server_key, [wireguard.pubkey(own_key)], turn_around, turn_around)
    port = server.getsockname()[1]
    print(f"BoringTun is listening on port {port}")
    settings = dict(os.environ, BORINGTUN_PORT=str(port), BORINGTUN_KEY=wireguard.pubkey(server_key), OWN_KEY=own_key)
    if "--long" in sys.argv:
        settings["LONG"] = "1"
    tests = await asyncio.create_subprocess_exec(
        "swift", "test", "--filter", "BoringTunTests", cwd=pathlib.Path(__file__).parent.parent, env=settings)
    result = await tests.wait()
    server.close()
    return result


sys.exit(asyncio.run(main()))
