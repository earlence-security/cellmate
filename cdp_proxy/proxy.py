#!/usr/bin/env python3
"""Cellmate CDP proxy.

Sits between BUAs and Chrome's debugging port. In agent mode it forwards
traffic transparently. In user mode it immediately rejects all connections
with an HTTP error so the BUA fails fast.

Communication with the extension happens over Chrome native messaging on
stdin/stdout. The first message must be an init payload; subsequent messages
update the mode at runtime.

Dependencies: aiohttp  (pip install aiohttp)
"""

import asyncio
import json
import os
import struct
import sys
import logging

import aiohttp
from aiohttp import web

logging.basicConfig(
    level=logging.INFO,
    format="[cdp-proxy] %(levelname)s %(message)s",
    stream=sys.stderr,
)
log = logging.getLogger(__name__)

# ── Global state ──────────────────────────────────────────────────────────────

current_mode = "user"
proxy_port = 9223
chrome_port = None

# ── Native messaging ──────────────────────────────────────────────────────────

def _nm_read_sync():
    """Blocking read of one native-messaging frame from stdin."""
    raw = sys.stdin.buffer.read(4)
    if len(raw) < 4:
        return None
    length = struct.unpack("@I", raw)[0]
    return json.loads(sys.stdin.buffer.read(length).decode())


async def nm_reader():
    """Async loop that reads mode-update messages from the extension."""
    global current_mode
    loop = asyncio.get_event_loop()
    while True:
        msg = await loop.run_in_executor(None, _nm_read_sync)
        if msg is None:
            log.info("stdin closed — exiting")
            os._exit(0)
        if msg.get("type") == "mode":
            current_mode = msg.get("mode", "user")
            log.info("mode → %s", current_mode)

# ── Chrome port discovery ─────────────────────────────────────────────────────

def find_chrome_port(retries=10, delay=1.0):
    """Try to read Chrome's DevToolsActivePort file, retrying to handle the
    race where the proxy starts before Chrome has written the file."""
    import time
    candidates = [
        os.path.expanduser("~/.config/google-chrome/DevToolsActivePort"),
        os.path.expanduser("~/.config/chromium/DevToolsActivePort"),
        os.path.expanduser(
            "~/Library/Application Support/Google/Chrome/DevToolsActivePort"
        ),
    ]
    for attempt in range(1, retries + 1):
        for path in candidates:
            try:
                port = int(open(path).readline().strip())
                log.info("Found DevToolsActivePort at %s (attempt %d)", path, attempt)
                return port
            except (OSError, ValueError):
                continue
        if attempt < retries:
            log.warning("DevToolsActivePort not found yet, retrying in %gs (attempt %d/%d)", delay, attempt, retries)
            time.sleep(delay)
    raise RuntimeError(
        "Could not locate Chrome DevToolsActivePort after %d attempts. "
        "Make sure Chromium is running with --remote-debugging-port=0" % retries
    )

# ── HTTP /json* handler ───────────────────────────────────────────────────────

async def handle_json(request):
    if current_mode != "agent":
        return web.Response(status=503, text="CDP blocked by Cellmate (user mode)\n")
    try:
        url = f"http://localhost:{chrome_port}{request.path_qs}"
        async with aiohttp.ClientSession() as session:
            async with session.get(url) as resp:
                body = await resp.text()
        # Rewrite Chrome's debug port to proxy port in all returned URLs.
        body = body.replace(f":{chrome_port}", f":{proxy_port}")
        return web.Response(text=body, content_type="application/json")
    except Exception as exc:
        log.error("Error forwarding %s: %s", request.path, exc)
        return web.Response(status=502, text="Bad gateway\n")

# ── WebSocket /devtools/* handler ─────────────────────────────────────────────

async def handle_ws(request):
    if current_mode != "agent":
        return web.Response(status=403, text="CDP blocked by Cellmate (user mode)\n")

    bua = web.WebSocketResponse()
    await bua.prepare(request)

    chrome_url = f"ws://localhost:{chrome_port}{request.path_qs}"
    try:
        async with aiohttp.ClientSession() as session:
            async with session.ws_connect(chrome_url) as chrome:

                async def bua_to_chrome():
                    async for msg in bua:
                        if msg.type == aiohttp.WSMsgType.TEXT:
                            await chrome.send_str(msg.data)
                        elif msg.type == aiohttp.WSMsgType.BINARY:
                            await chrome.send_bytes(msg.data)
                        else:
                            break

                async def chrome_to_bua():
                    async for msg in chrome:
                        if msg.type == aiohttp.WSMsgType.TEXT:
                            await bua.send_str(msg.data)
                        elif msg.type == aiohttp.WSMsgType.BINARY:
                            await bua.send_bytes(msg.data)
                        else:
                            break

                done, pending = await asyncio.wait(
                    [
                        asyncio.create_task(bua_to_chrome()),
                        asyncio.create_task(chrome_to_bua()),
                    ],
                    return_when=asyncio.FIRST_COMPLETED,
                )
                for task in pending:
                    task.cancel()
    except Exception as exc:
        log.error("WS proxy error: %s", exc)

    return bua

# ── Entry point ───────────────────────────────────────────────────────────────

def main():
    global current_mode, proxy_port, chrome_port

    # Block until the extension sends the init message (first native message).
    msg = _nm_read_sync()
    if msg and msg.get("type") == "init":
        proxy_port = int(msg.get("port", 9223))
        current_mode = msg.get("mode", "user")
        log.info("init: proxy_port=%d, mode=%s", proxy_port, current_mode)

    try:
        chrome_port = find_chrome_port()
        log.info("Chrome debug port: %d", chrome_port)
    except RuntimeError as exc:
        log.error(str(exc))
        sys.exit(1)

    app = web.Application()
    app.router.add_get("/json", handle_json)
    app.router.add_get("/json/version", handle_json)
    app.router.add_get("/json/list", handle_json)
    app.router.add_get("/json/new", handle_json)
    app.router.add_get("/devtools/{path_info:.*}", handle_ws)

    async def run():
        asyncio.create_task(nm_reader())
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "localhost", proxy_port)
        await site.start()
        log.info("proxy listening on localhost:%d", proxy_port)
        await asyncio.Event().wait()

    asyncio.run(run())


if __name__ == "__main__":
    main()
