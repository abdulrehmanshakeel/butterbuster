#!/usr/bin/env python3
"""ButterBuster Remote Browser Isolation (RBI) sandbox agent.

Stdlib-only Python 3.12+ server:
- Authenticates incoming RFC 6455 WebSocket connections via BB_SANDBOX_TOKEN
- Supervises an isolated headless Chromium instance via CDP (localhost:9222)
- Streams viewport JPEG frames and relays click/key/navigate/destroy commands
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import os
import signal
import struct
import subprocess
import urllib.parse
import urllib.request

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
TOKEN = os.environ.get("BB_SANDBOX_TOKEN", "")
TARGET_URL = os.environ.get("BB_TARGET_URL", "about:blank")
HOST = os.environ.get("BB_LISTEN_HOST", "0.0.0.0")
PORT = int(os.environ.get("BB_LISTEN_PORT", "8080"))
CDP_PORT = 9222


def _ws_accept(key: str) -> str:
    digest = hashlib.sha1((key.strip() + WS_GUID).encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


def _encode_ws_text(payload: str) -> bytes:
    data = payload.encode("utf-8")
    n = len(data)
    if n < 126:
        return bytes([0x81, n]) + data
    if n < 65536:
        return struct.pack("!BBH", 0x81, 126, n) + data
    return struct.pack("!BBQ", 0x81, 127, n) + data


async def _read_ws_frame(reader: asyncio.StreamReader) -> tuple[int, bytes] | None:
    try:
        hdr = await reader.readexactly(2)
    except asyncio.IncompleteReadError:
        return None
    opcode = hdr[0] & 0x0F
    masked = (hdr[1] & 0x80) != 0
    length = hdr[1] & 0x7F
    if length == 126:
        length = struct.unpack("!H", await reader.readexactly(2))[0]
    elif length == 127:
        length = struct.unpack("!Q", await reader.readexactly(8))[0]
    if length > 4 * 1024 * 1024:
        return None
    mask_key = await reader.readexactly(4) if masked else b""
    payload = bytearray(await reader.readexactly(length))
    if masked:
        for i in range(length):
            payload[i] ^= mask_key[i % 4]
    return opcode, bytes(payload)


def _encode_ws_client_text(payload: str) -> bytes:
    data = payload.encode("utf-8")
    mask = os.urandom(4)
    n = len(data)
    out = bytearray()
    if n < 126:
        out.extend([0x81, 0x80 | n])
    elif n < 65536:
        out.extend(struct.pack("!BBH", 0x81, 0x80 | 126, n))
    else:
        out.extend(struct.pack("!BBQ", 0x81, 0x80 | 127, n))
    out.extend(mask)
    out.extend(bytes(b ^ mask[i % 4] for i, b in enumerate(data)))
    return bytes(out)


class CdpSession:
    """Minimal stdlib CDP client speaking to headless Chromium on localhost."""

    def __init__(self) -> None:
        self.proc: subprocess.Popen[bytes] | None = None
        self.reader: asyncio.StreamReader | None = None
        self.writer: asyncio.StreamWriter | None = None
        self._seq = 1
        self._pending: dict[int, asyncio.Future[dict]] = {}
        self._rx_task: asyncio.Task[None] | None = None

    async def start(self, initial_url: str) -> None:
        chrome_bin = os.environ.get("BB_CHROMIUM_BIN", "chromium-browser")
        os.makedirs("/tmp/bb-chrome", exist_ok=True)
        self.proc = subprocess.Popen(
            [
                chrome_bin,
                "--headless=new",
                "--no-sandbox",
                "--disable-gpu",
                "--disable-dev-shm-usage",
                "--incognito",
                "--no-first-run",
                "--disable-background-networking",
                "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
                f"--remote-debugging-port={CDP_PORT}",
                "--user-data-dir=/tmp/bb-chrome",
                "--window-size=1280,720",
                initial_url,
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        ws_url = None
        for _ in range(40):
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{CDP_PORT}/json/list", timeout=1) as resp:
                    targets = json.loads(resp.read().decode("utf-8"))
                    for t in targets:
                        if t.get("type") == "page" and "webSocketDebuggerUrl" in t:
                            ws_url = t["webSocketDebuggerUrl"]
                            break
                if ws_url:
                    break
            except Exception:
                await asyncio.sleep(0.25)

        if not ws_url:
            raise RuntimeError("Chromium CDP endpoint did not start")

        parsed = urllib.parse.urlparse(ws_url)
        self.reader, self.writer = await asyncio.open_connection(parsed.hostname or "127.0.0.1", parsed.port or CDP_PORT)
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        req = (
            f"GET {parsed.path} HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{parsed.port or CDP_PORT}\r\n"
            "Upgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        )
        self.writer.write(req.encode("ascii"))
        await self.writer.drain()
        await self.reader.readuntil(b"\r\n\r\n")
        self._rx_task = asyncio.create_task(self._rx_loop())
        await self.call("Page.enable", {})

    async def _rx_loop(self) -> None:
        assert self.reader is not None
        while True:
            frame = await _read_ws_frame(self.reader)
            if not frame:
                break
            opcode, data = frame
            if opcode == 0x8:
                break
            if opcode == 0x1:
                msg = json.loads(data.decode("utf-8"))
                msg_id = msg.get("id")
                if msg_id in self._pending:
                    fut = self._pending.pop(msg_id)
                    if not fut.done():
                        fut.set_result(msg)

    async def call(self, method: str, params: dict) -> dict:
        assert self.writer is not None
        msg_id = self._seq
        self._seq += 1
        fut: asyncio.Future[dict] = asyncio.get_running_loop().create_future()
        self._pending[msg_id] = fut
        body = json.dumps({"id": msg_id, "method": method, "params": params})
        self.writer.write(_encode_ws_client_text(body))
        await self.writer.drain()
        return await asyncio.wait_for(fut, timeout=5.0)

    def stop(self) -> None:
        if self._rx_task:
            self._rx_task.cancel()
        if self.writer:
            self.writer.close()
        if self.proc and self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(timeout=3)


async def handle_ws_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, cdp: CdpSession) -> None:
    try:
        raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5.0)
        head = raw.decode("utf-8", errors="replace")
        lines = head.split("\r\n")
        req_line = lines[0].split()
        path = req_line[1] if len(req_line) > 1 else "/"
        headers = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()

        parsed = urllib.parse.urlparse(path)
        qs = urllib.parse.parse_qs(parsed.query)
        cand = qs.get("token", [""])[0] or headers.get("authorization", "").removeprefix("Bearer ").strip()
        if not TOKEN or not hmac.compare_digest(cand, TOKEN):
            writer.write(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")
            await writer.drain()
            return

        ws_key = headers.get("sec-websocket-key")
        if not ws_key:
            writer.write(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            await writer.drain()
            return

        resp = (
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Accept: {_ws_accept(ws_key)}\r\n\r\n"
        )
        writer.write(resp.encode("ascii"))
        await writer.drain()

        async def stream_frames() -> None:
            while True:
                res = await cdp.call("Page.captureScreenshot", {"format": "jpeg", "quality": 70})
                b64 = res.get("result", {}).get("data", "")
                if b64:
                    frame_msg = json.dumps({"type": "frame", "mime": "image/jpeg", "data": b64})
                    writer.write(_encode_ws_text(frame_msg))
                    await writer.drain()
                await asyncio.sleep(0.35)

        streamer = asyncio.create_task(stream_frames())
        try:
            while True:
                frame = await _read_ws_frame(reader)
                if not frame:
                    break
                opcode, data = frame
                if opcode == 0x8:
                    break
                if opcode == 0x1:
                    ev = json.loads(data.decode("utf-8"))
                    etype = ev.get("type")
                    if etype == "navigate" and isinstance(ev.get("url"), str):
                        await cdp.call("Page.navigate", {"url": ev["url"]})
                    elif etype == "click":
                        x, y = int(ev.get("x", 0)), int(ev.get("y", 0))
                        await cdp.call("Input.dispatchMouseEvent", {"type": "mousePressed", "x": x, "y": y, "button": "left", "clickCount": 1})
                        await cdp.call("Input.dispatchMouseEvent", {"type": "mouseReleased", "x": x, "y": y, "button": "left", "clickCount": 1})
                    elif etype == "destroy":
                        break
        finally:
            streamer.cancel()
    except Exception:
        pass
    finally:
        writer.close()


async def main() -> None:
    cdp = CdpSession()
    await cdp.start(TARGET_URL)

    stop_ev = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, stop_ev.set)
        except NotImplementedError:
            pass

    server = await asyncio.start_server(lambda r, w: handle_ws_client(r, w, cdp), HOST, PORT)
    print(f"butterbuster-sandbox listening on {HOST}:{PORT}", flush=True)
    async with server:
        await stop_ev.wait()
    cdp.stop()


if __name__ == "__main__":
    asyncio.run(main())
