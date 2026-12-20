"""Minimal Chrome DevTools Protocol client for headless frontend tests/evidence.

No third-party browser automation package is installed; this uses stdlib sockets plus
the already-installed Chrome binary. Tests are skipped only if Chrome is absent.
"""
from __future__ import annotations

import base64
import json
import os
import secrets
import shutil
import socket
import struct
import subprocess
import tempfile
import time
import urllib.request
from pathlib import Path
from typing import Any

CHROME_CANDIDATES = (
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
    "/usr/bin/google-chrome",
    "/usr/bin/google-chrome-stable",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    "/usr/bin/microsoft-edge",
)


def find_chrome() -> str | None:
    """Locate a local Chrome/Edge binary. Set CIPHERUS_CHROME_PATH to override."""
    override = os.environ.get("CIPHERUS_CHROME_PATH")
    if override and Path(override).exists():
        return override
    for path in CHROME_CANDIDATES:
        if Path(path).exists():
            return path
    for name in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge", "msedge"):
        found = shutil.which(name)
        if found:
            return found
    return None


class CdpError(RuntimeError):
    pass


class _WebSocket:
    def __init__(self, url: str):
        rest = url[len("ws://"):]
        hostport, path = rest.split("/", 1)
        host, port = hostport.split(":")
        self.sock = socket.create_connection((host, int(port)), timeout=15)
        self.sock.settimeout(10)
        key = base64.b64encode(os.urandom(16)).decode()
        request = (
            f"GET /{path} HTTP/1.1\r\nHost: {hostport}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        )
        self.sock.sendall(request.encode("ascii"))
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise CdpError("websocket handshake closed")
            buf += chunk
        self.buf = buf.split(b"\r\n\r\n", 1)[1]
        self.next_id = 0
        self.events: list[dict[str, Any]] = []

    def send_text(self, text: str) -> None:
        data = text.encode("utf-8")
        header = bytearray([0x81])
        n = len(data)
        if n < 126:
            header.append(0x80 | n)
        elif n < 65536:
            header.append(0x80 | 126)
            header += struct.pack(">H", n)
        else:
            header.append(0x80 | 127)
            header += struct.pack(">Q", n)
        mask = os.urandom(4)
        header += mask
        masked = bytes(byte ^ mask[index % 4] for index, byte in enumerate(data))
        self.sock.sendall(bytes(header) + masked)

    def _read(self, n: int) -> bytes:
        while len(self.buf) < n:
            chunk = self.sock.recv(max(4096, n - len(self.buf)))
            if not chunk:
                raise EOFError("websocket closed")
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def recv_text(self, timeout: float | None = None) -> str:
        old_timeout = self.sock.gettimeout()
        if timeout is not None:
            self.sock.settimeout(timeout)
        try:
            while True:
                b1, b2 = self._read(2)
                op = b1 & 0x0F
                length = b2 & 0x7F
                if length == 126:
                    length = struct.unpack(">H", self._read(2))[0]
                elif length == 127:
                    length = struct.unpack(">Q", self._read(8))[0]
                masked = bool(b2 & 0x80)
                mask = self._read(4) if masked else None
                data = self._read(length)
                if masked and mask is not None:
                    data = bytes(byte ^ mask[index % 4] for index, byte in enumerate(data))
                if op == 0x1:
                    return data.decode("utf-8")
                if op == 0x9:  # ping -> pong (masked)
                    mask = os.urandom(4)
                    payload = bytes(byte ^ mask[index % 4] for index, byte in enumerate(data))
                    self.sock.sendall(bytes([0x8A, 0x80 | len(payload)]) + mask + payload)
                if op == 0x8:
                    raise EOFError("websocket close frame")
        finally:
            self.sock.settimeout(old_timeout)

    def call(self, method: str, params: dict[str, Any] | None = None, timeout: float = 30.0) -> dict[str, Any]:
        self.next_id += 1
        call_id = self.next_id
        self.send_text(json.dumps({"id": call_id, "method": method, "params": params or {}}))
        deadline = time.time() + timeout
        while time.time() < deadline:
            remaining = max(0.05, deadline - time.time())
            try:
                message = json.loads(self.recv_text(timeout=remaining))
            except socket.timeout as exc:
                raise CdpError(f"CDP timeout waiting for {method}") from exc
            if message.get("id") == call_id:
                if "error" in message:
                    raise CdpError(f"CDP {method} failed: {message['error']}")
                return message.get("result", {})
            if "method" in message:
                self.events.append(message)
        raise CdpError(f"CDP timeout waiting for {method}")

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


class ChromeSession:
    def __init__(self, *, url: str = "about:blank", width: int = 1440, height: int = 1000, chrome: str | None = None):
        self.chrome = chrome or find_chrome()
        if not self.chrome:
            raise CdpError("Chrome/Edge binary not found")
        self.profile = tempfile.mkdtemp(prefix="cipherus-m013-cdp-")
        self.port = 9300 + secrets.randbelow(400)
        self.proc = subprocess.Popen(
            [
                self.chrome, "--headless=new", "--disable-gpu", "--no-first-run", "--disable-extensions",
                "--disable-background-networking", "--disable-component-update", "--disable-sync",
                f"--remote-debugging-port={self.port}", f"--user-data-dir={self.profile}", "about:blank",
            ],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        ws_url = None
        for _ in range(80):
            try:
                info = json.loads(urllib.request.urlopen(f"http://127.0.0.1:{self.port}/json/version", timeout=1).read())
                ws_url = info.get("webSocketDebuggerUrl")
                if ws_url:
                    break
            except Exception:  # noqa: BLE001
                time.sleep(0.15)
        if not ws_url:
            self.close()
            raise CdpError("Chrome remote debugging did not start")
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}/json/new?about:blank", method="PUT")
        target = json.loads(urllib.request.urlopen(req, timeout=5).read())
        self.ws = _WebSocket(target["webSocketDebuggerUrl"])
        for domain in ("Runtime.enable", "Page.enable", "Log.enable", "Network.enable"):
            try:
                self.ws.call(domain)
            except CdpError:
                pass
        self.set_viewport(width, height)
        if url and url != "about:blank":
            self.navigate(url)

    def set_viewport(self, width: int, height: int, *, mobile: bool = False, scale: float = 1.0) -> None:
        self.ws.call("Emulation.setDeviceMetricsOverride", {
            "width": int(width), "height": int(height), "deviceScaleFactor": float(scale),
            "mobile": bool(mobile), "screenWidth": int(width), "screenHeight": int(height),
        })

    def navigate(self, url: str, *, wait_ready: bool = True, timeout: float = 10.0) -> None:
        self.ws.call("Page.navigate", {"url": url})
        if wait_ready:
            self.wait_for("document.readyState === 'complete'", timeout=timeout)

    def evaluate(self, expression: str, *, await_promise: bool = True, timeout: float = 20.0) -> Any:
        result = self.ws.call("Runtime.evaluate", {
            "expression": expression, "awaitPromise": await_promise, "returnByValue": True,
            "userGesture": True,
        }, timeout=timeout)
        if "exceptionDetails" in result:
            details = result["exceptionDetails"]
            desc = details.get("exception", {}).get("description") or details.get("text") or "evaluation failed"
            raise CdpError(f"JS evaluation failed: {desc}")
        return result.get("result", {}).get("value")

    def wait_for(self, expression: str, *, timeout: float = 10.0, interval: float = 0.1) -> Any:
        deadline = time.time() + timeout
        last = None
        while time.time() < deadline:
            try:
                last = self.evaluate(expression, await_promise=False, timeout=5)
                if last:
                    return last
            except CdpError:
                pass
            time.sleep(interval)
        raise CdpError(f"Condition not met within {timeout}s: {expression[:160]} (last={last!r})")

    def text(self, selector: str = "#page") -> str:
        return self.evaluate(f"(document.querySelector({json.dumps(selector)})?.innerText || '')")

    def screenshot(self, path: str | Path, *, full_page: bool = False) -> Path:
        params: dict[str, Any] = {"format": "png", "fromSurface": True, "captureBeyondViewport": bool(full_page)}
        if full_page:
            metrics = self.ws.call("Page.getLayoutMetrics")
            size = metrics.get("cssContentSize") or metrics.get("contentSize") or {}
            width = max(320, int(size.get("width", 1440)))
            height = max(320, int(size.get("height", 1000)))
            # Cap very tall pages to keep evidence artifacts small but readable.
            height = min(height, 2400)
            params["clip"] = {"x": 0, "y": 0, "width": width, "height": height, "scale": 1}
        data = self.ws.call("Page.captureScreenshot", params, timeout=30)
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(base64.b64decode(data["data"]))
        return target

    def errors(self) -> list[dict[str, Any]]:
        found: list[dict[str, Any]] = []
        for event in self.ws.events:
            method = event.get("method")
            params = event.get("params") or {}
            if method == "Runtime.exceptionThrown":
                details = params.get("exceptionDetails") or {}
                desc = (details.get("exception") or {}).get("description") or details.get("text")
                found.append({"kind": "exception", "text": str(desc), "url": details.get("url")})
            elif method == "Log.entryAdded":
                entry = params.get("entry") or {}
                if entry.get("level") == "error":
                    found.append({"kind": "log_error", "source": entry.get("source"), "text": entry.get("text", "")[:500]})
            elif method == "Runtime.consoleAPICalled" and params.get("type") == "error":
                args = params.get("args") or []
                found.append({"kind": "console_error", "text": " ".join(str(a.get("value", a.get("description", ""))) for a in args)[:500]})
        return found

    def clear_events(self) -> None:
        self.ws.events.clear()

    def close(self) -> None:
        try:
            if getattr(self, "ws", None):
                self.ws.close()
        finally:
            if getattr(self, "proc", None):
                try:
                    self.proc.terminate()
                    self.proc.wait(timeout=5)
                except Exception:  # noqa: BLE001
                    try:
                        self.proc.kill()
                    except Exception:  # noqa: BLE001
                        pass
