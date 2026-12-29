"""A minimal Chrome DevTools Protocol client: launch, navigate, evaluate, dispatch input.

No third-party packages: a websocket handshake and text frames are about sixty lines,
and the alternative was adding a browser dependency to a repository whose guards run on
the standard library. Only what the guards need is here.

    browser = Browser.launch()          # headless chrome, its own profile
    page = browser.new_page()
    page.navigate("file:///.../index.html")
    page.evaluate("document.title")
    page.mouse("mousePressed", x, y)
    browser.close()
"""
from __future__ import annotations

import base64
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import tempfile
import time
import urllib.request


class CDPError(RuntimeError):
    pass


class WebSocket:
    """Just enough RFC 6455 to talk to Chrome: one text frame out, one message in."""

    def __init__(self, url: str, timeout: float = 20.0) -> None:
        match = re.match(r"ws://([^:/]+):(\d+)(/.*)", url)
        if not match:
            raise CDPError("not a websocket url: %s" % url)
        host, port, path = match.group(1), int(match.group(2)), match.group(3)
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)
        key = base64.b64encode(os.urandom(16)).decode()
        handshake = (
            "GET %s HTTP/1.1\r\nHost: %s:%d\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            "Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n" % (path, host, port, key)
        )
        self.sock.sendall(handshake.encode())
        response = b""
        while b"\r\n\r\n" not in response:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise CDPError("websocket handshake closed")
            response += chunk
        if b"101" not in response.split(b"\r\n")[0]:
            raise CDPError("websocket handshake refused: %r" % response.split(b"\r\n")[0])
        self._buffer = response.split(b"\r\n\r\n", 1)[1]

    def _recv_exact(self, count: int) -> bytes:
        while len(self._buffer) < count:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise CDPError("websocket closed")
            self._buffer += chunk
        out, self._buffer = self._buffer[:count], self._buffer[count:]
        return out

    def send(self, text: str) -> None:
        payload = text.encode()
        header = bytearray([0x81])
        length = len(payload)
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header += struct.pack("!H", length)
        else:
            header.append(0x80 | 127)
            header += struct.pack("!Q", length)
        mask = os.urandom(4)
        header += mask
        masked = bytes(byte ^ mask[index % 4] for index, byte in enumerate(payload))
        self.sock.sendall(bytes(header) + masked)

    def recv(self) -> str:
        first, second = self._recv_exact(2)
        opcode = first & 0x0F
        length = second & 0x7F
        if length == 126:
            length = struct.unpack("!H", self._recv_exact(2))[0]
        elif length == 127:
            length = struct.unpack("!Q", self._recv_exact(8))[0]
        if second & 0x80:
            mask = self._recv_exact(4)
            data = bytes(byte ^ mask[index % 4]
                         for index, byte in enumerate(self._recv_exact(length)))
        else:
            data = self._recv_exact(length)
        if opcode == 0x8:
            raise CDPError("websocket closed by the browser")
        if opcode == 0x9:  # ping
            self.send(data.decode())
            return self.recv()
        return data.decode()

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


class Page:
    def __init__(self, websocket: WebSocket) -> None:
        self.ws = websocket
        self._id = 0
        self._events = []

    def call(self, method: str, **params):
        self._id += 1
        message = {"id": self._id, "method": method, "params": params}
        self.ws.send(json.dumps(message))
        while True:
            reply = json.loads(self.ws.recv())
            if reply.get("id") == self._id:
                if "error" in reply:
                    raise CDPError("%s: %s" % (method, reply["error"].get("message")))
                return reply.get("result", {})
            self._events.append(reply)

    def evaluate(self, expression: str):
        result = self.call("Runtime.evaluate", expression=expression, returnByValue=True,
                           awaitPromise=True)
        if result.get("exceptionDetails"):
            raise CDPError("page error: %s" % result["exceptionDetails"].get("text"))
        return result.get("result", {}).get("value")

    def navigate(self, url: str, timeout: float = 20.0) -> None:
        self.call("Page.enable")
        self.call("Page.navigate", url=url)
        deadline = time.time() + timeout
        while time.time() < deadline:
            reply = json.loads(self.ws.recv())
            if reply.get("method") == "Page.loadEventFired":
                return
            self._events.append(reply)
        raise CDPError("page did not finish loading: %s" % url)

    def mouse(self, kind: str, x: float, y: float, button: str = "left") -> None:
        self.call("Input.dispatchMouseEvent", type=kind, x=x, y=y, button=button,
                  clickCount=1 if kind in ("mousePressed", "mouseReleased") else 0,
                  buttons=1 if kind == "mousePressed" else 0)

    def key(self, key: str, code: str, virtual_key: int) -> None:
        for kind in ("rawKeyDown", "keyUp"):
            self.call("Input.dispatchKeyEvent", type=kind, key=key, code=code,
                      windowsVirtualKeyCode=virtual_key, nativeVirtualKeyCode=virtual_key)


class Browser:
    def __init__(self, process: subprocess.Popen, profile: str) -> None:
        self.process = process
        self.profile = profile

    @classmethod
    def launch(cls, timeout: float = 30.0) -> "Browser":
        chrome = None
        for name in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser"):
            found = shutil.which(name)
            if found:
                chrome = found
                break
        if chrome is None:
            raise CDPError("no chrome found")
        profile = tempfile.mkdtemp(prefix="loghawk-cdp-")
        process = subprocess.Popen(
            [chrome, "--headless=new", "--remote-debugging-port=0",
             "--user-data-dir=%s" % profile, "--no-first-run", "--no-default-browser-check",
             "--disable-gpu", "--disable-dev-shm-usage", "--no-sandbox",
             "--hide-scrollbars", "--window-size=1440,900", "about:blank"],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        deadline = time.time() + timeout
        ws_url = None
        while time.time() < deadline:
            line = process.stdout.readline()
            if not line:
                if process.poll() is not None:
                    raise CDPError("chrome exited before it was listening")
                continue
            match = re.search(r"DevTools listening on (ws://\S+)", line)
            if match:
                ws_url = match.group(1)
                break
        if ws_url is None:
            raise CDPError("chrome never printed its DevTools address")
        port = re.match(r"ws://[^:/]+:(\d+)/", ws_url).group(1)
        for _ in range(50):
            try:
                with urllib.request.urlopen("http://127.0.0.1:%s/json/version" % port,
                                            timeout=2) as response:
                    json.loads(response.read())
                break
            except OSError:
                time.sleep(0.1)
        browser = cls(process, profile)
        browser._ws_url = ws_url
        return browser

    def new_page(self, url: str = "about:blank") -> Page:
        request = urllib.request.Request("http://%s/json/new?%s" % (
            self._ws_url.split("//")[1].split("/")[0], url), method="PUT")
        with urllib.request.urlopen(request, timeout=10) as response:
            target = json.loads(response.read())
        return Page(WebSocket(target["webSocketDebuggerUrl"]))

    def close(self) -> None:
        try:
            self.process.terminate()
            self.process.wait(timeout=10)
        except (OSError, subprocess.TimeoutExpired):
            try:
                self.process.kill()
            except OSError:
                pass
        shutil.rmtree(self.profile, ignore_errors=True)
