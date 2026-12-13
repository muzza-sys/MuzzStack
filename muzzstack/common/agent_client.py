"""Client for the root agent's Unix socket."""

from __future__ import annotations

import json
import os
import socket
from typing import Any

SOCKET_PATH = os.environ.get("MUZZSTACK_SOCKET", "/run/muzzstack/agent.sock")


class AgentError(RuntimeError):
    def __init__(self, code: str, message: str, detail: str = ""):
        super().__init__(message)
        self.code = code
        self.message = message
        self.detail = detail


def call(op: str, timeout: float = 120, **args: Any) -> Any:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        try:
            s.connect(SOCKET_PATH)
        except OSError as e:
            raise AgentError("unavailable", "The MuzzStack agent is not running.", str(e)) from None
        s.sendall(json.dumps({"op": op, "args": args}).encode() + b"\n")
        buf = b""
        while not buf.endswith(b"\n"):
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
    resp = json.loads(buf or b"{}")
    if not resp.get("ok"):
        raise AgentError(resp.get("code", "error"), resp.get("error", "Agent error."), resp.get("detail", ""))
    return resp.get("result")
