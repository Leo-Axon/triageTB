"""Start the Dialplan Manager next to the platform, in a background thread.

The manager keeps its own port (default localhost:8091) and its own session
cookie, exactly as when it runs alone; the platform only shows it in a frame.
"""
from __future__ import annotations

import socket
import threading
from pathlib import Path

from .__main__ import parse, settings_from
from .manager import create_app


def loopback_sockets(port: int) -> list[socket.socket]:
    """Listen on 127.0.0.1 and ::1, as HttpListener does for http://localhost:<port>/. Binding only IPv4
    makes every request to "localhost" wait for the refused IPv6 attempt first (about 2 s on Windows)."""
    socks = []
    for family, addr in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
        try:
            s = socket.socket(family, socket.SOCK_STREAM)
            if family == socket.AF_INET6:
                s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            s.bind((addr, port))
            s.listen(128)
            socks.append(s)
        except OSError:
            if family == socket.AF_INET:
                raise
    return socks


def port_free(port: int) -> bool:
    with socket.socket() as s:
        try:
            s.bind(("127.0.0.1", port))
            return True
        except OSError:
            return False


def start(port: int, frame_origin: str) -> tuple[bool, str]:
    """Returns (started, message). Never raises: the platform keeps running either way."""
    if not port_free(port):
        return False, f"Port {port} is in use; using the Dialplan Manager that is already running there."
    try:
        args = parse(["--port", str(port), "--allow-frame-from", frame_origin, "--no-browser"])
        settings = settings_from(args)
    except (ValueError, SystemExit) as e:
        return False, f"Dialplan Manager not started: {e}"
    import uvicorn

    server = uvicorn.Server(uvicorn.Config(create_app(settings), host="127.0.0.1", port=port,
                                           log_level="warning", access_log=False))
    socks = loopback_sockets(port)
    threading.Thread(target=server.run, kwargs={"sockets": socks}, name="dialplan-manager", daemon=True).start()
    users = Path(args.users_file)
    note = "" if users.is_file() else (" No local users yet: python -m uc_platform.modules.dialplan.admin add-user "
                                       "--username <name> --role admin")
    return True, f"Dialplan Manager started at {settings.public_origin}/.{note}"
