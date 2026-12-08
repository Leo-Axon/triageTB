"""Local mock of the AudioCodes REST/CLI endpoints the Dialplan Manager uses. Test use only.

Python port of the PowerShell tests/mock_sbc.ps1, with the same starting
configuration, the same account rules (accounts starting with "limited" get
403 on /api/v1/files/*) and the same log line format.
"""
from __future__ import annotations

import base64
import json
import re
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


def initial_state() -> dict:
    return {
        "plans": [{"index": 1, "name": "dp/inbound", "rules": []},
                  {"index": 2, "name": "dp/outbound", "rules": []},
                  {"index": 3, "name": "other-plan", "rules": []}],
        "sets": [{"index": 1, "name": "set-east", "tags": "env=prod2-east_then_west"},
                 {"index": 2, "name": "set-west", "tags": "env=prod2-west_then_east"}],
        "ipGroups": [{"index": 1, "name": "dest-a", "tags": "matchEntity=destA"},
                     {"index": 2, "name": "dest-b", "tags": "matchEntity=destB"}],
        "writes": 0,
    }


class MockSbc:
    def __init__(self, accounts: dict[str, str], name: str = "mock", log_file: Path | None = None):
        self.accounts, self.name, self.log_file = accounts, name, log_file
        self.state = initial_state()
        self.lock = threading.Lock()
        self.fail_next_cli = ""  # test hook: output for the next CLI upload
        mock = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, status, body, ctype="application/json"):
                data = body.encode()
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _handle(self):
                with mock.lock:
                    mock.handle(self)

            do_GET = do_PUT = do_POST = _handle

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.host = f"127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def start(self) -> "MockSbc":
        self.thread.start()
        return self

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def log(self, line: str) -> None:
        if self.log_file:
            with open(self.log_file, "a", encoding="utf-8") as f:
                f.write(f"{datetime.now(timezone.utc).isoformat()} [{self.name}] {line}\n")

    def config_text(self) -> str:
        out = []
        for p in self.state["plans"]:
            out += [f"sbc dial-plan {p['index']}", f'  name "{p["name"]}"']
            for r in p["rules"]:
                out += [f"  dial-plan-rule {r['index']}", f'    name "{r["name"]}"', f'    prefix "{r["prefix"]}"',
                        f'    tag "{r["tag"]}"', "  exit"]
            out.append("exit")
        for s in self.state["sets"]:
            out += [f"sbc routing ip-group-set {s['index']}", f'  name "{s["name"]}"', f'  tags "{s["tags"]}"', "exit"]
        for g in self.state["ipGroups"]:
            out += [f"ip-group {g['index']}", f'  name "{g["name"]}"', f'  tags "{g["tags"]}"', "exit"]
        return "\r\n".join(out) + "\r\n"

    @staticmethod
    def _quoted(text: str) -> str:
        v = text.strip()
        return v[1:-1] if len(v) >= 2 and v[0] == '"' and v[-1] == '"' else v

    def run_cli(self, script: str) -> str:
        out, plan, rule = [], None, None
        for raw in re.split(r"\r?\n", script):
            line = raw.strip()
            if not line or line in ("configure voip", "activate"):
                continue
            if line == "do write":
                self.state["writes"] += 1
                continue
            if m := re.fullmatch(r"sbc\s+dial-plan\s+(\d+)", line):
                plan = next((p for p in self.state["plans"] if p["index"] == int(m[1])), None)
                if not plan:
                    out.append(f"invalid command: plan {m[1]} not found")
                continue
            if plan and re.fullmatch(r"dial-plan-rule\s+new", line):
                nxt = max([r["index"] for r in plan["rules"]] + [0]) + 1
                rule = {"index": nxt, "name": "", "prefix": "", "tag": ""}
                plan["rules"].append(rule)
                continue
            if plan and (m := re.fullmatch(r"dial-plan-rule\s+(\d+)", line)):
                rule = next((r for r in plan["rules"] if r["index"] == int(m[1])), None)
                if not rule:
                    out.append(f"invalid command: rule {m[1]} not found")
                continue
            if plan and (m := re.fullmatch(r'no\s+dial-plan-rule\s+"?(\d+)"?', line)):
                victim = next((r for r in plan["rules"] if r["index"] == int(m[1])), None)
                if victim:
                    plan["rules"].remove(victim)
                else:
                    out.append(f"not found: rule {m[1]}")
                continue
            if rule and (m := re.fullmatch(r"(name|prefix|tag)\s+(.+)", line)):
                rule[m[1]] = self._quoted(m[2])
                continue
            if line == "exit":
                if rule:
                    rule = None
                elif plan:
                    plan = None
                continue
            out.append(f"invalid command: {line}")
        return "\n".join(out)

    def handle(self, h: BaseHTTPRequestHandler) -> None:
        path, method = h.path.split("?")[0], h.command
        if path == "/__state":
            return h._send(200, json.dumps(self.state))
        m = re.fullmatch(r"Basic\s+(.+)", h.headers.get("Authorization", ""))
        if not m:
            self.log(f"{method} {path} user=- status=401")
            return h._send(401, '{"error":"auth required"}')
        user, _, password = base64.b64decode(m[1]).decode().partition(":")
        if self.accounts.get(user) != password:
            self.log(f"{method} {path} user={user} status=401")
            return h._send(401, '{"error":"bad credentials"}')
        if path == "/api/v1/status" and method == "GET":
            self.log(f"GET {path} user={user} status=200")
            return h._send(200, '{"productType":"Mock SBC","versionID":"7.40A.000.000",'
                                '"operationalState":"UNLOCKED","highAvailability":"Active"}')
        if user.startswith("limited") and path.startswith("/api/v1/files/"):
            self.log(f"{method} {path} user={user} status=403")
            return h._send(403, '{"error":"insufficient privilege"}')
        if path == "/api/v1/files/cliScript" and method == "GET":
            self.log(f"GET {path} user={user} status=200")
            return h._send(200, self.config_text(), "text/plain")
        if path == "/api/v1/files/cliScript/incremental" and method == "PUT":
            raw = h.rfile.read(int(h.headers.get("Content-Length") or 0)).decode()
            boundary = re.sub(r"^.*boundary=", "", h.headers.get("Content-Type", "")).strip('"')
            script = ""
            for part in raw.split(f"--{boundary}"):
                if "filename=" in part and (at := part.find("\r\n\r\n")) >= 0:
                    script = part[at + 4:].rstrip("\r\n")
            output = self.run_cli(script)
            if self.fail_next_cli:
                output, self.fail_next_cli = self.fail_next_cli, ""
            self.log(f"PUT {path} user={user} status=200 output=[{output}]")
            return h._send(200, json.dumps({"description": "Mock script executed", "output": output}))
        self.log(f"{method} {path} user={user} status=404")
        h._send(404, '{"error":"not found"}')

    def rules(self, plan_index: int = 1) -> list[dict]:
        return next(p for p in self.state["plans"] if p["index"] == plan_index)["rules"]
