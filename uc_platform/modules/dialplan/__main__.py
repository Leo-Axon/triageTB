"""Run the Dialplan Manager.

    python -m uc_platform.modules.dialplan                       # http://localhost:8091
    python -m uc_platform.modules.dialplan --allow-frame-from http://localhost:8100
    python -m uc_platform.modules.dialplan --public-origin https://<manager-host>

Options mirror dialplan_manager.ps1 (-Port, -UseHttps, -ValidateCertificate,
-UsersFile, -AuditFile, -ListenPrefix, -PublicOrigin, -AllowFrameFrom,
-NoListen, -NoBrowser). The device catalog comes from --devices (default
config/dialplan_devices.json, see config/dialplan_devices.example.json).
"""
from __future__ import annotations

import argparse
import logging
import os
import sys
import webbrowser
from pathlib import Path

from . import auth
from .manager import Settings, create_app, load_devices

ROOT = Path(__file__).resolve().parents[3]
DATA = ROOT / "data" / "dialplan"


def _bool(v: str) -> bool:
    if v.strip().lower().lstrip("$") in ("1", "true", "yes", "on"):
        return True
    if v.strip().lower().lstrip("$") in ("0", "false", "no", "off"):
        return False
    raise argparse.ArgumentTypeError("expected true or false")


def parse(argv=None) -> argparse.Namespace:
    p = argparse.ArgumentParser(prog="python -m uc_platform.modules.dialplan", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--port", type=int, default=8091)
    p.add_argument("--use-https", type=_bool, default=_bool(os.environ.get("UC_DIALPLAN_USE_HTTPS", "true")),
                   help="talk to the SBCs over HTTPS (default true; false only for a local mock SBC)")
    p.add_argument("--validate-certificate", type=_bool, default=False)
    p.add_argument("--users-file", default=os.environ.get("UC_DIALPLAN_USERS", str(DATA / "dialplan_users.json")))
    p.add_argument("--audit-file", default=os.environ.get("UC_DIALPLAN_AUDIT", str(DATA / "dialplan_audit.jsonl")))
    p.add_argument("--devices", default=os.environ.get("UC_DIALPLAN_DEVICES", str(ROOT / "config" / "dialplan_devices.json")))
    p.add_argument("--listen-prefix", default="")
    p.add_argument("--public-origin", default="")
    p.add_argument("--allow-frame-from", default="")
    p.add_argument("--tls-cert", default="", help="certificate file when --listen-prefix is https://")
    p.add_argument("--tls-key", default="")
    p.add_argument("--no-listen", action="store_true", help="validate the settings and exit")
    p.add_argument("--no-browser", action="store_true")
    a = p.parse_args(argv)
    if not 1 <= a.port <= 65535:
        p.error("--port must be 1-65535")
    return a


def settings_from(a: argparse.Namespace) -> Settings:
    devices_path = Path(a.devices)
    if not devices_path.is_file():
        raise ValueError(f"Device catalog not found: {devices_path}. Copy config/dialplan_devices.example.json "
                         "and list your SBCs.")
    devices, pairs = load_devices(devices_path)
    return Settings(port=a.port, use_https=a.use_https, validate_certificate=a.validate_certificate,
                    users_path=Path(a.users_file), audit_path=Path(a.audit_file), listen_prefix=a.listen_prefix,
                    public_origin=a.public_origin, allow_frame_from=a.allow_frame_from, devices=devices,
                    pairs=pairs).validate()


def main(argv=None) -> int:
    a = parse(argv)
    try:
        s = settings_from(a)
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    if a.no_listen:
        return 0
    https = s.listen_scheme == "https"
    if https and not (a.tls_cert and a.tls_key):
        print("error: an https:// --listen-prefix needs --tls-cert and --tls-key.", file=sys.stderr)
        return 1
    host = {"localhost": "127.0.0.1", "+": "0.0.0.0", "*": "0.0.0.0", "[::1]": "::1"}.get(s.listen_host, s.listen_host)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    print("\n  AUDIOCODES DIALPLAN MANAGER (Python)")
    if not auth.load_users(s.users_path):
        print("  Setup  : python -m uc_platform.modules.dialplan.admin add-user --username <name> --role admin")
    print("  Device : select in the browser and sign in with your own SBC account")
    print(f"  URL    : {s.public_origin}/")
    if s.listen_prefix != f"{s.public_origin}/":
        print(f"  Listen : {s.listen_prefix}")
    print("  Stop   : Ctrl+C\n")
    if not a.no_browser:
        webbrowser.open(f"{s.public_origin}/")
    import uvicorn
    config = uvicorn.Config(create_app(s), host=host, port=s.listen_port, log_level="warning", access_log=False,
                            ssl_certfile=a.tls_cert or None, ssl_keyfile=a.tls_key or None)
    sockets = None
    if s.listen_host == "localhost":
        from .embedded import loopback_sockets
        sockets = loopback_sockets(s.listen_port)
    uvicorn.Server(config).run(sockets=sockets)
    return 0


if __name__ == "__main__":
    sys.exit(main())
