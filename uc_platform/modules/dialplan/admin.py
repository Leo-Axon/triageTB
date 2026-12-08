"""Manage Dialplan Manager local users (Python port of dialplan_admin.ps1).

    python -m uc_platform.modules.dialplan.admin add-user --username alice --role operator
    python -m uc_platform.modules.dialplan.admin reset-password --username alice
    python -m uc_platform.modules.dialplan.admin list-users

Passwords are always prompted for, never taken from the command line.
"""
from __future__ import annotations

import argparse
import getpass
import hmac
import os
import sys
from pathlib import Path

from . import auth
from .__main__ import DATA

COMMANDS = ("add-user", "reset-password", "enable-user", "disable-user", "remove-user", "list-users")


def read_password(label="Password", minimum=auth.MIN_PASSWORD) -> str:
    first = getpass.getpass(f"{label} (minimum {minimum} characters): ")
    second = getpass.getpass(f"Confirm {label}: ")
    if len(first.encode()) < minimum:
        raise auth.AuthError(f"{label} must contain at least {minimum} characters.")
    if not hmac.compare_digest(first.encode(), second.encode()):
        raise auth.AuthError("Passwords do not match.")
    return first


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="python -m uc_platform.modules.dialplan.admin", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("command", choices=COMMANDS)
    p.add_argument("--username", default="")
    p.add_argument("--role", choices=auth.ROLES, default="operator")
    p.add_argument("--force", action="store_true", help="remove-user without typing REMOVE")
    p.add_argument("--users-file", default=os.environ.get("UC_DIALPLAN_USERS", str(DATA / "dialplan_users.json")))
    a = p.parse_args(argv)
    path = Path(a.users_file)
    try:
        if a.command != "list-users" and not a.username:
            raise auth.AuthError(f"--username is required for '{a.command}'.")
        if a.command == "add-user":
            if auth.find_user(path, a.username, enabled_only=False):
                raise auth.AuthError(f"Local user '{a.username}' already exists. Use reset-password instead.")
            auth.set_user(path, a.username, read_password(), a.role)
            print(f"Added local user '{a.username}' with role '{a.role}'.")
        elif a.command == "reset-password":
            existing = auth.find_user(path, a.username, enabled_only=False)
            if not existing:
                raise auth.AuthError(f"Local user '{a.username}' does not exist.")
            auth.set_user(path, existing["username"], read_password(), existing["role"])
            print(f"Password reset for '{a.username}'.")
        elif a.command in ("enable-user", "disable-user"):
            auth.set_enabled(path, a.username, a.command == "enable-user")
            print(f"{'Enabled' if a.command == 'enable-user' else 'Disabled'} local user '{a.username}'.")
        elif a.command == "remove-user":
            if not a.force and input(f"Type REMOVE to delete local user '{a.username}': ") != "REMOVE":
                raise auth.AuthError("User removal cancelled.")
            auth.remove_user(path, a.username)
            print(f"Removed local user '{a.username}'.")
        else:
            users = sorted(auth.load_users(path), key=lambda u: str(u.get("username")).lower())
            if not users:
                print("No local users configured.")
            for u in users:
                print(f"{u.get('username'):<24} {u.get('role'):<9} enabled={u.get('enabled')!s:<5} "
                      f"created={u.get('createdAt')} updated={u.get('updatedAt')}")
    except auth.AuthError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
