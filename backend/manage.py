"""Account recovery from the server's own shell.

    python -m backend.manage list-users
    python -m backend.manage set-password admin     (asks for the password)
    python -m backend.manage reset-2fa admin
"""

import argparse
import getpass
import sys

from backend.auth import hash_password
from backend.database import (
    add_audit_event, disable_user_totp, get_user_by_username, init_db, list_users, set_user_disabled, update_user_password,
)

MIN_LENGTH = 12


def main() -> int:
    parser = argparse.ArgumentParser(prog="python -m backend.manage", description="UrielScan account recovery")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("list-users")
    for name in ("set-password", "reset-2fa"):
        sub.add_parser(name).add_argument("username")
    args = parser.parse_args()

    init_db()
    if args.command == "list-users":
        for u in list_users():
            flags = [n for n, on in (("2FA", u["totp_enabled"]), ("disabled", u["disabled"]), ("must change password", u["must_change_password"])) if on]
            print(f"{u['username']:<24} {u['role']:<8} {', '.join(flags)}")
        return 0

    user = get_user_by_username(args.username)
    if not user:
        print(f"Unknown user: {args.username}", file=sys.stderr)
        return 1

    if args.command == "set-password":
        # Piped input is accepted for unattended installs; never on the command line, where other users can read it
        if sys.stdin.isatty():
            password = getpass.getpass("New password: ")
            if password != getpass.getpass("Repeat: "):
                print("The passwords do not match.", file=sys.stderr)
                return 1
        else:
            password = sys.stdin.readline().rstrip("\r\n")
        if len(password) < MIN_LENGTH:
            print(f"The password must be at least {MIN_LENGTH} characters long.", file=sys.stderr)
            return 1
        update_user_password(args.username, *hash_password(password))
        if user["disabled"]:
            set_user_disabled(user["id"], False)
        print("Password updated. Every open session of this account has been closed.")
    else:
        disable_user_totp(args.username)
        print("2FA disabled for this account.")
    add_audit_event(f"cli:{args.command}", args.username, "local", status=200)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
