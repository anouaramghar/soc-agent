"""Create analyst or read-only accounts for the web app.

    python -m backend.users add alice            # analyst, can approve and reject
    python -m backend.users add jury --viewer    # read-only, for the defense
    python -m backend.users list

The password is asked on the terminal, never taken from the command line.
"""

import argparse
import getpass
import os
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

from backend import auth

ROOT = Path(__file__).resolve().parents[1]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m backend.users", description=__doc__)
    default_db = Path(os.environ.get("SOC_DB_PATH") or ROOT / "soc.db")
    parser.add_argument("--db", type=Path, default=default_db)
    commands = parser.add_subparsers(dest="command", required=True)
    add = commands.add_parser("add", help="create an account")
    add.add_argument("username")
    add.add_argument("--viewer", action="store_true", help="read-only account")
    commands.add_parser("list", help="list accounts")
    args = parser.parse_args(argv)

    if args.command == "list":
        with closing(auth.connect(args.db)) as conn:
            rows = conn.execute("SELECT username, role, created_at FROM users ORDER BY username")
            for row in rows:
                print(f"{row['username']}\t{row['role']}\t{row['created_at']}")
        return 0

    password = getpass.getpass("Mot de passe (12 caractères minimum) : ")
    if password != getpass.getpass("Confirmer : "):
        print("Les mots de passe diffèrent.", file=sys.stderr)
        return 1
    try:
        auth.add_user(args.db, args.username, password, "viewer" if args.viewer else "analyst")
    except (ValueError, sqlite3.IntegrityError) as error:
        print(f"Refusé : {error}", file=sys.stderr)
        return 1
    print(f"Compte {args.username} créé.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
