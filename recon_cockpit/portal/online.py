"""Bootstrap and serve the private single-operator HTTPS portal backend."""

from __future__ import annotations

import argparse
import getpass
import os
from pathlib import Path
import sys

from .auth import Authenticator, AuthenticationError, utc_now
from .online_server import create_online_server, validate_public_host
from .online_store import OnlineStore, OnlineStoreError
from .store import load_fixture_document


DEFAULT_DATABASE = "~/.local/share/recon-cockpit/online-portal.sqlite3"


def _store(path: str) -> OnlineStore:
    return OnlineStore(Path(path).expanduser(), load_fixture_document(), created_at=utc_now())


def _bootstrap(args: argparse.Namespace) -> int:
    store = _store(args.database)
    if store.operator_exists():
        raise OnlineStoreError("the single operator has already been bootstrapped")
    username = input("Username: ")
    password = getpass.getpass("Password: ")
    confirmation = getpass.getpass("Confirm password: ")
    if password != confirmation:
        raise AuthenticationError("passwords do not match")
    Authenticator(store).bootstrap(username, password)
    print(f"Bootstrapped operator {username!r} in {store.path}")
    return 0


def _change_password(args: argparse.Namespace) -> int:
    store = _store(args.database)
    username = input("Username: ")
    current_password = getpass.getpass("Current password: ")
    new_password = getpass.getpass("New password: ")
    confirmation = getpass.getpass("Confirm new password: ")
    if new_password != confirmation:
        raise AuthenticationError("new passwords do not match")
    Authenticator(store).rotate_password(username, current_password, new_password)
    print("Changed operator password and revoked all existing sessions.")
    return 0


def _serve(args: argparse.Namespace) -> int:
    public_host = validate_public_host(args.public_host)
    store = _store(args.database)
    server = create_online_server(args.port, store, public_host)
    host, port = server.server_address
    print(f"Authenticated loopback backend: http://{host}:{port} (not directly accessible)")
    print(f"Authorized portal URL through the configured HTTPS proxy: https://{public_host}/")
    print("Synthetic read data only; remote execution and private case import are unavailable.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subcommands = parser.add_subparsers(dest="command", required=True)
    bootstrap = subcommands.add_parser("bootstrap", help="create the single operator interactively")
    bootstrap.add_argument("--database", default=os.environ.get("RECON_ONLINE_DATABASE", DEFAULT_DATABASE))
    bootstrap.set_defaults(handler=_bootstrap)
    change_password = subcommands.add_parser("change-password", help="rotate the operator password interactively")
    change_password.add_argument(
        "--database", default=os.environ.get("RECON_ONLINE_DATABASE", DEFAULT_DATABASE)
    )
    change_password.set_defaults(handler=_change_password)
    serve = subcommands.add_parser("serve", help="run the loopback-only authenticated backend")
    serve.add_argument("--database", default=os.environ.get("RECON_ONLINE_DATABASE", DEFAULT_DATABASE))
    serve.add_argument("--public-host", required=True, help="exact Host and HTTPS Origin served by the reverse proxy")
    serve.add_argument("--port", type=int, default=8443, help="loopback backend port (default: 8443)")
    serve.set_defaults(handler=_serve)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.handler(args))
    except (AuthenticationError, OnlineStoreError, OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
