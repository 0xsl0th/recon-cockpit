"""Bootstrap and serve the private single-operator HTTPS portal backend."""

from __future__ import annotations

import argparse
from functools import partial
import getpass
import os
from pathlib import Path
import sys
import time

from .auth import Authenticator, AuthenticationError, utc_now
from ..secure_agent.execution import ExecutionControl
from .online_action_runtime import NativeActionSessionFactory, create_isolated_native_executors
from .online_server import create_online_server, validate_public_host
from .online_store import OnlineStore, OnlineStoreError
from .store import load_fixture_document


DEFAULT_DATABASE = "~/.local/share/recon-cockpit/online-portal.sqlite3"


def _native_action_control(timeout, bound):
    del bound
    return ExecutionControl(time.monotonic() + timeout)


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
    action_executors = None
    if args.enable_native_actions:
        if not args.native_store or not args.native_audit or not args.native_review_mode:
            raise ValueError(
                "native actions require --native-store, --native-audit, and --native-review-mode"
            )
        timeout = args.native_action_timeout
        session_factory = NativeActionSessionFactory(
            store_directory=Path(args.native_store).expanduser(),
            audit_path=Path(args.native_audit).expanduser(),
            review_mode=args.native_review_mode,
            control_factory=partial(_native_action_control, timeout),
        )
        action_executors = create_isolated_native_executors(
            session_factory, timeout_seconds=timeout
        )
    server = create_online_server(
        args.port, store, public_host, action_executors=action_executors,
        native_actions=args.enable_native_actions,
    )
    host, port = server.server_address
    print(f"Authenticated loopback backend: http://{host}:{port} (not directly accessible)")
    print(f"Authorized portal URL through the configured HTTPS proxy: https://{public_host}/")
    if action_executors is None:
        print("Synthetic read data only; remote execution and private case import are unavailable.")
    else:
        print("Typed native actions enabled; fresh online approval and native review are required.")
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
    serve.add_argument("--enable-native-actions", action="store_true", help="opt in to bounded typed native actions")
    serve.add_argument("--native-store", help="pre-provisioned native engagement store")
    serve.add_argument("--native-audit", help="native engagement audit log path")
    serve.add_argument("--native-review-mode", choices=("terminal", "graphical_v1"))
    serve.add_argument("--native-action-timeout", type=float, default=10.0)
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
