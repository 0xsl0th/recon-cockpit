"""Run the synthetic portal on loopback for local development."""

from __future__ import annotations

import argparse

from .server import create_server


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8000, help="loopback TCP port (default: 8000)")
    args = parser.parse_args(argv)
    try:
        server = create_server(args.port)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    host, port = server.server_address
    print(f"Read-only synthetic portal: http://{host}:{port}/")
    print("Development only: no authentication or TLS; remote execution is unavailable.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
