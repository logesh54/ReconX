"""ReconX backend server entrypoint (`python -m reconx.server`)."""

from __future__ import annotations

import argparse
import sys

import uvicorn

from .config import AppConfig, is_loopback_host, load_config
from .logging_setup import setup_logging


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="reconx-server", description="ReconX backend server")
    parser.add_argument("--host", default=None, help="bind host (default: config, 127.0.0.1)")
    parser.add_argument("--port", type=int, default=None, help="bind port (default: config, 8000)")
    parser.add_argument("--log-level", default=None, help="DEBUG|INFO|WARNING|ERROR")
    args = parser.parse_args(argv)

    cfg = load_config()
    host = args.host or cfg.host
    port = args.port or cfg.port
    if not is_loopback_host(host):
        print(
            f"Error: ReconX is loopback-only (requested host {host!r}). The dashboard has no "
            "authentication; update [server].host in config.toml to 127.0.0.1 or localhost.",
            file=sys.stderr,
        )
        return 2
    setup_logging((args.log_level or cfg.log_level).upper())

    from .api.app import create_app  # imported late so logging is configured first

    app = create_app(config=AppConfig(host=host, port=port, open_browser=cfg.open_browser,
                                      log_level=cfg.log_level))
    uvicorn.run(app, host=host, port=port, log_config=None, access_log=True, lifespan="on")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
