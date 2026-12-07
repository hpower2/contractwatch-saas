#!/usr/bin/env python3
"""ContractWatch CLI entrypoint — run with `python3 -u run.py`."""

from __future__ import annotations

import signal
import sys

from contractwatch import __version__, logger
from contractwatch.config import Config
from contractwatch.server import create_server


def main() -> None:
    config = Config.from_env()
    logger.info(
        "boot",
        f"Starting ContractWatch v{__version__} on http://{config.host}:{config.port} (db={config.db_path})",
    )
    server, app = create_server(config)
    app.start_background()

    def _handle_sig(signum: int, _frame: object) -> None:
        logger.info("boot", f"Received signal {signum}; shutting down gracefully...")
        app.shutdown()
        sys.exit(0)

    signal.signal(signal.SIGINT, _handle_sig)
    signal.signal(signal.SIGTERM, _handle_sig)

    try:
        logger.info("boot", f"SaaS Console:       http://{config.host}:{config.port}/")
        logger.info("boot", f"Public Status Page: http://{config.host}:{config.port}/status-page")
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        app.shutdown()


if __name__ == "__main__":
    main()
