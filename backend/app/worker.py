"""Job worker process: ``python -m app.worker``. Start as many as needed, on any host that shares the
database and the model directory."""
from __future__ import annotations

import logging
import signal
import threading

from app.core.config import get_settings
from app.services import job_handlers  # noqa: F401  (registers the handlers)
from app.services.job_queue import work


def main() -> None:
    logging.basicConfig(level=get_settings().log_level, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    work(stop)


if __name__ == "__main__":
    main()
