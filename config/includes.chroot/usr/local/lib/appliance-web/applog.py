"""
Central logging helper for the appliance Python stack (stdlib only).

Writes level-tagged records to stderr so systemd-journald captures them with
their level embedded in the message text (`journalctl -u appliance-web -g
WARNING` / `journalctl -g "ERROR|WARNING"`). Replaces bare print() diagnostics
and gives silent `except` paths an auditable trail.

Level is configurable at runtime via the `APPLIANCE_LOG_LEVEL` environment
variable (DEBUG/INFO/WARNING/ERROR); default INFO.
"""

import logging
import os
import sys

_CONFIGURED = False
_VALID_LEVELS = {"DEBUG": logging.DEBUG, "INFO": logging.INFO,
                 "WARNING": logging.WARNING, "ERROR": logging.ERROR}


def _configure_once() -> int:
    global _CONFIGURED
    if _CONFIGURED:
        return logging.getLogger("appliance").level
    root = logging.getLogger("appliance")
    root.setLevel(_VALID_LEVELS.get(os.environ.get("APPLIANCE_LOG_LEVEL", "INFO").upper(),
                                    logging.INFO))
    if not root.handlers:
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(logging.Formatter(
            "%(asctime)s %(levelname)s %(name)s: %(message)s",
            datefmt="%Y-%m-%dT%H:%M:%S%z"))
        root.addHandler(handler)
    root.propagate = False
    _CONFIGURED = True
    return root.level


def get_logger(name: str) -> logging.Logger:
    """Return a namespaced child logger (e.g. get_logger('gw_bird') -> 'appliance.gw_bird')."""
    _configure_once()
    base = name.rsplit(".", 1)[-1]
    return logging.getLogger(f"appliance.{base}")
