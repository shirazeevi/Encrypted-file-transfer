"""
Server configuration: reads the listening port from port.info.

If the file is missing or invalid, a warning is logged and the default port
1369 is used - the server must never crash because of this file.
"""

import logging
from pathlib import Path

DEFAULT_PORT = 1369
MIN_PORT = 1
MAX_PORT = 65535
SERVER_DIR = Path(__file__).resolve().parent
PORT_FILE = SERVER_DIR / "port.info"

logger = logging.getLogger(__name__)


def read_port(path: Path = PORT_FILE) -> int:
    """Return the port from the given file, or DEFAULT_PORT on any problem."""
    try:
        text = path.read_text(encoding="ascii").strip()
    except FileNotFoundError:
        logger.warning("%s not found - using default port %d",
                       path.name, DEFAULT_PORT)
        return DEFAULT_PORT
    except (OSError, UnicodeDecodeError) as err:
        logger.warning("cannot read %s (%s) - using default port %d",
                       path.name, err, DEFAULT_PORT)
        return DEFAULT_PORT

    if not text.isdigit() or not MIN_PORT <= int(text) <= MAX_PORT:
        logger.warning("invalid port %r in %s - using default port %d",
                       text, path.name, DEFAULT_PORT)
        return DEFAULT_PORT
    return int(text)
