"""
Encrypted file storage server - entry point.

Run:  py -3.12 server.py

1. Reads the port from port.info (default 1369 if missing/invalid).
2. Opens defensive.db and loads the clients and files saved by previous
   runs (created on first run).
3. Waits for client connections in an endless loop.
4. Serves every connection in its own thread, according to the protocol
   (see session.py). Received files are stored under received_files/.
"""

import logging
import socket
import threading
from pathlib import Path

import config
from clients import ClientRegistry
from database import Database, DatabaseError
from network import close_gracefully
from session import ClientSession

LISTEN_BACKLOG = 16
# accept() wakes up periodically so Ctrl+C works on Windows
ACCEPT_POLL_SECONDS = 1.0
# A client that sends nothing for this long is disconnected
CLIENT_TIMEOUT_SECONDS = 60.0
# Upper bound on simultaneous connections (protects against floods)
MAX_CONCURRENT_CLIENTS = 64
FILES_DIR = config.SERVER_DIR / "received_files"
DB_PATH = config.SERVER_DIR / "defensive.db"

LOG_FORMAT = "%(asctime)s %(levelname)-7s %(message)s"
LOG_DATE_FORMAT = "%H:%M:%S"

logger = logging.getLogger(__name__)


class Server:
    def __init__(self, port: int, host: str = "",
                 files_dir: Path = FILES_DIR,
                 database: Database | None = None) -> None:
        """Without a database, all data lives in memory only."""
        self._address = (host, port)
        self._files_dir = files_dir
        self._registry = ClientRegistry(database)
        self._sock: socket.socket | None = None
        self._slots = threading.BoundedSemaphore(MAX_CONCURRENT_CLIENTS)
        self.port = port

    @property
    def registry(self) -> ClientRegistry:
        return self._registry

    def start(self) -> None:
        """Bind and listen. With port 0 the OS picks a free port."""
        self._files_dir.mkdir(parents=True, exist_ok=True)
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.bind(self._address)
        self._sock.listen(LISTEN_BACKLOG)
        self._sock.settimeout(ACCEPT_POLL_SECONDS)
        self.port = self._sock.getsockname()[1]
        logger.info("server listening on port %d, storing files in %s",
                    self.port, self._files_dir)

    def serve_forever(self) -> None:
        """Accept connections until stop() is called; each client is
        served by its own thread."""
        while True:
            try:
                client_sock, address = self._sock.accept()
            except TimeoutError:
                continue  # no new client - poll again
            except OSError:
                break  # listening socket was closed by stop()

            if not self._slots.acquire(blocking=False):
                logger.warning("too many clients - rejecting %s:%d",
                               *address)
                close_gracefully(client_sock)
                continue
            client_sock.settimeout(CLIENT_TIMEOUT_SECONDS)
            session = ClientSession(client_sock, address, self._registry,
                                    self._files_dir)
            threading.Thread(target=self._run_session, args=(session,),
                             daemon=True).start()

    def _run_session(self, session: ClientSession) -> None:
        try:
            session.run()
        finally:
            self._slots.release()

    def stop(self) -> None:
        if self._sock is not None:
            self._sock.close()


def main() -> None:
    logging.basicConfig(level=logging.INFO, format=LOG_FORMAT,
                        datefmt=LOG_DATE_FORMAT)
    port = config.read_port()
    # Load clients registered in previous runs (bonus question 3)
    try:
        database = Database(DB_PATH)
        server = Server(port, database=database)
    except DatabaseError as err:
        logger.error("%s - fix or delete %s and restart", err, DB_PATH.name)
        return
    try:
        server.start()
    except OSError as err:
        logger.error("cannot listen on port %d: %s", server.port, err)
        database.close()
        return
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        logger.info("server stopped (Ctrl+C)")
    finally:
        server.stop()
        database.close()


if __name__ == "__main__":
    main()
