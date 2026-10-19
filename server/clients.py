"""
Registry of the clients and files known to the server.

Data is kept in memory (RAM) and, if a Database is given, also written to
SQLite so it survives a restart. Every change is written to the database
FIRST and applied in memory only if that succeeded, so the two never
disagree. All access goes through a lock, so the registry is safe to share
between the threads that serve different clients.
"""

import logging
import threading
import uuid
from dataclasses import replace
from datetime import datetime

from database import Database, DatabaseError
from records import ClientRecord, FileRecord

logger = logging.getLogger(__name__)


class ClientRegistry:
    def __init__(self, database: Database | None = None) -> None:
        self._lock = threading.Lock()
        self._db = database
        self._by_id: dict[bytes, ClientRecord] = {}
        self._by_name: dict[str, ClientRecord] = {}
        self._files: dict[tuple[bytes, str], FileRecord] = {}
        if database is not None:
            self._load(database)

    def _load(self, database: Database) -> None:
        for record in database.load_clients():
            self._by_id[record.client_id] = record
            self._by_name[record.name] = record
        for file_record in database.load_files():
            if file_record.client_id in self._by_id:
                key = (file_record.client_id, file_record.file_name)
                self._files[key] = file_record
        logger.info("loaded %d client(s) and %d file(s) from the database",
                    len(self._by_id), len(self._files))

    # ---- clients ----------------------------------------------------------

    def register(self, name: str) -> ClientRecord | None:
        """Create a new client. Returns None if the name is already taken."""
        with self._lock:
            if name in self._by_name:
                return None
            client_id = uuid.uuid4().bytes
            while client_id in self._by_id:  # practically never happens
                client_id = uuid.uuid4().bytes
            record = ClientRecord(client_id=client_id, name=name)
            if self._db is not None:
                self._db.add_client(record)
            self._by_id[client_id] = record
            self._by_name[name] = record
            return replace(record)

    def get(self, client_id: bytes) -> ClientRecord | None:
        """Returns a copy, so callers cannot change the registry by
        accident (and threads never see a half-updated record)."""
        with self._lock:
            record = self._by_id.get(client_id)
            return replace(record) if record is not None else None

    def set_keys(self, client_id: bytes, public_key: bytes | None,
                 aes_key: bytes) -> None:
        """Store a new AES key (and the public key, if given)."""
        with self._lock:
            record = self._by_id[client_id]
            new_public_key = public_key or record.public_key
            if self._db is not None:
                self._db.update_keys(client_id, new_public_key, aes_key)
            record.public_key = new_public_key
            record.aes_key = aes_key

    def touch(self, client_id: bytes) -> None:
        """Update the time of the last request received from the client.
        Not critical: a database failure here is logged, not raised."""
        with self._lock:
            record = self._by_id.get(client_id)
            if record is None:
                return
            now = datetime.now()
            if self._db is not None:
                try:
                    self._db.update_last_seen(client_id, now)
                except DatabaseError as err:
                    logger.warning("cannot update LastSeen: %s", err)
                    return
            record.last_seen = now

    # ---- files ------------------------------------------------------------

    def add_file(self, record: FileRecord) -> None:
        """Add or replace (a re-sent file replaces the previous one)."""
        with self._lock:
            if self._db is not None:
                self._db.save_file(record)
            self._files[(record.client_id, record.file_name)] = record

    def get_file(self, client_id: bytes, file_name: str) -> FileRecord | None:
        with self._lock:
            record = self._files.get((client_id, file_name))
            return replace(record) if record is not None else None

    def set_verified(self, client_id: bytes, file_name: str,
                     verified: bool) -> bool:
        """Returns False if no such file was received from this client."""
        with self._lock:
            record = self._files.get((client_id, file_name))
            if record is None:
                return False
            if self._db is not None:
                self._db.set_verified(client_id, file_name, verified)
            record.verified = verified
            return True
