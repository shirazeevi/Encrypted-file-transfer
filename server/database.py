"""
Persistent storage in SQLite (defensive.db), so registered clients and
received files survive a server restart.

Tables (as defined by the assignment):
    clients(ID, Name, PublicKey, LastSeen, AESKey)
    files(ID, FileName, PathName, Verified)

Security: every statement uses ? placeholders - values are never pasted
into SQL text, so client-controlled names cannot inject SQL. Rows read back
are validated, so a tampered database file cannot crash the server.

The connection is shared between client threads and guarded by a lock.
"""

import logging
import sqlite3
import threading
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path

import protocol as p
from records import ClientRecord, FileRecord

AES_KEY_SIZE = 32
BUSY_TIMEOUT_SECONDS = 5.0

SCHEMA = f"""
CREATE TABLE IF NOT EXISTS clients (
    ID        BLOB PRIMARY KEY CHECK (length(ID) = {p.CLIENT_ID_SIZE}),
    Name      TEXT NOT NULL UNIQUE CHECK (length(Name) < {p.NAME_SIZE}),
    PublicKey BLOB CHECK (PublicKey IS NULL
                          OR length(PublicKey) = {p.PUBLIC_KEY_SIZE}),
    LastSeen  TEXT NOT NULL,
    AESKey    BLOB CHECK (AESKey IS NULL OR length(AESKey) = {AES_KEY_SIZE})
);
CREATE TABLE IF NOT EXISTS files (
    ID        BLOB NOT NULL REFERENCES clients(ID),
    FileName  TEXT NOT NULL CHECK (length(FileName) < {p.NAME_SIZE}),
    PathName  TEXT NOT NULL CHECK (length(PathName) < {p.NAME_SIZE}),
    Verified  INTEGER NOT NULL DEFAULT 0 CHECK (Verified IN (0, 1)),
    PRIMARY KEY (ID, FileName)
);
"""

logger = logging.getLogger(__name__)


class DatabaseError(Exception):
    """Any failure of the database (corrupt file, disk full, ...)."""


class Database:
    def __init__(self, path: Path) -> None:
        self._lock = threading.Lock()
        try:
            self._conn = sqlite3.connect(path, timeout=BUSY_TIMEOUT_SECONDS,
                                         check_same_thread=False)
        except sqlite3.Error as err:
            raise DatabaseError(f"cannot open database {path.name}: "
                                f"{err}") from err
        try:
            self._conn.execute("PRAGMA foreign_keys = ON")
            with self._conn:
                self._conn.executescript(SCHEMA)
        except sqlite3.Error as err:
            self._conn.close()  # do not leak the handle (file stays locked)
            raise DatabaseError(f"cannot open database {path.name}: "
                                f"{err}") from err

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _execute(self, sql: str, params: tuple = ()) -> None:
        with self._lock:
            try:
                with self._conn:  # commits, or rolls back on error
                    self._conn.execute(sql, params)
            except sqlite3.Error as err:
                raise DatabaseError(f"database write failed: {err}") from err

    # ---- clients ----------------------------------------------------------

    def add_client(self, record: ClientRecord) -> None:
        self._execute(
            "INSERT INTO clients (ID, Name, PublicKey, LastSeen, AESKey) "
            "VALUES (?, ?, ?, ?, ?)",
            (record.client_id, record.name, record.public_key,
             record.last_seen.isoformat(), record.aes_key))

    def update_keys(self, client_id: bytes, public_key: bytes,
                    aes_key: bytes) -> None:
        self._execute("UPDATE clients SET PublicKey = ?, AESKey = ? "
                      "WHERE ID = ?", (public_key, aes_key, client_id))

    def update_last_seen(self, client_id: bytes, when: datetime) -> None:
        self._execute("UPDATE clients SET LastSeen = ? WHERE ID = ?",
                      (when.isoformat(), client_id))

    def load_clients(self) -> Iterator[ClientRecord]:
        """Yield valid client rows; invalid (tampered) rows are skipped."""
        for row in self._select("SELECT ID, Name, PublicKey, LastSeen, "
                                "AESKey FROM clients"):
            try:
                yield _client_from_row(row)
            except (ValueError, TypeError, p.ProtocolError) as err:
                logger.warning("skipping invalid client row: %s", err)

    # ---- files ------------------------------------------------------------

    def save_file(self, record: FileRecord) -> None:
        """Insert or replace (a re-sent file replaces its old row)."""
        self._execute(
            "INSERT OR REPLACE INTO files (ID, FileName, PathName, Verified) "
            "VALUES (?, ?, ?, ?)",
            (record.client_id, record.file_name, record.path_name,
             int(record.verified)))

    def set_verified(self, client_id: bytes, file_name: str,
                     verified: bool) -> None:
        self._execute("UPDATE files SET Verified = ? "
                      "WHERE ID = ? AND FileName = ?",
                      (int(verified), client_id, file_name))

    def load_files(self) -> Iterator[FileRecord]:
        for row in self._select("SELECT ID, FileName, PathName, Verified "
                                "FROM files"):
            try:
                yield _file_from_row(row)
            except (ValueError, TypeError, p.ProtocolError) as err:
                logger.warning("skipping invalid file row: %s", err)

    def _select(self, sql: str) -> list[tuple]:
        with self._lock:
            try:
                return self._conn.execute(sql).fetchall()
            except sqlite3.Error as err:
                raise DatabaseError(f"database read failed: {err}") from err


# ---------------------------------------------------------------------------
# Row validation
# ---------------------------------------------------------------------------

def _require_blob(value, size: int, field: str, nullable: bool = False):
    if value is None and nullable:
        return None
    if not isinstance(value, bytes):
        raise TypeError(f"{field} must be binary")
    if len(value) != size:
        raise ValueError(f"{field} must be {size} bytes")
    return value


def _require_name(value, field: str) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{field} must be text")
    p.encode_string(value)  # same rules as on the wire (raises if invalid)
    return value


def _client_from_row(row: tuple) -> ClientRecord:
    client_id, name, public_key, last_seen, aes_key = row
    return ClientRecord(
        client_id=_require_blob(client_id, p.CLIENT_ID_SIZE, "ID"),
        name=_require_name(name, "Name"),
        public_key=_require_blob(public_key, p.PUBLIC_KEY_SIZE, "PublicKey",
                                 nullable=True),
        aes_key=_require_blob(aes_key, AES_KEY_SIZE, "AESKey", nullable=True),
        last_seen=datetime.fromisoformat(last_seen),
    )


def _file_from_row(row: tuple) -> FileRecord:
    client_id, file_name, path_name, verified = row
    if verified not in (0, 1):
        raise ValueError("Verified must be 0 or 1")
    return FileRecord(
        client_id=_require_blob(client_id, p.CLIENT_ID_SIZE, "ID"),
        file_name=_require_name(file_name, "FileName"),
        path_name=_require_name(path_name, "PathName"),
        verified=bool(verified),
    )
