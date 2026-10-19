"""
Data records for clients and received files, shared by the in-memory
registry (clients.py) and the SQLite storage (database.py).
"""

from dataclasses import dataclass, field
from datetime import datetime


@dataclass
class ClientRecord:
    client_id: bytes                   # 16 bytes (UUID)
    name: str
    public_key: bytes | None = None    # X.509 DER, 160 bytes
    aes_key: bytes | None = None       # last AES key sent to the client
    last_seen: datetime = field(default_factory=datetime.now)


@dataclass
class FileRecord:
    client_id: bytes
    file_name: str        # name as sent by the client
    path_name: str        # relative path where the server stored it
    verified: bool = False
