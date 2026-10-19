"""
Receiving one file over a sequence of 828 packets.

Each packet's encrypted content is decrypted, checksummed and written to
disk as it arrives, so file size is never limited by memory. Data goes to a
temporary file that is renamed to its final name only after the whole file
was decrypted successfully.

File names come from the client and are untrusted: only the last path
component is kept, it must not contain characters Windows forbids in file
names, must not be a reserved device name, and the stored path must fit the
database's PathName column. Every client gets its own directory.
"""

import os
import uuid
from pathlib import Path, PureWindowsPath

import encryption
import protocol as p
from checksum import Cksum

# Printable ASCII is already guaranteed by the protocol layer; these are the
# characters Windows does not allow in a file name.
FORBIDDEN_NAME_CHARS = frozenset(r'<>:"/\|?*')
WINDOWS_RESERVED_NAMES = frozenset(
    ["CON", "PRN", "AUX", "NUL"]
    + [f"COM{i}" for i in range(1, 10)]
    + [f"LPT{i}" for i in range(1, 10)])
TEMP_SUFFIX = ".part"
# Decrypted data is collected in memory up to this size and then appended to
# the temporary file: few disk writes, bounded memory use.
WRITE_BUFFER_SIZE = 1024 * 1024


class StorageError(Exception):
    """The file cannot be stored (bad name, disk error, ...)."""


def safe_file_name(name: str) -> str:
    """Reduce a client-supplied name to a safe base name, or raise."""
    # Strip any directory part ("..\\x", "C:/x", "/etc/x" -> "x").
    base = PureWindowsPath(name.replace("/", "\\")).name
    if base in ("", ".", ".."):
        raise StorageError(f"invalid file name {name!r}")
    if any(ch in FORBIDDEN_NAME_CHARS or not ch.isprintable() for ch in base):
        raise StorageError(f"file name {name!r} has unsafe characters")
    if base.endswith((".", " ")) or base.startswith(" "):
        # Windows silently strips these, which would change the name
        raise StorageError(f"file name {name!r} starts/ends with a space "
                           "or ends with '.'")
    if base.split(".")[0].upper().rstrip() in WINDOWS_RESERVED_NAMES:
        raise StorageError(f"file name {name!r} is a reserved device name")
    return base


class FileTransfer:
    def __init__(self, files_dir: Path, client_id: bytes,
                 first: p.FileHeader, aes_key: bytes) -> None:
        if (first.content_size !=
                encryption.encrypted_size(first.orig_file_size)):
            raise p.ProtocolError(
                f"content size {first.content_size} does not match original "
                f"size {first.orig_file_size} with AES-CBC padding")
        self.header = first
        self.received = 0  # encrypted bytes received so far
        self.next_packet = 1
        self._written = 0  # decrypted bytes produced so far
        self._buffer = bytearray()  # decrypted bytes not yet on disk
        self._decryptor = encryption.AesStreamDecryptor(aes_key)
        self._cksum = Cksum()

        client_dir = files_dir / client_id.hex()
        self.final_path = client_dir / safe_file_name(first.file_name)
        # Relative path as recorded in the database (PathName column)
        self.path_name = self.final_path.relative_to(
            files_dir.parent).as_posix()
        if len(self.path_name) >= p.NAME_SIZE:
            raise StorageError(f"file name {first.file_name!r} is too long "
                               "to be stored")
        self._temp_path = client_dir / (
            f".{self.final_path.name}.{uuid.uuid4().hex}{TEMP_SUFFIX}")
        try:
            client_dir.mkdir(parents=True, exist_ok=True)
            self._temp_path.write_bytes(b"")  # create it empty
        except OSError as err:
            raise StorageError(f"cannot create file: {err}") from err

    def accepts(self, header: p.FileHeader) -> bool:
        """Is this packet the next one of the same file?"""
        first = self.header
        return (header.packet_number == self.next_packet
                and header.total_packets == first.total_packets
                and header.content_size == first.content_size
                and header.orig_file_size == first.orig_file_size
                and header.file_name == first.file_name)

    def remaining(self) -> int:
        return self.header.content_size - self.received

    def write_encrypted(self, chunk: bytes) -> None:
        self.received += len(chunk)
        self._write_plain(self._decryptor.update(chunk))

    def finish(self) -> int:
        """Complete the file after the last packet. Returns its cksum."""
        try:
            self._write_plain(self._decryptor.finish())
            self._flush()
            if self._written != self.header.orig_file_size:
                raise encryption.EncryptionError(
                    f"decrypted {self._written} bytes, expected "
                    f"{self.header.orig_file_size}")
            os.replace(self._temp_path, self.final_path)
        except OSError as err:
            self.discard()
            raise StorageError(f"cannot save file: {err}") from err
        except (StorageError, encryption.EncryptionError):
            self.discard()
            raise
        return self._cksum.value()

    def discard(self) -> None:
        """Abort the transfer and delete the temporary file."""
        self._buffer.clear()
        try:
            self._temp_path.unlink(missing_ok=True)
        except OSError:
            pass  # nothing more can be done; it is only a temporary file

    def _write_plain(self, data: bytes) -> None:
        if not data:
            return
        self._cksum.update(data)
        self._written += len(data)
        self._buffer += data
        if len(self._buffer) >= WRITE_BUFFER_SIZE:
            self._flush()

    def _flush(self) -> None:
        if not self._buffer:
            return
        try:
            with open(self._temp_path, "ab") as file:
                file.write(self._buffer)
        except OSError as err:
            raise StorageError(f"cannot write file: {err}") from err
        self._buffer.clear()
