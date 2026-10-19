"""
Handles one client connection: reads requests, dispatches them by code and
sends the responses. A connection may carry any number of requests; it ends
when the client disconnects or sends something that breaks the protocol.

Defensive rules:
- The declared payload size is checked BEFORE reading the payload, so a
  malicious header cannot make the server allocate huge amounts of memory.
  File content (828) is streamed to disk in chunks and never held in memory.
- A payload that is well-sized but invalid (bad name, bad key, ...) gets a
  1607 general error and the connection stays usable.
- Anything that leaves the byte stream out of sync (wrong payload size,
  inconsistent file packets) gets 1607 and the connection is closed.
- File and CRC requests are accepted only from the client that completed a
  key exchange (826 / 827) on this same connection.
"""

import logging
import socket
from pathlib import Path

import encryption
import protocol as p
from clients import ClientRegistry
from database import DatabaseError
from network import (
    RECV_CHUNK_SIZE,
    ConnectionClosed,
    close_gracefully,
    recv_exact,
)
from records import ClientRecord, FileRecord
from transfer import FileTransfer, StorageError

logger = logging.getLogger(__name__)

# Unknown requests up to this payload size are skipped (read and dropped)
# and answered with 1607; anything larger closes the connection.
MAX_UNKNOWN_PAYLOAD = 4096


class SessionAbort(Exception):
    """Stop serving this connection (protocol can no longer be followed).
    If send_error is set, a 1607 response is sent before closing."""

    def __init__(self, reason: str, send_error: bool = True) -> None:
        super().__init__(reason)
        self.send_error = send_error


class ClientSession:
    def __init__(self, sock: socket.socket, address: tuple,
                 registry: ClientRegistry, files_dir: Path) -> None:
        self._sock = sock
        self._peer = f"{address[0]}:{address[1]}"
        self._registry = registry
        self._files_dir = files_dir
        # Set by a key exchange (826 / 827) on this connection
        self._client_id: bytes | None = None
        self._aes_key: bytes | None = None
        self._transfer: FileTransfer | None = None
        # code -> (exact payload size, handler). 828 is handled separately
        # because its payload is variable-sized and streamed.
        self._handlers = {
            p.RequestCode.REGISTER: (p.NAME_SIZE, self._register),
            p.RequestCode.SEND_PUBLIC_KEY:
                (p.NAME_SIZE + p.PUBLIC_KEY_SIZE, self._public_key),
            p.RequestCode.RECONNECT: (p.NAME_SIZE, self._reconnect),
            p.RequestCode.CRC_OK: (p.NAME_SIZE, self._crc_ok),
            p.RequestCode.CRC_RETRY: (p.NAME_SIZE, self._crc_retry),
            p.RequestCode.CRC_ABORT: (p.NAME_SIZE, self._crc_abort),
        }

    # ------------------------------------------------------------------
    # Main loop
    # ------------------------------------------------------------------

    def run(self) -> None:
        logger.info("[%s] connected", self._peer)
        try:
            while self._serve_one_request():
                pass
        except SessionAbort as err:
            logger.warning("[%s] closing connection: %s", self._peer, err)
            if err.send_error:
                self._try_send_error()
        except ConnectionClosed as err:
            logger.warning("[%s] %s", self._peer, err)
        except OSError as err:
            logger.warning("[%s] socket error: %s", self._peer, err)
        finally:
            self._discard_transfer()
            close_gracefully(self._sock)
            logger.info("[%s] disconnected", self._peer)

    def _serve_one_request(self) -> bool:
        """Serve one request. Returns False when the client disconnected
        cleanly (between requests)."""
        first = self._sock.recv(p.REQUEST_HEADER_SIZE)
        if not first:
            return False
        raw_header = first + recv_exact(
            self._sock, p.REQUEST_HEADER_SIZE - len(first))
        header = p.parse_request_header(raw_header)
        # File packets are logged by _receive_file_packet (first/last only)
        level = (logging.DEBUG if header.code == p.RequestCode.SEND_FILE
                 else logging.INFO)
        logger.log(level, "[%s] request %d (client version %d, payload %d "
                   "bytes)", self._peer, header.code, header.version,
                   header.payload_size)

        if header.code == p.RequestCode.SEND_FILE:
            response = self._receive_file_packet(header)
        else:
            response = self._handle_fixed_size_request(header)
        if response is not None:
            self._send(response)
        return True

    def _handle_fixed_size_request(self,
                                   header: p.RequestHeader) -> bytes | None:
        payload = self._read_payload(header)
        if payload is None:  # unknown request, already skipped
            return p.build_response(p.ResponseCode.GENERAL_ERROR)

        _, handler = self._handlers[header.code]
        try:
            return handler(header, payload)
        except (p.ProtocolError, encryption.EncryptionError) as err:
            logger.warning("[%s] invalid request %d: %s",
                           self._peer, header.code, err)
        except DatabaseError as err:
            logger.error("[%s] request %d: %s", self._peer, header.code, err)
        except Exception:  # never let one request crash the server
            logger.exception("[%s] unexpected error in request %d",
                             self._peer, header.code)
        return p.build_response(p.ResponseCode.GENERAL_ERROR)

    def _read_payload(self, header: p.RequestHeader) -> bytes | None:
        """Validate the declared size, then read the payload. Returns None
        for an unknown request code (its payload is skipped)."""
        if header.code not in self._handlers:
            if header.payload_size > MAX_UNKNOWN_PAYLOAD:
                raise SessionAbort(f"unknown request {header.code} with "
                                   f"{header.payload_size}-byte payload")
            recv_exact(self._sock, header.payload_size)
            logger.warning("[%s] unknown request code %d",
                           self._peer, header.code)
            return None

        expected_size, _ = self._handlers[header.code]
        if header.payload_size != expected_size:
            raise SessionAbort(
                f"request {header.code}: payload size {header.payload_size}"
                f", expected {expected_size}")
        return recv_exact(self._sock, expected_size)

    def _send(self, response: bytes) -> None:
        self._sock.sendall(response)
        code = p.parse_response_header(
            response[:p.RESPONSE_HEADER_SIZE]).code
        logger.info("[%s] response %d (%d bytes)",
                    self._peer, code, len(response))

    def _try_send_error(self) -> None:
        try:
            self._send(p.build_response(p.ResponseCode.GENERAL_ERROR))
        except OSError:
            pass  # client already gone

    # ------------------------------------------------------------------
    # 825 / 826 / 827 - registration and key exchange
    # ------------------------------------------------------------------

    def _register(self, header: p.RequestHeader, payload: bytes) -> bytes:
        """825: register a new user name (the header's client id is
        ignored, as the protocol requires)."""
        name = p.parse_name_payload(payload)
        record = self._registry.register(name)
        if record is None:
            logger.info("[%s] registration failed: %r already exists",
                        self._peer, name)
            return p.build_response(p.ResponseCode.REGISTER_FAILED)
        logger.info("[%s] registered %r as %s",
                    self._peer, name, record.client_id.hex())
        return p.build_response(p.ResponseCode.REGISTER_OK,
                                p.build_client_id_payload(record.client_id))

    def _public_key(self, header: p.RequestHeader, payload: bytes) -> bytes:
        """826: store the client's public key and send it an AES key."""
        parsed = p.parse_public_key_payload(payload)
        record = self._find_client(header.client_id, parsed.name)
        if record is None:
            raise p.ProtocolError("public key from an unknown client")
        encryption.load_public_key(parsed.public_key)  # validate first
        logger.info("[%s] received public key of %r", self._peer, record.name)
        return self._send_new_aes_key(record, parsed.public_key,
                                      p.ResponseCode.AES_KEY)

    def _reconnect(self, header: p.RequestHeader, payload: bytes) -> bytes:
        """827: a known client reconnects - send a new AES key encrypted
        with the public key we already have."""
        name = p.parse_name_payload(payload)
        record = self._find_client(header.client_id, name)
        if record is None or record.public_key is None:
            logger.info("[%s] reconnect rejected for %r", self._peer, name)
            return p.build_response(
                p.ResponseCode.RECONNECT_REJECTED,
                p.build_client_id_payload(header.client_id))
        logger.info("[%s] %r reconnected", self._peer, name)
        return self._send_new_aes_key(record, None,
                                      p.ResponseCode.RECONNECT_OK)

    # ------------------------------------------------------------------
    # 828 - file packets
    # ------------------------------------------------------------------

    def _receive_file_packet(self, header: p.RequestHeader) -> bytes | None:
        """828: receive one packet. Returns None for every packet but the
        last; after the last one returns 1603 with the file's cksum."""
        if header.payload_size < p.FILE_PAYLOAD_PREFIX_SIZE:
            raise SessionAbort("file packet too short")
        try:
            file_header = p.parse_file_header(
                recv_exact(self._sock, p.FILE_PAYLOAD_PREFIX_SIZE))
            record = self._authenticated_client(header.client_id)
            transfer = self._transfer_for(file_header, record)
        except (p.ProtocolError, StorageError) as err:
            self._discard_transfer()
            raise SessionAbort(f"rejected file packet: {err}") from err

        content_size = header.payload_size - p.FILE_PAYLOAD_PREFIX_SIZE
        if content_size > transfer.remaining():
            self._discard_transfer()
            raise SessionAbort("file packet exceeds the declared file size")
        is_edge = file_header.packet_number in (1, file_header.total_packets)
        logger.log(logging.INFO if is_edge else logging.DEBUG,
                   "[%s] request 828: file %r packet %d/%d (%d bytes)",
                   self._peer, file_header.file_name,
                   file_header.packet_number, file_header.total_packets,
                   content_size)
        self._stream_content(transfer, content_size)
        transfer.next_packet += 1

        if file_header.packet_number < file_header.total_packets:
            return None  # more packets to come - no response yet
        return self._complete_transfer(transfer, record)

    def _transfer_for(self, file_header: p.FileHeader,
                      record: ClientRecord) -> FileTransfer:
        """Packet 1 starts a new transfer (also when re-sending after 901);
        any other packet must continue the current one in order."""
        if file_header.packet_number == 1:
            self._discard_transfer()
            self._transfer = FileTransfer(self._files_dir, record.client_id,
                                          file_header, self._aes_key)
        elif self._transfer is None or not self._transfer.accepts(
                file_header):
            raise p.ProtocolError("file packet out of order")
        return self._transfer

    def _stream_content(self, transfer: FileTransfer, size: int) -> None:
        """Read the packet content in chunks, decrypting to disk."""
        remaining = size
        while remaining:
            chunk = self._sock.recv(min(remaining, RECV_CHUNK_SIZE))
            if not chunk:
                raise ConnectionClosed("connection closed during file data")
            try:
                transfer.write_encrypted(chunk)
            except StorageError as err:
                self._discard_transfer()
                raise SessionAbort(str(err)) from err
            remaining -= len(chunk)

    def _complete_transfer(self, transfer: FileTransfer,
                           record: ClientRecord) -> bytes:
        self._transfer = None
        if transfer.remaining() != 0:
            transfer.discard()
            raise SessionAbort("last packet arrived before all file data")
        file_name = transfer.header.file_name
        try:
            crc = transfer.finish()
        except (encryption.EncryptionError, StorageError) as err:
            # Stream is still in sync: report the error, keep the connection
            logger.warning("[%s] file %r failed: %s",
                           self._peer, file_name, err)
            return p.build_response(p.ResponseCode.GENERAL_ERROR)

        path_name = transfer.path_name
        try:
            self._registry.add_file(FileRecord(record.client_id, file_name,
                                               path_name))
        except DatabaseError as err:
            logger.error("[%s] file %r: %s", self._peer, file_name, err)
            return p.build_response(p.ResponseCode.GENERAL_ERROR)
        logger.info("[%s] file %r saved as %s, cksum %d",
                    self._peer, file_name, path_name, crc)
        return p.build_response(p.ResponseCode.FILE_CRC, p.build_crc_payload(
            record.client_id, transfer.header.content_size, file_name, crc))

    # ------------------------------------------------------------------
    # 900 / 901 / 902 - CRC result from the client
    # ------------------------------------------------------------------

    def _crc_ok(self, header: p.RequestHeader, payload: bytes) -> bytes:
        """900: the client confirmed the checksum."""
        file_name = self._crc_file(header, payload, verified=True)
        logger.info("[%s] file %r verified", self._peer, file_name)
        return self._ack()

    def _crc_retry(self, header: p.RequestHeader, payload: bytes) -> None:
        """901: checksum mismatch, the client will re-send the file. The
        protocol defines no response for this request."""
        file_name = self._crc_file(header, payload, verified=False)
        logger.info("[%s] file %r: CRC mismatch, client will re-send",
                    self._peer, file_name)

    def _crc_abort(self, header: p.RequestHeader, payload: bytes) -> bytes:
        """902: checksum mismatch for the 4th time, the client gives up."""
        file_name = self._crc_file(header, payload, verified=False)
        logger.warning("[%s] file %r: CRC failed 4 times, client gave up",
                       self._peer, file_name)
        return self._ack()

    def _crc_file(self, header: p.RequestHeader, payload: bytes,
                  verified: bool) -> str:
        file_name = p.parse_name_payload(payload)
        self._authenticated_client(header.client_id)
        if not self._registry.set_verified(header.client_id, file_name,
                                           verified):
            raise p.ProtocolError(f"no file {file_name!r} from this client")
        return file_name

    def _ack(self) -> bytes:
        return p.build_response(p.ResponseCode.ACK,
                                p.build_client_id_payload(self._client_id))

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _find_client(self, client_id: bytes,
                     name: str) -> ClientRecord | None:
        """The client must exist AND the name must match its id."""
        record = self._registry.get(client_id)
        if record is None or record.name != name:
            return None
        self._registry.touch(client_id)
        return record

    def _authenticated_client(self, client_id: bytes) -> ClientRecord:
        """The client must have completed a key exchange on THIS
        connection, so it actually holds the current AES key."""
        if self._client_id is None or client_id != self._client_id:
            raise p.ProtocolError("client did not exchange keys on this "
                                  "connection")
        record = self._registry.get(client_id)
        if record is None:
            raise p.ProtocolError("unknown client")
        self._registry.touch(client_id)
        return record

    def _send_new_aes_key(self, record: ClientRecord,
                          new_public_key: bytes | None,
                          code: p.ResponseCode) -> bytes:
        public_key = new_public_key or record.public_key
        aes_key = encryption.generate_aes_key()
        encrypted_key = encryption.rsa_encrypt(public_key, aes_key)
        self._registry.set_keys(record.client_id, new_public_key, aes_key)
        self._client_id = record.client_id
        self._aes_key = aes_key
        logger.info("[%s] sent new AES key to %r", self._peer, record.name)
        return p.build_response(
            code, p.build_aes_key_payload(record.client_id, encrypted_key))

    def _discard_transfer(self) -> None:
        if self._transfer is not None:
            self._transfer.discard()
            self._transfer = None
