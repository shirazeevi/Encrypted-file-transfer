"""
Binary protocol definitions shared by the server (and by test clients).

Every numeric field is unsigned and little-endian. String fields have a
fixed size and are ASCII, null terminated and zero padded.

Request  = header (23 bytes) + payload
    client_id (16) | version (1) | code (2) | payload_size (4)
Response = header (7 bytes) + payload
    version (1) | code (2) | payload_size (4)
"""

import struct
from dataclasses import dataclass
from enum import IntEnum

SERVER_VERSION = 3

# Field sizes (bytes)
CLIENT_ID_SIZE = 16
NAME_SIZE = 255
PUBLIC_KEY_SIZE = 160

# Allowed characters in string fields: printable ASCII [0x20, 0x7F)
PRINTABLE_MIN = 0x20
PRINTABLE_END = 0x7F

# struct formats ('<' = little-endian, no padding)
REQUEST_HEADER_FORMAT = f"<{CLIENT_ID_SIZE}sBHI"
RESPONSE_HEADER_FORMAT = "<BHI"
FILE_PAYLOAD_PREFIX_FORMAT = f"<IIHH{NAME_SIZE}s"
CRC_RESPONSE_FORMAT = f"<{CLIENT_ID_SIZE}sI{NAME_SIZE}sI"

REQUEST_HEADER_SIZE = struct.calcsize(REQUEST_HEADER_FORMAT)  # 23
RESPONSE_HEADER_SIZE = struct.calcsize(RESPONSE_HEADER_FORMAT)  # 7
FILE_PAYLOAD_PREFIX_SIZE = struct.calcsize(FILE_PAYLOAD_PREFIX_FORMAT)  # 267


class RequestCode(IntEnum):
    """Codes sent by the client."""

    REGISTER = 825
    SEND_PUBLIC_KEY = 826
    RECONNECT = 827
    SEND_FILE = 828
    CRC_OK = 900
    CRC_RETRY = 901
    CRC_ABORT = 902


class ResponseCode(IntEnum):
    """Codes sent by the server."""

    REGISTER_OK = 1600
    REGISTER_FAILED = 1601
    AES_KEY = 1602
    FILE_CRC = 1603
    ACK = 1604
    RECONNECT_OK = 1605
    RECONNECT_REJECTED = 1606
    GENERAL_ERROR = 1607


class ProtocolError(Exception):
    """Raised when received bytes do not match the protocol."""


# ---------------------------------------------------------------------------
# Fixed-size string fields
# ---------------------------------------------------------------------------

def _is_printable_ascii(raw: bytes) -> bool:
    return all(PRINTABLE_MIN <= ch < PRINTABLE_END for ch in raw)


def encode_string(text: str, size: int = NAME_SIZE) -> bytes:
    """Encode text as a null-terminated, zero-padded ASCII field."""
    raw = text.encode("ascii", errors="replace")
    if not raw:
        raise ProtocolError("string must not be empty")
    if len(raw) >= size:  # must leave room for the terminating null
        raise ProtocolError(f"string longer than {size - 1} characters")
    if not text.isascii() or not _is_printable_ascii(raw):
        raise ProtocolError("string must be printable ASCII")
    return raw.ljust(size, b"\0")


def decode_string(field: bytes) -> str:
    """Decode a fixed-size field. The field must contain a null terminator
    and the text before it must be non-empty printable ASCII."""
    terminator = field.find(b"\0")
    if terminator == -1:
        raise ProtocolError("string field is not null terminated")
    raw = field[:terminator]
    if not raw or not _is_printable_ascii(raw):
        raise ProtocolError("string field is empty or not printable ASCII")
    return raw.decode("ascii")


# ---------------------------------------------------------------------------
# Requests (client -> server)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class RequestHeader:
    client_id: bytes
    version: int
    code: int
    payload_size: int


@dataclass(frozen=True)
class PublicKeyPayload:
    name: str
    public_key: bytes


@dataclass(frozen=True)
class FileHeader:
    """The fixed part of an 828 payload (everything except the content)."""
    content_size: int    # total encrypted file size
    orig_file_size: int  # file size before encryption
    packet_number: int   # 1-based index of this packet
    total_packets: int
    file_name: str


@dataclass(frozen=True)
class FilePayload(FileHeader):
    content: bytes       # encrypted chunk carried by this packet


def parse_request_header(data: bytes) -> RequestHeader:
    if len(data) != REQUEST_HEADER_SIZE:
        raise ProtocolError("bad request header size")
    client_id, version, code, payload_size = struct.unpack(
        REQUEST_HEADER_FORMAT, data)
    return RequestHeader(client_id, version, code, payload_size)


def parse_name_payload(payload: bytes) -> str:
    """Payload of 825 / 827 (user name) and 900 / 901 / 902 (file name)."""
    if len(payload) != NAME_SIZE:
        raise ProtocolError("bad name payload size")
    return decode_string(payload)


def parse_public_key_payload(payload: bytes) -> PublicKeyPayload:
    """Payload of 826."""
    if len(payload) != NAME_SIZE + PUBLIC_KEY_SIZE:
        raise ProtocolError("bad public key payload size")
    name = decode_string(payload[:NAME_SIZE])
    return PublicKeyPayload(name, payload[NAME_SIZE:])


def parse_file_header(prefix: bytes) -> FileHeader:
    """The first FILE_PAYLOAD_PREFIX_SIZE bytes of an 828 payload. Lets the
    server validate a packet before reading its (possibly large) content."""
    if len(prefix) != FILE_PAYLOAD_PREFIX_SIZE:
        raise ProtocolError("bad file header size")
    content_size, orig_size, packet_number, total_packets, name_field = (
        struct.unpack(FILE_PAYLOAD_PREFIX_FORMAT, prefix))
    if total_packets == 0 or not 1 <= packet_number <= total_packets:
        raise ProtocolError("bad packet numbering")
    return FileHeader(
        content_size=content_size,
        orig_file_size=orig_size,
        packet_number=packet_number,
        total_packets=total_packets,
        file_name=decode_string(name_field),
    )


def parse_file_payload(payload: bytes) -> FilePayload:
    """A complete 828 payload (header + content)."""
    if len(payload) < FILE_PAYLOAD_PREFIX_SIZE:
        raise ProtocolError("file payload too short")
    header = parse_file_header(payload[:FILE_PAYLOAD_PREFIX_SIZE])
    return FilePayload(**vars(header),
                       content=payload[FILE_PAYLOAD_PREFIX_SIZE:])


def build_request(client_id: bytes, version: int, code: int,
                  payload: bytes = b"") -> bytes:
    """Build a full request (used by test clients)."""
    if len(client_id) != CLIENT_ID_SIZE:
        raise ProtocolError("client id must be 16 bytes")
    header = struct.pack(REQUEST_HEADER_FORMAT, client_id, version, code,
                         len(payload))
    return header + payload


def build_file_payload(content_size: int, orig_file_size: int,
                       packet_number: int, total_packets: int,
                       file_name: str, content: bytes) -> bytes:
    """Build the payload of 828 (used by test clients)."""
    prefix = struct.pack(FILE_PAYLOAD_PREFIX_FORMAT, content_size,
                         orig_file_size, packet_number, total_packets,
                         encode_string(file_name))
    return prefix + content


# ---------------------------------------------------------------------------
# Responses (server -> client)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ResponseHeader:
    version: int
    code: int
    payload_size: int


def build_response(code: ResponseCode, payload: bytes = b"") -> bytes:
    header = struct.pack(RESPONSE_HEADER_FORMAT, SERVER_VERSION, code,
                         len(payload))
    return header + payload


def parse_response_header(data: bytes) -> ResponseHeader:
    """Used by test clients."""
    if len(data) != RESPONSE_HEADER_SIZE:
        raise ProtocolError("bad response header size")
    return ResponseHeader(*struct.unpack(RESPONSE_HEADER_FORMAT, data))


def build_client_id_payload(client_id: bytes) -> bytes:
    """Payload of 1600 / 1604 / 1606."""
    if len(client_id) != CLIENT_ID_SIZE:
        raise ProtocolError("client id must be 16 bytes")
    return client_id


def build_aes_key_payload(client_id: bytes, encrypted_key: bytes) -> bytes:
    """Payload of 1602 / 1605."""
    return build_client_id_payload(client_id) + encrypted_key


def build_crc_payload(client_id: bytes, content_size: int, file_name: str,
                      cksum: int) -> bytes:
    """Payload of 1603."""
    if len(client_id) != CLIENT_ID_SIZE:
        raise ProtocolError("client id must be 16 bytes")
    return struct.pack(CRC_RESPONSE_FORMAT, client_id, content_size,
                       encode_string(file_name), cksum)
