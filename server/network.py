"""
Socket helpers. TCP is a byte stream: one recv() may return only part of a
message, so every read loops until exactly the requested size arrived.
"""

import socket

RECV_CHUNK_SIZE = 64 * 1024
# Limits for draining unread input before closing (see close_gracefully)
DRAIN_MAX_BYTES = 1024 * 1024
DRAIN_TIMEOUT_SECONDS = 1.0


class ConnectionClosed(Exception):
    """The peer closed the connection."""


def recv_exact(sock: socket.socket, size: int) -> bytes:
    """Read exactly `size` bytes or raise ConnectionClosed."""
    buffer = bytearray()
    while len(buffer) < size:
        chunk = sock.recv(min(size - len(buffer), RECV_CHUNK_SIZE))
        if not chunk:
            raise ConnectionClosed(
                f"connection closed after {len(buffer)} of {size} bytes")
        buffer += chunk
    return bytes(buffer)


def close_gracefully(sock: socket.socket) -> None:
    """Close so that responses already sent are not lost.

    Closing a socket that still has unread input makes the OS send a reset
    (RST), and the peer may then discard our last response before reading
    it. So: signal end-of-output first, drain the remaining input (bounded
    in size and time, so a hostile peer cannot hold us), then close."""
    try:
        sock.shutdown(socket.SHUT_WR)
        sock.settimeout(DRAIN_TIMEOUT_SECONDS)
        drained = 0
        while drained < DRAIN_MAX_BYTES:
            chunk = sock.recv(RECV_CHUNK_SIZE)
            if not chunk:
                break
            drained += len(chunk)
    except OSError:
        pass  # peer already gone or timed out - nothing more to do
    finally:
        sock.close()
