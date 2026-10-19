"""
POSIX cksum (CRC-32, polynomial 0x04C11DB7, non-reflected) - identical to
the Linux `cksum` command. Based on the course reference implementation
(unit 7), extended to process data incrementally so large files never have
to be held in memory at once.

Algorithm: CRC over the data bytes, then over the data length (least
significant byte first, only as many bytes as needed), then bitwise NOT.
"""

CRC_POLYNOMIAL = 0x04C11DB7
CRC_MASK = 0xFFFFFFFF
BITS_PER_BYTE = 8
BYTE_MASK = 0xFF
TOP_BIT = 0x80000000
TOP_BYTE_SHIFT = 24


def _build_table() -> tuple[int, ...]:
    table = []
    for index in range(256):
        crc = index << TOP_BYTE_SHIFT
        for _ in range(BITS_PER_BYTE):
            if crc & TOP_BIT:
                crc = ((crc << 1) ^ CRC_POLYNOMIAL) & CRC_MASK
            else:
                crc = (crc << 1) & CRC_MASK
        table.append(crc)
    return tuple(table)


CRC_TABLE = _build_table()


class Cksum:
    """Incremental cksum. Call update() with consecutive chunks, then
    value() to get the final checksum."""

    def __init__(self) -> None:
        self._crc = 0
        self._length = 0

    def update(self, data: bytes) -> None:
        crc = self._crc
        for byte in data:
            index = (crc >> TOP_BYTE_SHIFT) ^ byte
            crc = ((crc << BITS_PER_BYTE) & CRC_MASK) ^ CRC_TABLE[index]
        self._crc = crc
        self._length += len(data)

    def value(self) -> int:
        crc = self._crc
        length = self._length
        while length:
            index = (crc >> TOP_BYTE_SHIFT) ^ (length & BYTE_MASK)
            crc = ((crc << BITS_PER_BYTE) & CRC_MASK) ^ CRC_TABLE[index]
            length >>= BITS_PER_BYTE
        return ~crc & CRC_MASK


def cksum(data: bytes) -> int:
    """cksum of a complete buffer."""
    calculator = Cksum()
    calculator.update(data)
    return calculator.value()
