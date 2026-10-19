"""
Unit tests for server/protocol.py.

The expected byte strings are written by hand from the assignment tables
(NOT produced by protocol.py). tests/cpp/test_protocol.cpp checks the C++
client against the exact same vectors, so passing both proves that the two
sides agree on the wire format.

Run:  py -3.12 -m unittest discover -s tests/python -v
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "server"))

import protocol as p  # noqa: E402

ZERO_ID = bytes(16)
TEST_ID = bytes(range(16))  # 00 01 02 ... 0f


def name_field(text: str) -> bytes:
    return text.encode("ascii") + bytes(255 - len(text))


# ---- Shared test vectors (same values in tests/cpp/test_protocol.cpp) ----

# 825 register "Alice": id=0, version=3, code=825 (0x0339), size=255
VECTOR_REGISTER = (ZERO_ID + bytes.fromhex("03" "3903" "ff000000")
                   + name_field("Alice"))

# 900 CRC ok "a.bin": id=00..0f, version=3, code=900 (0x0384), size=255
VECTOR_CRC_OK = (TEST_ID + bytes.fromhex("03" "8403" "ff000000")
                 + name_field("a.bin"))

# 828 send file: content_size=32, orig=20, packet 1 of 2, "a.bin",
# content=de ad be ef. payload size = 4+4+2+2+255+4 = 271 (0x010f)
VECTOR_FILE = (TEST_ID + bytes.fromhex("03" "3c03" "0f010000")
               + bytes.fromhex("20000000" "14000000" "0100" "0200")
               + name_field("a.bin") + bytes.fromhex("deadbeef"))

# 1603 file CRC: version=3, code=1603 (0x0643), size=16+4+255+4=279 (0x0117)
# payload: id=00..0f, content_size=32, "a.bin", cksum=0x12345678
VECTOR_CRC_RESPONSE = (bytes.fromhex("03" "4306" "17010000") + TEST_ID
                       + bytes.fromhex("20000000") + name_field("a.bin")
                       + bytes.fromhex("78563412"))


class TestSizes(unittest.TestCase):
    def test_header_sizes(self):
        self.assertEqual(p.REQUEST_HEADER_SIZE, 23)
        self.assertEqual(p.RESPONSE_HEADER_SIZE, 7)
        self.assertEqual(p.FILE_PAYLOAD_PREFIX_SIZE, 267)


class TestStrings(unittest.TestCase):
    def test_round_trip(self):
        field = p.encode_string("Michael Jackson")
        self.assertEqual(len(field), 255)
        self.assertEqual(p.decode_string(field), "Michael Jackson")

    def test_max_length(self):
        p.encode_string("x" * 254)  # 254 chars + null = 255: OK
        with self.assertRaises(p.ProtocolError):
            p.encode_string("x" * 255)  # no room for null

    def test_rejects_bad_strings(self):
        for bad in ("", "שלום", "a\0b", "tab\there"):
            with self.subTest(bad=bad), self.assertRaises(p.ProtocolError):
                p.encode_string(bad)

    def test_decode_requires_terminator(self):
        with self.assertRaises(p.ProtocolError):
            p.decode_string(b"x" * 255)

    def test_decode_rejects_empty_and_binary(self):
        with self.assertRaises(p.ProtocolError):
            p.decode_string(bytes(255))
        with self.assertRaises(p.ProtocolError):
            p.decode_string(b"\x01\x02" + bytes(253))


class TestRequests(unittest.TestCase):
    def test_parse_register(self):
        header = p.parse_request_header(VECTOR_REGISTER[:23])
        self.assertEqual(header.client_id, ZERO_ID)
        self.assertEqual(header.version, 3)
        self.assertEqual(header.code, p.RequestCode.REGISTER)
        self.assertEqual(header.payload_size, 255)
        self.assertEqual(p.parse_name_payload(VECTOR_REGISTER[23:]), "Alice")

    def test_build_matches_vectors(self):
        self.assertEqual(
            p.build_request(ZERO_ID, 3, p.RequestCode.REGISTER,
                            p.encode_string("Alice")),
            VECTOR_REGISTER)
        self.assertEqual(
            p.build_request(TEST_ID, 3, p.RequestCode.CRC_OK,
                            p.encode_string("a.bin")),
            VECTOR_CRC_OK)
        payload = p.build_file_payload(32, 20, 1, 2, "a.bin",
                                       bytes.fromhex("deadbeef"))
        self.assertEqual(
            p.build_request(TEST_ID, 3, p.RequestCode.SEND_FILE, payload),
            VECTOR_FILE)

    def test_parse_file(self):
        header = p.parse_request_header(VECTOR_FILE[:23])
        self.assertEqual(header.code, p.RequestCode.SEND_FILE)
        self.assertEqual(header.payload_size, len(VECTOR_FILE) - 23)
        packet = p.parse_file_payload(VECTOR_FILE[23:])
        self.assertEqual(packet.content_size, 32)
        self.assertEqual(packet.orig_file_size, 20)
        self.assertEqual(packet.packet_number, 1)
        self.assertEqual(packet.total_packets, 2)
        self.assertEqual(packet.file_name, "a.bin")
        self.assertEqual(packet.content, bytes.fromhex("deadbeef"))

    def test_parse_public_key(self):
        key = bytes(range(160))
        parsed = p.parse_public_key_payload(name_field("Bob") + key)
        self.assertEqual(parsed.name, "Bob")
        self.assertEqual(parsed.public_key, key)

    def test_rejects_bad_payload_sizes(self):
        with self.assertRaises(p.ProtocolError):
            p.parse_name_payload(name_field("Alice")[:-1])
        with self.assertRaises(p.ProtocolError):
            p.parse_public_key_payload(name_field("Bob") + bytes(159))
        with self.assertRaises(p.ProtocolError):
            p.parse_file_payload(bytes(266))
        with self.assertRaises(p.ProtocolError):
            p.parse_request_header(bytes(22))

    def test_rejects_bad_packet_numbers(self):
        for number, total in ((0, 2), (3, 2), (1, 0)):
            payload = p.build_file_payload(32, 20, 1, 1, "a.bin", b"")
            bad = (payload[:8] + number.to_bytes(2, "little")
                   + total.to_bytes(2, "little") + payload[12:])
            with self.subTest(number=number, total=total), \
                    self.assertRaises(p.ProtocolError):
                p.parse_file_payload(bad)


class TestResponses(unittest.TestCase):
    def test_crc_response_matches_vector(self):
        payload = p.build_crc_payload(TEST_ID, 32, "a.bin", 0x12345678)
        self.assertEqual(p.build_response(p.ResponseCode.FILE_CRC, payload),
                         VECTOR_CRC_RESPONSE)

    def test_empty_response(self):
        self.assertEqual(p.build_response(p.ResponseCode.GENERAL_ERROR),
                         bytes.fromhex("03" "4706" "00000000"))

    def test_parse_response_header(self):
        header = p.parse_response_header(VECTOR_CRC_RESPONSE[:7])
        self.assertEqual(header.version, 3)
        self.assertEqual(header.code, p.ResponseCode.FILE_CRC)
        self.assertEqual(header.payload_size, 279)


if __name__ == "__main__":
    unittest.main()
