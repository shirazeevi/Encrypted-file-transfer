"""
Integration tests for stage 4: file transfer (828), CRC flow (900/901/902),
security of file handling, and multiple simultaneous clients.

Run:  py -3.12 -m unittest discover -s tests/python -v
"""

import socket
import struct
import sys
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "server"))

import checksum  # noqa: E402
import encryption  # noqa: E402
import protocol as p  # noqa: E402
from test_server import ServerTestCase  # noqa: E402

RC = p.ResponseCode
QC = p.RequestCode


def sample_data(size: int) -> bytes:
    return bytes((i * 131 + 17) & 0xFF for i in range(size))


def parse_crc(response) -> tuple:
    """-> (client_id, content_size, file_name, cksum)"""
    client_id, size, name, crc = struct.unpack(p.CRC_RESPONSE_FORMAT,
                                               response.payload)
    return client_id, size, p.decode_string(name), crc


class TestFileTransfer(ServerTestCase):
    def stored_file(self, client_id: bytes, name: str) -> Path:
        return self.files_dir / client_id.hex() / name

    def assert_crc_response(self, response, client, name, data):
        self.assertEqual(response.code, RC.FILE_CRC)
        self.assertEqual(parse_crc(response), (
            client.client_id, encryption.encrypted_size(len(data)), name,
            checksum.cksum(data)))

    def test_100kb_file_in_many_packets(self):
        data = sample_data(100 * 1024)
        with self.client() as c:
            c.setup(self.unique_name())
            response = c.send_file("data.bin", data, packet_size=4096)
            self.assert_crc_response(response, c, "data.bin", data)
            self.assertEqual(
                self.stored_file(c.client_id, "data.bin").read_bytes(), data)
            record = self.server.registry.get_file(c.client_id, "data.bin")
            self.assertFalse(record.verified)

            ack = c.crc_request(QC.CRC_OK, "data.bin")
            self.assertEqual(ack.code, RC.ACK)
            self.assertEqual(ack.payload, c.client_id)
        record = self.server.registry.get_file(c.client_id, "data.bin")
        self.assertTrue(record.verified)

    def test_packet_size_not_multiple_of_aes_block(self):
        data = sample_data(10_000)
        with self.client() as c:
            c.setup(self.unique_name())
            self.assert_crc_response(c.send_file("odd.bin", data, 1001), c,
                                     "odd.bin", data)

    def test_single_packet_and_empty_file(self):
        for name, data in (("one.bin", sample_data(500)), ("empty.bin", b"")):
            with self.subTest(name=name), self.client() as c:
                c.setup(f"{self.unique_name()} {name}")
                self.assert_crc_response(c.send_file(name, data, 1 << 20),
                                         c, name, data)

    def test_retry_then_ok(self):
        data = sample_data(5000)
        with self.client() as c:
            c.setup(self.unique_name())
            c.send_file("retry.bin", data)
            self.assertIsNone(c.crc_request(QC.CRC_RETRY, "retry.bin"))
            response = c.send_file("retry.bin", data)  # re-send
            self.assert_crc_response(response, c, "retry.bin", data)
            self.assertEqual(c.crc_request(QC.CRC_OK, "retry.bin").code,
                             RC.ACK)

    def test_abort_after_failures(self):
        with self.client() as c:
            c.setup(self.unique_name())
            c.send_file("abort.bin", sample_data(100))
            self.assertEqual(c.crc_request(QC.CRC_ABORT, "abort.bin").code,
                             RC.ACK)
            record = self.server.registry.get_file(c.client_id, "abort.bin")
        self.assertFalse(record.verified)

    def test_crc_for_unknown_file(self):
        with self.client() as c:
            c.setup(self.unique_name())
            self.assertEqual(c.crc_request(QC.CRC_OK, "never-sent").code,
                             RC.GENERAL_ERROR)

    def test_reconnect_then_send_file(self):
        name = self.unique_name()
        with self.client() as c:
            c.setup(name)
        with self.client() as c2:
            c2.client_id, c2.rsa_key = c.client_id, c.rsa_key
            c2.decrypt_aes_key(c2.reconnect(name))
            data = sample_data(3000)
            self.assert_crc_response(c2.send_file("again.bin", data), c2,
                                     "again.bin", data)

    def test_wrong_aes_key(self):
        with self.client() as c:
            c.setup(self.unique_name())
            response = c.send_file("bad.bin", sample_data(1000),
                                   key=bytes([7]) * 32)
            self.assertEqual(response.code, RC.GENERAL_ERROR)
            self.assertFalse(self.stored_file(c.client_id, "bad.bin").exists())
            # the stream is still in sync - the connection keeps working
            data = sample_data(1000)
            self.assert_crc_response(c.send_file("good.bin", data), c,
                                     "good.bin", data)

    def test_no_temp_files_left_behind(self):
        with self.client() as c:
            c.setup(self.unique_name())
            c.send_file("x.bin", sample_data(100))
            c.send_file("y.bin", sample_data(100), key=bytes(32))
        self.assertEqual(list(self.files_dir.rglob("*.part")), [])


class TestFileTransferSecurity(ServerTestCase):
    def assert_closed_with_error(self, client):
        self.assertEqual(client.receive().code, RC.GENERAL_ERROR)
        try:
            self.assertEqual(client.sock.recv(1), b"")
        except ConnectionResetError:
            pass  # also a close (see TestRobustness)

    def test_file_without_key_exchange(self):
        with self.client() as c:
            c.register(self.unique_name())  # registered, but no AES key
            c.aes_key = bytes(32)
            c.send_file_packets("x.bin", sample_data(100))
            self.assert_closed_with_error(c)

    def test_file_with_another_clients_id(self):
        with self.client() as victim:
            victim.setup(self.unique_name() + " victim")
        with self.client() as attacker:
            attacker.setup(self.unique_name() + " attacker")
            attacker.client_id = victim.client_id  # impersonation attempt
            attacker.send_file_packets("x.bin", sample_data(100))
            self.assert_closed_with_error(attacker)
        self.assertIsNone(
            self.server.registry.get_file(victim.client_id, "x.bin"))

    def test_packet_out_of_order(self):
        with self.client() as c:
            c.setup(self.unique_name())
            payload = p.build_file_payload(32, 20, 2, 2, "a.bin", bytes(16))
            c.send(QC.SEND_FILE, payload)
            self.assert_closed_with_error(c)

    def test_content_larger_than_declared(self):
        with self.client() as c:
            c.setup(self.unique_name())
            payload = p.build_file_payload(16, 10, 1, 1, "a.bin", bytes(32))
            c.send(QC.SEND_FILE, payload)
            self.assert_closed_with_error(c)

    def test_inconsistent_sizes(self):
        with self.client() as c:
            c.setup(self.unique_name())
            # 1000 plaintext bytes cannot encrypt to 16 bytes
            payload = p.build_file_payload(16, 1000, 1, 1, "a.bin",
                                           bytes(16))
            c.send(QC.SEND_FILE, payload)
            self.assert_closed_with_error(c)

    def test_path_traversal_stays_inside_client_dir(self):
        data = sample_data(100)
        evil_names = ("../../escape.bin", r"..\..\escape.bin",
                      r"C:\Windows\escape.bin", "/etc/escape.bin")
        for index, evil in enumerate(evil_names):
            with self.subTest(name=evil), self.client() as c:
                c.setup(f"{self.unique_name()} {index}")
                self.assertEqual(c.send_file(evil, data).code, RC.FILE_CRC)
                stored = self.files_dir / c.client_id.hex() / "escape.bin"
                self.assertEqual(stored.read_bytes(), data)
        outside = [f for f in self.files_dir.parent.rglob("escape.bin")
                   if self.files_dir not in f.parents]
        self.assertEqual(outside, [])

    def test_ordinary_punctuation_is_allowed(self):
        for index, name in enumerate(("report#2.bin", "a,b!c&d.bin",
                                      "it's (final) v1.2.txt")):
            data = sample_data(300)
            with self.subTest(name=name), self.client() as c:
                c.setup(f"{self.unique_name()} {index}")
                self.assertEqual(c.send_file(name, data).code, RC.FILE_CRC)
                stored = self.files_dir / c.client_id.hex() / name
                self.assertEqual(stored.read_bytes(), data)

    def test_name_too_long_to_store_is_rejected_cleanly(self):
        long_name = "n" * 240 + ".bin"  # fits the protocol, not PathName
        with self.client() as c:
            c.setup(self.unique_name())
            c.send_file_packets(long_name, sample_data(100))
            self.assert_closed_with_error(c)
            client_dir = self.files_dir / c.client_id.hex()
        leftovers = list(client_dir.iterdir()) if client_dir.exists() else []
        self.assertEqual(leftovers, [], "nothing may be left on disk")

    def test_dangerous_names_rejected(self):
        for index, bad in enumerate(("CON", "nul.txt", "a|b", "a*b", "name.",
                                     "..", "a<b", 'a"b', "a?b", " lead",
                                     "trail ")):
            with self.subTest(name=bad), self.client() as c:
                c.setup(f"{self.unique_name()} {index}")
                c.send_file_packets(bad, sample_data(100))
                self.assert_closed_with_error(c)


class TestConcurrency(ServerTestCase):
    CLIENTS = 8

    def test_many_clients_in_parallel(self):
        errors = []

        def one_client(index: int) -> None:
            try:
                data = sample_data(20_000 + index)
                name = f"f{index}.bin"
                with self.client() as c:
                    c.setup(f"{self.unique_name()} {index}")
                    crc = parse_crc(c.send_file(name, data, 1000))[3]
                    if crc != checksum.cksum(data):
                        errors.append(f"client {index}: bad crc")
                    if c.crc_request(QC.CRC_OK, name).code != RC.ACK:
                        errors.append(f"client {index}: no ack")
            except Exception as err:  # collected and reported below
                errors.append(f"client {index}: {err!r}")

        threads = [threading.Thread(target=one_client, args=(i,))
                   for i in range(self.CLIENTS)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=60)
        self.assertEqual(errors, [])

    def test_idle_client_does_not_block_others(self):
        idle = socket.create_connection(("127.0.0.1", self.server.port))
        try:
            with self.client() as c:  # served while `idle` sends nothing
                c.setup(self.unique_name())
                self.assertIsNotNone(c.aes_key)
        finally:
            idle.close()


if __name__ == "__main__":
    unittest.main()
