"""
Integration tests: a real server on a free local port, driven by FakeClient
over real TCP connections.

Run:  py -3.12 -m unittest discover -s tests/python -v
"""

import logging
import socket
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "server"))

import config  # noqa: E402
import protocol as p  # noqa: E402
from fake_client import FakeClient  # noqa: E402
from server import Server  # noqa: E402

RC = p.ResponseCode
QC = p.RequestCode


class ServerTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        logging.disable(logging.CRITICAL)  # keep test output readable
        cls.files_tmp = tempfile.TemporaryDirectory()
        cls.files_dir = Path(cls.files_tmp.name) / "received_files"
        cls.server = Server(0, host="127.0.0.1", files_dir=cls.files_dir)
        cls.server.start()
        cls.thread = threading.Thread(target=cls.server.serve_forever,
                                      daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()
        cls.thread.join(timeout=5)
        cls.files_tmp.cleanup()
        logging.disable(logging.NOTSET)

    def client(self) -> FakeClient:
        return FakeClient(self.server.port)

    def unique_name(self) -> str:
        return self.id().rsplit(".", 1)[-1]


class TestRegistration(ServerTestCase):
    def test_register_success(self):
        with self.client() as c:
            response = c.register(self.unique_name())
        self.assertEqual(response.code, RC.REGISTER_OK)
        self.assertEqual(len(response.payload), 16)
        record = self.server.registry.get(response.payload)
        self.assertEqual(record.name, self.unique_name())

    def test_duplicate_name_fails(self):
        with self.client() as c:
            self.assertEqual(c.register(self.unique_name()).code,
                             RC.REGISTER_OK)
        with self.client() as c:
            response = c.register(self.unique_name())
        self.assertEqual(response.code, RC.REGISTER_FAILED)
        self.assertEqual(response.payload, b"")


class TestKeyExchange(ServerTestCase):
    def test_public_key_returns_encrypted_aes_key(self):
        name = self.unique_name()
        with self.client() as c:
            c.register(name)
            response = c.send_public_key(name)
            self.assertEqual(response.code, RC.AES_KEY)
            self.assertEqual(response.payload[:16], c.client_id)
            aes_key = c.decrypt_aes_key(response)
        self.assertEqual(len(aes_key), 32)
        record = self.server.registry.get(c.client_id)
        self.assertEqual(record.aes_key, aes_key)
        self.assertEqual(len(record.public_key), 160)

    def test_public_key_with_wrong_name_is_rejected(self):
        with self.client() as c:
            c.register(self.unique_name())
            self.assertEqual(c.send_public_key("someone else").code,
                             RC.GENERAL_ERROR)

    def test_invalid_public_key_is_rejected(self):
        name = self.unique_name()
        with self.client() as c:
            c.register(name)
            response = c.request(QC.SEND_PUBLIC_KEY,
                                 p.encode_string(name) + bytes(160))
            self.assertEqual(response.code, RC.GENERAL_ERROR)
            # connection is still usable after a rejected request
            self.assertEqual(c.send_public_key(name).code, RC.AES_KEY)


class TestReconnect(ServerTestCase):
    def test_reconnect_gets_new_key(self):
        name = self.unique_name()
        with self.client() as c:
            c.register(name)
            first_key = c.decrypt_aes_key(c.send_public_key(name))
        with self.client() as c2:  # new connection, same identity
            c2.client_id, c2.rsa_key = c.client_id, c.rsa_key
            response = c2.reconnect(name)
            self.assertEqual(response.code, RC.RECONNECT_OK)
            second_key = c2.decrypt_aes_key(response)
        self.assertEqual(len(second_key), 32)
        self.assertNotEqual(first_key, second_key)

    def test_unknown_client_is_rejected(self):
        with self.client() as c:
            c.client_id = bytes(range(16))
            response = c.reconnect(self.unique_name())
        self.assertEqual(response.code, RC.RECONNECT_REJECTED)
        self.assertEqual(response.payload, bytes(range(16)))

    def test_last_seen_cannot_be_updated_by_someone_else(self):
        name = self.unique_name()
        with self.client() as c:
            c.register(name)
        before = self.server.registry.get(c.client_id).last_seen
        with self.client() as attacker:  # knows the id, not the name
            attacker.client_id = c.client_id
            attacker.reconnect("wrong name")
            attacker.request(QC.CRC_OK, p.encode_string("x.bin"))
        after = self.server.registry.get(c.client_id).last_seen
        self.assertEqual(after, before)

    def test_client_without_public_key_is_rejected(self):
        name = self.unique_name()
        with self.client() as c:
            c.register(name)
            self.assertEqual(c.reconnect(name).code, RC.RECONNECT_REJECTED)


class TestRobustness(ServerTestCase):
    """Malformed input must never crash or hang the server."""

    def assert_closed_by_server(self, sock):
        """Closed = clean EOF, or a reset (Windows resets when the server
        closes with unread data still in its buffer)."""
        try:
            self.assertEqual(sock.recv(1), b"")
        except ConnectionResetError:
            pass

    def assert_server_alive(self):
        with self.client() as c:
            self.assertEqual(c.register(f"alive {self.id()}"[:200]).code,
                             RC.REGISTER_OK)

    def test_unknown_code(self):
        with self.client() as c:
            self.assertEqual(c.request(999, b"abc").code, RC.GENERAL_ERROR)
            self.assertEqual(c.register(self.unique_name()).code,
                             RC.REGISTER_OK)

    def test_name_without_terminator(self):
        with self.client() as c:
            self.assertEqual(c.request(QC.REGISTER, b"x" * 255).code,
                             RC.GENERAL_ERROR)

    def test_wrong_payload_size_closes_connection(self):
        with self.client() as c:
            c.send(QC.REGISTER, b"short\0")
            self.assertEqual(c.receive().code, RC.GENERAL_ERROR)
            self.assert_closed_by_server(c.sock)
        self.assert_server_alive()

    def test_huge_declared_payload_is_not_read(self):
        with self.client() as c:
            header = p.build_request(bytes(16), 3, 999)[:19]
            c.sock.sendall(header + (0xFFFFFFFF).to_bytes(4, "little"))
            # rejected immediately - the 4 GB payload is never waited for
            self.assertEqual(c.receive().code, RC.GENERAL_ERROR)
            self.assert_closed_by_server(c.sock)
        self.assert_server_alive()

    def test_disconnect_in_middle_of_header(self):
        sock = socket.create_connection(("127.0.0.1", self.server.port))
        sock.sendall(b"\x00" * 10)
        sock.close()
        self.assert_server_alive()

    def test_disconnect_in_middle_of_payload(self):
        sock = socket.create_connection(("127.0.0.1", self.server.port))
        header = p.build_request(bytes(16), 3, QC.REGISTER,
                                 p.encode_string("x"))[:23]
        sock.sendall(header + b"partial")
        sock.close()
        self.assert_server_alive()


class TestPortFile(unittest.TestCase):
    def setUp(self):
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "port.info"

    def test_valid_port(self):
        self.path.write_text("1234\n")
        self.assertEqual(config.read_port(self.path), 1234)

    def test_missing_file_uses_default(self):
        self.assertEqual(config.read_port(self.path), config.DEFAULT_PORT)

    def test_invalid_contents_use_default(self):
        for text in ("", "abc", "-5", "0", "70000", "12 34", "\xff"):
            with self.subTest(text=text):
                self.path.write_bytes(text.encode("latin-1"))
                self.assertEqual(config.read_port(self.path),
                                 config.DEFAULT_PORT)


if __name__ == "__main__":
    unittest.main()
