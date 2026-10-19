"""
End-to-end tests: the real C++ client (client/bin/Debug/client.exe) against
the real Python server, over TCP. Skipped if client.exe is not built.

The client is copied into a temporary directory whose name contains Hebrew,
like the real project path, to check Unicode path handling.

Run:  py -3.12 -m unittest discover -s tests/python -v
"""

import json
import logging
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "server"))

import protocol as p  # noqa: E402
import transfer  # noqa: E402
from database import Database  # noqa: E402
from network import recv_exact  # noqa: E402
from server import Server  # noqa: E402

CLIENT_EXE = ROOT / "client" / "bin" / "Debug" / "client.exe"
CLIENT_TIMEOUT = 120
FILE_SIZE = 100 * 1024
ERROR_MESSAGE = "server responded with an error"


def start_server(files_dir: Path, database: Database | None = None
                 ) -> tuple[Server, threading.Thread]:
    server = Server(0, host="127.0.0.1", files_dir=files_dir,
                    database=database)
    server.start()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


class WrongCksum(transfer.Cksum):
    """Makes the server report a wrong checksum (to test 901/902)."""

    def value(self) -> int:
        return (super().value() + 1) & 0xFFFFFFFF


@unittest.skipUnless(CLIENT_EXE.exists(), "client.exe not built")
class ClientEndToEnd(unittest.TestCase):
    def setUp(self):
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)
        tmp = tempfile.TemporaryDirectory(prefix="e2e_שלום_")
        self.addCleanup(tmp.cleanup)
        self.client_dir = Path(tmp.name) / "client"
        self.client_dir.mkdir()
        shutil.copy2(CLIENT_EXE, self.client_dir)
        self.files_dir = Path(tmp.name) / "received_files"
        self.data = bytes((i * 131 + 17) & 0xFF for i in range(FILE_SIZE))
        (self.client_dir / "data.bin").write_bytes(self.data)
        self.server = None

    def tearDown(self):
        self.stop_server()

    # ---- helpers ------------------------------------------------------

    def run_server(self, with_database: bool = False):
        database = None
        if with_database:
            database = Database(self.files_dir.parent / "defensive.db")
            self.addCleanup(database.close)
        self.server, self.thread = start_server(self.files_dir, database)
        return self.server

    def stop_server(self):
        if self.server is not None:
            self.server.stop()
            self.thread.join(timeout=5)
            self.server = None

    def write_config(self, port: int, name: str = "E2E Tester",
                     file: str | None = "data.bin") -> None:
        server = {"ip": "127.0.0.1", "port": port, "client": name}
        if file is not None:
            server["file"] = file
        (self.client_dir / "transfer.json").write_text(
            json.dumps({"server": server}), encoding="utf-8")

    def run_client(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [str(self.client_dir / "client.exe"), *args],
            cwd=self.client_dir.parent, capture_output=True,
            timeout=CLIENT_TIMEOUT, encoding="utf-8", errors="replace")

    def assert_file_stored(self, client_id: bytes):
        stored = self.files_dir / client_id.hex() / "data.bin"
        self.assertEqual(stored.read_bytes(), self.data)
        record = self.server.registry.get_file(client_id, "data.bin")
        self.assertTrue(record.verified)

    def client_id(self) -> bytes:
        lines = (self.client_dir / "me.info").read_text().splitlines()
        return bytes.fromhex(lines[1])

    # ---- tests --------------------------------------------------------

    def test_register_then_reconnect(self):
        server = self.run_server()
        self.write_config(server.port)

        first = self.run_client()
        self.assertEqual(first.returncode, 0, first.stdout + first.stderr)
        self.assertIn("registered (1600)", first.stdout)
        self.assertIn("CRC verified (900)", first.stdout)

        me_info = (self.client_dir / "me.info").read_text().splitlines()
        self.assertEqual(me_info[0], "E2E Tester")
        self.assertEqual(len(me_info[1]), 32)
        priv_key = (self.client_dir / "priv.key").read_text().strip()
        self.assertEqual(me_info[2], priv_key)
        self.assert_file_stored(self.client_id())

        second = self.run_client()
        self.assertEqual(second.returncode, 0, second.stdout + second.stderr)
        self.assertIn("reconnected (1605)", second.stdout)
        self.assertNotIn("registering", second.stdout)
        self.assertEqual(
            (self.client_dir / "priv.key").read_text().strip(), priv_key,
            "RSA keys must not be regenerated on reconnect")

    def test_server_restart_forgets_client_then_reregister(self):
        server = self.run_server()
        self.write_config(server.port)
        self.assertEqual(self.run_client().returncode, 0)
        old_id = self.client_id()

        self.stop_server()  # no database yet: the new server knows nobody
        server = self.run_server()
        self.write_config(server.port)
        result = self.run_client()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("reconnect rejected (1606)", result.stdout)
        self.assertIn("registered (1600)", result.stdout)
        self.assertNotEqual(self.client_id(), old_id)
        self.assert_file_stored(self.client_id())

    def test_server_restart_with_database_reconnects(self):
        server = self.run_server(with_database=True)
        self.write_config(server.port)
        self.assertEqual(self.run_client().returncode, 0)
        client_id = self.client_id()
        priv_key = (self.client_dir / "priv.key").read_text()

        self.stop_server()
        server = self.run_server(with_database=True)  # loads defensive.db
        self.write_config(server.port)
        result = self.run_client()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("reconnected (1605)", result.stdout)
        self.assertNotIn("registering", result.stdout)
        self.assertEqual(self.client_id(), client_id)
        self.assertEqual((self.client_dir / "priv.key").read_text(),
                         priv_key, "no new RSA keys after a server restart")
        self.assert_file_stored(client_id)

    def test_transfer_json_in_working_directory(self):
        server = self.run_server()
        self.write_config(server.port, file=str(self.client_dir / "data.bin"))
        work_dir = self.client_dir.parent
        (self.client_dir / "transfer.json").replace(work_dir / "transfer.json")
        self.addCleanup((work_dir / "transfer.json").unlink, missing_ok=True)
        result = self.run_client()  # cwd = work_dir (see run_client)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assert_file_stored(self.client_id())

    def test_file_from_command_line(self):
        server = self.run_server()
        self.write_config(server.port, file=None)
        result = self.run_client(str(self.client_dir / "data.bin"))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assert_file_stored(self.client_id())

    def test_wrong_crc_resends_three_times_then_aborts(self):
        server = self.run_server()
        self.write_config(server.port)
        with mock.patch.object(transfer, "Cksum", WrongCksum):
            result = self.run_client()
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout.count("asking to re-send (901)"), 3)
        self.assertIn("aborting (902)", result.stdout)
        self.assertIn("Fatal:", result.stderr)
        record = server.registry.get_file(self.client_id(), "data.bin")
        self.assertFalse(record.verified)

    def test_server_error_retries_then_fatal(self):
        listener = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(listener.close)
        requests = []

        def always_error():
            for _ in range(4):  # 1 attempt + 3 retries
                conn, _ = listener.accept()
                with conn:
                    header = p.parse_request_header(
                        recv_exact(conn, p.REQUEST_HEADER_SIZE))
                    recv_exact(conn, header.payload_size)
                    requests.append(header.code)
                    conn.sendall(p.build_response(RC_GENERAL_ERROR))

        thread = threading.Thread(target=always_error, daemon=True)
        thread.start()
        self.write_config(listener.getsockname()[1])
        result = self.run_client()
        thread.join(timeout=10)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout.count(ERROR_MESSAGE), 4)
        self.assertIn("Fatal: giving up after 4 attempts", result.stderr)
        self.assertEqual(requests, [p.RequestCode.REGISTER] * 4)

    def test_no_server_running(self):
        listener = socket.create_server(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        listener.close()  # nothing listens on this port now
        self.write_config(port)
        result = self.run_client()
        self.assertEqual(result.returncode, 1)
        self.assertIn("Fatal:", result.stderr)

    def test_bad_configuration_is_fatal_not_crash(self):
        cases = {
            "missing transfer.json": None,
            "invalid JSON": "{not json",
            "missing port": '{"server": {"ip": "127.0.0.1", "client": "x",'
                            ' "file": "data.bin"}}',
            "missing file": '{"server": {"ip": "127.0.0.1", "port": 1,'
                            ' "client": "x", "file": "nope.bin"}}',
        }
        for label, text in cases.items():
            with self.subTest(label):
                config = self.client_dir / "transfer.json"
                config.unlink(missing_ok=True)
                if text is not None:
                    config.write_text(text)
                result = self.run_client()
                self.assertEqual(result.returncode, 1)
                self.assertIn("Fatal:", result.stderr)

    def test_corrupted_me_info_is_fatal(self):
        server = self.run_server()
        self.write_config(server.port)
        (self.client_dir / "me.info").write_text("Name\nnot-a-uuid\nKEY\n")
        result = self.run_client()
        self.assertEqual(result.returncode, 1)
        self.assertIn("delete me.info", result.stderr)


RC_GENERAL_ERROR = p.ResponseCode.GENERAL_ERROR

if __name__ == "__main__":
    unittest.main()
