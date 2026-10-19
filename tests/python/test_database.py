"""
Tests for the SQLite persistence (bonus question 3): server/database.py and
its integration with the registry and the running server.

Run:  py -3.12 -m unittest discover -s tests/python -v
"""

import logging
import sqlite3
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "server"))

import protocol as p  # noqa: E402
from clients import ClientRegistry  # noqa: E402
from database import Database, DatabaseError  # noqa: E402
from records import FileRecord  # noqa: E402
from fake_client import FakeClient  # noqa: E402
from server import Server  # noqa: E402

RC = p.ResponseCode
QC = p.RequestCode
PUBLIC_KEY = bytes(range(160))
AES_KEY = bytes(range(32))


class DatabaseTestCase(unittest.TestCase):
    def setUp(self):
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.db_path = self.tmp / "defensive.db"

    def open_db(self) -> Database:
        db = Database(self.db_path)
        self.addCleanup(db.close)
        return db


class TestSchema(DatabaseTestCase):
    def test_tables_and_columns_match_the_assignment(self):
        self.open_db()
        conn = sqlite3.connect(self.db_path)
        self.addCleanup(conn.close)
        columns = {
            table: [row[1] for row in
                    conn.execute(f"PRAGMA table_info({table})")]
            for table in ("clients", "files")}
        self.assertEqual(columns["clients"],
                         ["ID", "Name", "PublicKey", "LastSeen", "AESKey"])
        self.assertEqual(columns["files"],
                         ["ID", "FileName", "PathName", "Verified"])


class TestPersistence(DatabaseTestCase):
    def test_clients_and_files_survive_restart(self):
        registry = ClientRegistry(self.open_db())
        record = registry.register("Alice")
        registry.set_keys(record.client_id, PUBLIC_KEY, AES_KEY)
        registry.add_file(FileRecord(record.client_id, "a.bin",
                                     "received_files/x/a.bin"))
        registry.set_verified(record.client_id, "a.bin", True)

        restarted = ClientRegistry(self.open_db())  # "restart"
        loaded = restarted.get(record.client_id)
        self.assertEqual(loaded.name, "Alice")
        self.assertEqual(loaded.public_key, PUBLIC_KEY)
        self.assertEqual(loaded.aes_key, AES_KEY)
        self.assertIsNone(restarted.register("Alice"), "name still taken")
        file_record = restarted.get_file(record.client_id, "a.bin")
        self.assertEqual(file_record.path_name, "received_files/x/a.bin")
        self.assertTrue(file_record.verified)

    def test_reconnect_keeps_public_key(self):
        registry = ClientRegistry(self.open_db())
        record = registry.register("Bob")
        registry.set_keys(record.client_id, PUBLIC_KEY, AES_KEY)
        registry.set_keys(record.client_id, None, bytes(32))  # reconnect
        loaded = ClientRegistry(self.open_db()).get(record.client_id)
        self.assertEqual(loaded.public_key, PUBLIC_KEY)
        self.assertEqual(loaded.aes_key, bytes(32))

    def test_last_seen_is_updated(self):
        registry = ClientRegistry(self.open_db())
        record = registry.register("Carol")
        before = registry.get(record.client_id).last_seen
        registry.touch(record.client_id)
        loaded = ClientRegistry(self.open_db()).get(record.client_id)
        self.assertGreaterEqual(loaded.last_seen, before)

    def test_resent_file_replaces_row(self):
        registry = ClientRegistry(self.open_db())
        record = registry.register("Dave")
        for _ in range(3):
            registry.add_file(FileRecord(record.client_id, "f.bin", "p"))
        conn = sqlite3.connect(self.db_path)
        self.addCleanup(conn.close)
        self.assertEqual(
            conn.execute("SELECT COUNT(*) FROM files").fetchone()[0], 1)


class TestDatabaseSecurity(DatabaseTestCase):
    def test_sql_injection_name_is_stored_literally(self):
        evil = "x'); DROP TABLE clients; --"
        registry = ClientRegistry(self.open_db())
        record = registry.register(evil)
        loaded = ClientRegistry(self.open_db()).get(record.client_id)
        self.assertEqual(loaded.name, evil)  # table still exists

    def test_corrupt_database_file(self):
        self.db_path.write_bytes(b"this is not a database" * 100)
        with self.assertRaises(DatabaseError):
            Database(self.db_path)

    def test_tampered_rows_are_skipped(self):
        registry = ClientRegistry(self.open_db())
        good = registry.register("Good")
        conn = sqlite3.connect(self.db_path)
        with conn:
            # bypass the CHECK constraints the way an attacker editing the
            # file could, then insert broken rows
            conn.execute("PRAGMA ignore_check_constraints = ON")
            conn.execute("INSERT INTO clients VALUES (?, ?, NULL, ?, NULL)",
                         (b"short", "BadId", "2026-01-01T00:00:00"))
            conn.execute("INSERT INTO clients VALUES (?, ?, NULL, ?, NULL)",
                         (bytes(16), "Bad\nName", "2026-01-01T00:00:00"))
            conn.execute("INSERT INTO clients VALUES (?, ?, NULL, ?, NULL)",
                         (bytes([1]) * 16, "BadDate", "not a date"))
        conn.close()
        restarted = ClientRegistry(self.open_db())
        self.assertIsNotNone(restarted.get(good.client_id))
        self.assertIsNone(restarted.get(bytes(16)))
        self.assertIsNone(restarted.get(bytes([1]) * 16))


class TestServerRestart(DatabaseTestCase):
    """A registered client reconnects after the server restarted, without
    re-sending its RSA key (the goal of question 3)."""

    def start_server(self) -> Server:
        server = Server(0, host="127.0.0.1",
                        files_dir=self.tmp / "received_files",
                        database=self.open_db())
        server.start()
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(server.stop)
        return server

    def test_reconnect_after_restart(self):
        server = self.start_server()
        with FakeClient(server.port) as c:
            c.setup("Persistent Pat")
            c.send_file("a.bin", b"hello" * 1000)
            self.assertEqual(c.crc_request(QC.CRC_OK, "a.bin").code, RC.ACK)
        server.stop()

        server = self.start_server()  # new process state, same database
        with FakeClient(server.port) as c2:
            c2.client_id, c2.rsa_key = c.client_id, c.rsa_key
            response = c2.reconnect("Persistent Pat")
            self.assertEqual(response.code, RC.RECONNECT_OK)
            c2.decrypt_aes_key(response)
            self.assertEqual(c2.send_file("b.bin", b"x" * 100).code,
                             RC.FILE_CRC)
        old_file = server.registry.get_file(c.client_id, "a.bin")
        self.assertTrue(old_file.verified)


if __name__ == "__main__":
    unittest.main()
