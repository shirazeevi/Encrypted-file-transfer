"""
Unit tests for server/checksum.py and server/encryption.py.

cksum reference values were produced by the real `cksum` command
(GNU coreutils). The AES known answer is shared with tests/cpp/test_crypto.cpp.

Run:  py -3.12 -m unittest discover -s tests/python -v
"""

import base64
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from Crypto.Cipher import PKCS1_OAEP
from Crypto.PublicKey import RSA

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "server"))

import checksum  # noqa: E402
import encryption as enc  # noqa: E402

COURSE_TABLE_FIRST = (0x00000000, 0x04C11DB7, 0x09823B6E, 0x0D4326D9)
COURSE_TABLE_LAST = 0xB1F740B4


class TestCksum(unittest.TestCase):
    def test_known_values(self):
        self.assertEqual(checksum.cksum(b""), 4294967295)
        self.assertEqual(checksum.cksum(b"123456789"), 930766865)

    def test_table_matches_course_code(self):
        self.assertEqual(checksum.CRC_TABLE[:4], COURSE_TABLE_FIRST)
        self.assertEqual(checksum.CRC_TABLE[255], COURSE_TABLE_LAST)

    def test_incremental_equals_one_shot(self):
        data = bytes((i * 31 + 7) & 0xFF for i in range(100_000))
        calc = checksum.Cksum()
        for offset in range(0, len(data), 4096):
            calc.update(data[offset:offset + 4096])
        self.assertEqual(calc.value(), checksum.cksum(data))

    @unittest.skipUnless(shutil.which("cksum"), "cksum command not found")
    def test_matches_linux_cksum_command(self):
        data = bytes(range(256)) * 400  # ~100 KB binary file
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "data.bin"
            path.write_bytes(data)
            output = subprocess.run(["cksum", str(path)], check=True,
                                    capture_output=True, text=True).stdout
        self.assertEqual(int(output.split()[0]), checksum.cksum(data))


class TestRsa(unittest.TestCase):
    # Crypto++ uses public exponent 17 by default, giving a 160-byte X.509
    # key. PyCryptodome's default (65537) would give 162 bytes.
    CRYPTOPP_PUBLIC_EXPONENT = 17

    @classmethod
    def setUpClass(cls):
        cls.private_key = RSA.generate(1024, e=cls.CRYPTOPP_PUBLIC_EXPONENT)
        cls.public_der = cls.private_key.public_key().export_key("DER")

    def test_public_key_is_160_bytes(self):
        self.assertEqual(len(self.public_der), 160)

    def test_encrypt_aes_key(self):
        aes_key = enc.generate_aes_key()
        encrypted = enc.rsa_encrypt(self.public_der, aes_key)
        self.assertEqual(len(encrypted), 128)
        decrypted = PKCS1_OAEP.new(self.private_key).decrypt(encrypted)
        self.assertEqual(decrypted, aes_key)

    def test_rejects_bad_keys(self):
        cases = {
            "garbage": bytes(160),
            "truncated": self.public_der[:-1],
            "private": self.private_key.export_key("DER"),
            "2048-bit": RSA.generate(2048).public_key().export_key("DER"),
        }
        for label, key in cases.items():
            with self.subTest(label), self.assertRaises(enc.EncryptionError):
                enc.load_public_key(key)


class TestAes(unittest.TestCase):
    KEY = bytes([0x11]) * 32

    def test_key_size(self):
        self.assertEqual(len(enc.generate_aes_key()), 32)
        with self.assertRaises(enc.EncryptionError):
            enc.aes_encrypt(bytes(16), b"x")

    def test_round_trip_sizes(self):
        for size in (0, 1, 15, 16, 17, 100_000):
            with self.subTest(size=size):
                plain = bytes([0x5A]) * size
                cipher = enc.aes_encrypt(self.KEY, plain)
                self.assertEqual(len(cipher), enc.encrypted_size(size))
                self.assertEqual(enc.aes_decrypt(self.KEY, cipher), plain)

    def test_known_answer_shared_with_cpp(self):
        cipher = enc.aes_encrypt(self.KEY, b"hello")
        self.assertEqual(base64.b64encode(cipher), b"YGiCj0acfzuA7Uf1lwpKKw==")

    def test_stream_decrypt_any_chunk_size(self):
        plain = bytes(range(256)) * 40
        cipher = enc.aes_encrypt(self.KEY, plain)
        for chunk_size in (1, 7, 16, 999, len(cipher)):
            with self.subTest(chunk_size=chunk_size):
                decryptor = enc.AesStreamDecryptor(self.KEY)
                out = b"".join(
                    decryptor.update(cipher[i:i + chunk_size])
                    for i in range(0, len(cipher), chunk_size))
                self.assertEqual(out + decryptor.finish(), plain)

    def test_rejects_bad_ciphertext(self):
        cipher = enc.aes_encrypt(self.KEY, b"some data")
        for label, bad in {"empty": b"", "partial block": cipher[:-1],
                           "wrong key padding": bytes(16)}.items():
            with self.subTest(label), self.assertRaises(enc.EncryptionError):
                enc.aes_decrypt(self.KEY, bad)


if __name__ == "__main__":
    unittest.main()
