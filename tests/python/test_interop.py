"""
Cross-language test: the C++ client crypto (via tests/interop/interop_tool.exe)
against the Python server crypto, on real keys and a ~100 KB binary file.

Build the tool first (VS or MSBuild: tests/interop/InteropTool.vcxproj).
The test is skipped if the executable does not exist.

Run:  py -3.12 -m unittest discover -s tests/python -v
"""

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "server"))

import checksum  # noqa: E402
import encryption as enc  # noqa: E402

TOOL = ROOT / "tests" / "interop" / "bin" / "Debug" / "interop_tool.exe"
FILE_SIZE = 100 * 1024


def run_tool(*args: str) -> str:
    result = subprocess.run([str(TOOL), *args], check=True,
                            capture_output=True, text=True)
    return result.stdout


@unittest.skipUnless(TOOL.exists(), f"{TOOL.name} not built")
class TestInterop(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)

    def path(self, name: str) -> str:
        return str(self.tmp / name)

    def test_full_key_exchange_and_file_transfer(self):
        # 1. Client (C++) generates an RSA key pair.
        run_tool("genkey", self.path("public.der"), self.path("private.b64"))
        public_der = Path(self.path("public.der")).read_bytes()
        self.assertEqual(len(public_der), 160)
        enc.load_public_key(public_der)  # server accepts the Crypto++ key

        # 2. Server (Python) encrypts a fresh AES key with that public key.
        aes_key = enc.generate_aes_key()
        Path(self.path("aes.enc")).write_bytes(
            enc.rsa_encrypt(public_der, aes_key))

        # 3. Client (C++) decrypts the AES key with its private key.
        run_tool("decrypt-key", self.path("private.b64"),
                 self.path("aes.enc"), self.path("aes.key"))
        self.assertEqual(Path(self.path("aes.key")).read_bytes(), aes_key)

        # 4. Client (C++) encrypts a binary file; server (Python) decrypts it.
        plain = bytes((i * 131 + 17) & 0xFF for i in range(FILE_SIZE))
        Path(self.path("file.bin")).write_bytes(plain)
        run_tool("encrypt", self.path("aes.key"), self.path("file.bin"),
                 self.path("file.enc"))
        cipher = Path(self.path("file.enc")).read_bytes()
        self.assertEqual(len(cipher), enc.encrypted_size(FILE_SIZE))
        self.assertEqual(enc.aes_decrypt(aes_key, cipher), plain)

        # 5. Both sides compute the same cksum (and match the real command).
        client_crc = int(run_tool("cksum", self.path("file.bin")))
        self.assertEqual(client_crc, checksum.cksum(plain))
        if shutil.which("cksum"):
            output = subprocess.run(["cksum", self.path("file.bin")],
                                    check=True, capture_output=True,
                                    text=True).stdout
            self.assertEqual(int(output.split()[0]), client_crc)


if __name__ == "__main__":
    unittest.main()
