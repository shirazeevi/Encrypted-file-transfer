"""
Server-side cryptography (PyCryptodome).

- RSA-1024 with OAEP (SHA-1) - matches Crypto++'s RSAES_OAEP_SHA_Encryptor.
  Used to send the AES key to the client, encrypted with its public key.
- AES-256-CBC with an all-zero IV and PKCS#7 padding - matches Crypto++'s
  CBC_Mode + StreamTransformationFilter defaults. Used for file contents.

Note: the file is named encryption.py (not crypto.py) because on Windows a
local crypto.py would shadow PyCryptodome's `Crypto` package.
"""

from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad

AES_KEY_SIZE = 32         # 256 bits
AES_BLOCK_SIZE = AES.block_size  # 16
ZERO_IV = bytes(AES_BLOCK_SIZE)  # required by the assignment
RSA_KEY_BITS = 1024


class EncryptionError(Exception):
    """Raised on invalid keys or data that cannot be decrypted."""


# ---------------------------------------------------------------------------
# RSA
# ---------------------------------------------------------------------------

def load_public_key(der: bytes) -> RSA.RsaKey:
    """Parse and validate a client's public key (X.509 DER, 160 bytes)."""
    try:
        key = RSA.import_key(der)
    except (ValueError, IndexError, TypeError) as err:
        raise EncryptionError("invalid RSA public key") from err
    if key.has_private():
        raise EncryptionError("expected a public key, got a private key")
    if key.size_in_bits() != RSA_KEY_BITS:
        raise EncryptionError(f"RSA key must be {RSA_KEY_BITS} bits")
    return key


def rsa_encrypt(public_key_der: bytes, data: bytes) -> bytes:
    """Encrypt data (the AES key) with the client's public key."""
    cipher = PKCS1_OAEP.new(load_public_key(public_key_der))
    return cipher.encrypt(data)


# ---------------------------------------------------------------------------
# AES
# ---------------------------------------------------------------------------

def generate_aes_key() -> bytes:
    return get_random_bytes(AES_KEY_SIZE)


def _new_aes(key: bytes):
    if len(key) != AES_KEY_SIZE:
        raise EncryptionError(f"AES key must be {AES_KEY_SIZE} bytes")
    return AES.new(key, AES.MODE_CBC, iv=ZERO_IV)


def aes_encrypt(key: bytes, plaintext: bytes) -> bytes:
    """Encrypt a whole buffer (used by tests / test clients)."""
    return _new_aes(key).encrypt(pad(plaintext, AES_BLOCK_SIZE))


def aes_decrypt(key: bytes, ciphertext: bytes) -> bytes:
    """Decrypt a whole buffer."""
    decryptor = AesStreamDecryptor(key)
    return decryptor.update(ciphertext) + decryptor.finish()


class AesStreamDecryptor:
    """Decrypts AES-CBC data that arrives in chunks of any size (one chunk
    per network packet). The last block is held back until finish(),
    because only then do we know it carries the padding."""

    def __init__(self, key: bytes) -> None:
        self._cipher = _new_aes(key)
        self._pending = b""

    def update(self, chunk: bytes) -> bytes:
        data = self._pending + chunk
        # Keep at least one full block (plus any partial block) for later.
        ready = max(0, (len(data) - 1) // AES_BLOCK_SIZE) * AES_BLOCK_SIZE
        self._pending = data[ready:]
        return self._cipher.decrypt(data[:ready]) if ready else b""

    def finish(self) -> bytes:
        if len(self._pending) != AES_BLOCK_SIZE:
            raise EncryptionError("ciphertext length is not a multiple of "
                                  "the AES block size")
        last_block = self._cipher.decrypt(self._pending)
        self._pending = b""
        try:
            return unpad(last_block, AES_BLOCK_SIZE)
        except ValueError as err:
            raise EncryptionError("bad padding - wrong key or corrupted "
                                  "data") from err


def encrypted_size(plain_size: int) -> int:
    """Ciphertext size for a plaintext of plain_size bytes (PKCS#7 always
    adds 1..16 bytes)."""
    return (plain_size // AES_BLOCK_SIZE + 1) * AES_BLOCK_SIZE
