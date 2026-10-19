"""
A minimal Python client that speaks the protocol, used to test the server
before the C++ client exists. Can also be run by hand against a running
server for a quick demo:

    py -3.12 tests/python/fake_client.py [port] [name]
"""

import socket
import sys
from dataclasses import dataclass
from pathlib import Path

from Crypto.Cipher import PKCS1_OAEP
from Crypto.PublicKey import RSA

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "server"))

import checksum  # noqa: E402
import encryption  # noqa: E402
import protocol as p  # noqa: E402
from network import recv_exact  # noqa: E402

CLIENT_VERSION = 3
CRYPTOPP_PUBLIC_EXPONENT = 17  # gives a 160-byte public key, like Crypto++


@dataclass
class Response:
    code: int
    payload: bytes


class FakeClient:
    def __init__(self, port: int, host: str = "127.0.0.1") -> None:
        self.sock = socket.create_connection((host, port), timeout=10)
        self.client_id = bytes(p.CLIENT_ID_SIZE)
        self.rsa_key: RSA.RsaKey | None = None
        self.aes_key: bytes | None = None

    def __enter__(self) -> "FakeClient":
        return self

    def __exit__(self, *_) -> None:
        self.sock.close()

    # ---- low level ------------------------------------------------------

    def send(self, code: int, payload: bytes = b"",
             client_id: bytes | None = None) -> None:
        cid = self.client_id if client_id is None else client_id
        self.sock.sendall(p.build_request(cid, CLIENT_VERSION, code, payload))

    def receive(self) -> Response:
        header = p.parse_response_header(
            recv_exact(self.sock, p.RESPONSE_HEADER_SIZE))
        assert header.version == p.SERVER_VERSION
        return Response(header.code,
                        recv_exact(self.sock, header.payload_size))

    def request(self, code: int, payload: bytes = b"") -> Response:
        self.send(code, payload)
        return self.receive()

    # ---- protocol steps ---------------------------------------------------

    def register(self, name: str) -> Response:
        response = self.request(p.RequestCode.REGISTER,
                                p.encode_string(name))
        if response.code == p.ResponseCode.REGISTER_OK:
            self.client_id = response.payload
        return response

    def send_public_key(self, name: str) -> Response:
        if self.rsa_key is None:
            self.rsa_key = RSA.generate(1024, e=CRYPTOPP_PUBLIC_EXPONENT)
        public_der = self.rsa_key.public_key().export_key("DER")
        return self.request(p.RequestCode.SEND_PUBLIC_KEY,
                            p.encode_string(name) + public_der)

    def reconnect(self, name: str) -> Response:
        return self.request(p.RequestCode.RECONNECT, p.encode_string(name))

    def decrypt_aes_key(self, response: Response) -> bytes:
        """Extract and decrypt the AES key from a 1602 / 1605 response."""
        encrypted = response.payload[p.CLIENT_ID_SIZE:]
        self.aes_key = PKCS1_OAEP.new(self.rsa_key).decrypt(encrypted)
        return self.aes_key

    def setup(self, name: str) -> None:
        """Register + key exchange, ready to send files."""
        assert self.register(name).code == p.ResponseCode.REGISTER_OK
        self.decrypt_aes_key(self.send_public_key(name))

    def send_file_packets(self, file_name: str, data: bytes,
                          packet_size: int = 4096,
                          key: bytes | None = None) -> None:
        """Encrypt and send a file as 828 packets (no response read)."""
        cipher = encryption.aes_encrypt(key or self.aes_key, data)
        chunks = [cipher[i:i + packet_size]
                  for i in range(0, len(cipher), packet_size)]
        for number, chunk in enumerate(chunks, start=1):
            self.send(p.RequestCode.SEND_FILE, p.build_file_payload(
                len(cipher), len(data), number, len(chunks), file_name,
                chunk))

    def send_file(self, file_name: str, data: bytes,
                  packet_size: int = 4096,
                  key: bytes | None = None) -> Response:
        """Send a file and return the server's response (1603 expected)."""
        self.send_file_packets(file_name, data, packet_size, key)
        return self.receive()

    def crc_request(self, code: int, file_name: str) -> Response | None:
        """900 / 902 get a 1604 response; 901 gets none."""
        self.send(code, p.encode_string(file_name))
        if code == p.RequestCode.CRC_RETRY:
            return None
        return self.receive()


def demo(port: int, name: str, file_path: Path | None = None) -> None:
    with FakeClient(port) as client:
        response = client.register(name)
        if response.code != p.ResponseCode.REGISTER_OK:
            print(f"register -> {response.code} (name already taken?)")
            return
        print(f"register -> {response.code}, id = {client.client_id.hex()}")
        response = client.send_public_key(name)
        aes_key = client.decrypt_aes_key(response)
        print(f"public key -> {response.code}, AES key = {aes_key.hex()}")
        response = client.reconnect(name)
        aes_key = client.decrypt_aes_key(response)
        print(f"reconnect -> {response.code}, new AES key = {aes_key.hex()}")

        if file_path is None:
            return
        data = file_path.read_bytes()
        response = client.send_file(file_path.name, data)
        server_crc = int.from_bytes(response.payload[-4:], "little")
        local_crc = checksum.cksum(data)
        print(f"send file ({len(data)} bytes) -> {response.code}, "
              f"server cksum = {server_crc}, local cksum = {local_crc}")
        code = (p.RequestCode.CRC_OK if server_crc == local_crc
                else p.RequestCode.CRC_ABORT)
        print(f"crc {code} -> {client.crc_request(code, file_path.name).code}")


if __name__ == "__main__":
    demo(int(sys.argv[1]) if len(sys.argv) > 1 else 1369,
         sys.argv[2] if len(sys.argv) > 2 else "Demo User",
         Path(sys.argv[3]) if len(sys.argv) > 3 else None)
