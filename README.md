# Encrypted File Transfer

A client-server system for sending files securely over TCP.
The **server** is written in Python and the **client** in C++20. The two
sides talk through a custom binary protocol: they exchange keys with RSA,
encrypt the file with AES-256, and check its integrity with a CRC checksum.

Built as the final project of the *Defensive Systems Programming* course
(20937) at the Open University of Israel. The code is written defensively:
every field that arrives from the network is checked before it is used.

---

## Features

- **Key exchange.** The client generates an RSA-1024 key pair. The server
  replies with a fresh AES-256 session key, encrypted with the client's
  public key (OAEP).
- **Encrypted transfer.** The file is encrypted with AES-256-CBC and sent in
  64 KB packets. Both sides encrypt and decrypt as a stream, so a large
  file is never loaded into memory all at once.
- **Integrity check.** Both sides compute a POSIX `cksum` CRC-32. If the
  values differ, the file is resent up to 3 times.
- **Reconnection.** The client saves its identity (`me.info`, `priv.key`).
  On later runs it signs in again instead of registering from scratch.
- **Persistence.** The server keeps clients and files in SQLite
  (`defensive.db`), so registered clients can still reconnect after the
  server restarts.
- **Concurrency.** Each client is handled on its own thread, up to 64 at
  once, with an idle timeout so a silent client cannot block a slot
  forever.
- **Defensive input handling:**
  - The declared payload size is checked before any of it is read.
  - Strings must be null-terminated.
  - Packets must arrive in order.
  - File names are sanitized, which blocks path traversal and Windows
    reserved names.
  - A received file is written to a temporary file and renamed only
    after it arrives complete.
  - All SQL is parameterized.

## Architecture

```
┌──────────────────────┐          TCP, binary protocol         ┌───────────────────────┐
│  C++ client          │  ───── 825 register ───────────────▶  │  Python server        │
│  (Crypto++, Winsock) │  ◀──── 1600 client id ─────────────   │  (PyCryptodome,       │
│                      │  ───── 826 RSA public key ─────────▶  │   sqlite3, threads)   │
│  transfer.json       │  ◀──── 1602 AES key (RSA-wrapped) ─   │                       │
│  me.info / priv.key  │  ───── 828 file packets (AES) ─────▶  │  port.info            │
│                      │  ◀──── 1603 CRC ───────────────────   │  defensive.db         │
│                      │  ───── 900 CRC OK / 901 / 902 ─────▶  │  received_files/      │
│                      │  ◀──── 1604 ACK ───────────────────   │                       │
└──────────────────────┘                                       └───────────────────────┘
```

## Protocol

All numbers are little-endian. Name fields are 255 bytes and
null-terminated.

| Header           | Fields                                                           | Size     |
|------------------|------------------------------------------------------------------|----------|
| Request          | Client ID (16) · Version (1) · Code (2) · Payload size (4)        | 23 bytes |
| Response         | Version (1) · Code (2) · Payload size (4)                         | 7 bytes  |

| Request | Meaning              | Response | Meaning                          |
|---------|----------------------|----------|----------------------------------|
| 825     | Register             | 1600     | Registration succeeded           |
| 826     | Send public key      | 1601     | Registration failed              |
| 827     | Reconnect            | 1602     | Encrypted AES key                |
| 828     | Send file (packet)   | 1603     | File received, CRC attached      |
| 900     | CRC OK               | 1604     | Acknowledged                     |
| 901     | CRC wrong, resending | 1605     | Reconnected, new AES key         |
| 902     | CRC wrong, giving up | 1606     | Reconnect rejected               |
|         |                      | 1607     | General error                    |

## Project structure

```
server/             Python server
  server.py           entry point: accepts connections, one thread per client
  session.py          per-connection request handling
  transfer.py         receiving, decrypting and storing files
  protocol.py         wire format: headers, payloads, codes
  encryption.py       RSA / AES helpers (PyCryptodome)
  checksum.py         POSIX cksum (CRC-32)
  clients.py          in-memory client registry, written through to the DB
  database.py         SQLite storage (defensive.db)
  records.py          client and file records
  network.py          socket helpers
  config.py           reads port.info
client/             C++20 client (Visual Studio project)
  src/                Client, Connection, Protocol, Encryption, Checksum,
                      Config, Identity, Json, main
  transfer.json.example
tests/
  python/             unit and integration tests for the server, plus an
                      end-to-end run of the real client
  cpp/                unit tests for the client
  interop/            tool that checks the two crypto implementations agree
docs/
  Q2_vulnerability_report.pdf   security analysis of the protocol (Hebrew)
```

## Getting started

### Requirements

- Windows 10 or 11
- Python 3.12 with [PyCryptodome](https://pypi.org/project/pycryptodome/)
- Visual Studio 2026 (toolset v145) with the C++ desktop workload
- [Crypto++](https://cryptopp.com/), installed through
  [vcpkg](https://vcpkg.io/):
  `vcpkg install cryptopp:x64-windows` and `vcpkg integrate install`

### Run the server

```bat
cd server
py -3.12 -m pip install pycryptodome
py -3.12 server.py
```

The server reads its port from `port.info`. If the file is missing or
invalid, it uses port 1369. Received files are saved under
`server/received_files/<client-id>/`.

### Build and run the client

1. Open `client/Client.vcxproj` in Visual Studio, choose **Release | x64**,
   and build it. The output is `client/bin/Release/client.exe`.
2. Copy `transfer.json.example` to `transfer.json` next to `client.exe`,
   then edit it:

   ```json
   {
     "server": {
       "ip": "127.0.0.1",
       "port": 1265,
       "client": "Alice",
       "file": "photo.bin"
     }
   }
   ```

3. Run `client.exe`. The first run registers the client and creates
   `me.info` and `priv.key`. Later runs reconnect with that saved identity.
   You can also give the file to send on the command line instead:
   `client.exe path\to\file`.

## Tests

```bat
:: Python - server, protocol, crypto, database and end-to-end
py -3.12 -m unittest discover -s tests/python -v

:: C++ - build tests/cpp/ClientTests.vcxproj, then run
tests\cpp\bin\Release\client_tests.exe
```

The end-to-end tests run the Debug build of the client
(`client/bin/Debug/client.exe`). If it has not been built, they are
skipped.

The suite has 85 Python tests and 97 C++ tests. They cover the following:

- Encoding of every message.
- Crypto that matches across the two languages.
- Files of 0 B, 100 KB and 10 MB.
- The resend-on-CRC-failure flow.
- Malformed and hostile input: oversized payloads, missing terminators,
  path traversal, impersonation and out-of-order packets.
- Persistence across a server restart.
- Many clients at once.

Linting: the Python code passes both `flake8` and `ruff`. The C++ code
builds with no warnings, and the MSVC `/analyze` static analyzer reports
no findings.

## Security notes

The protocol is fixed by the assignment and has known weaknesses on
purpose:

- The server's identity is never authenticated.
- The AES IV is all zeros.
- There is no MAC, and CRC is not a cryptographic integrity check.
- The RSA key is only 1024 bits.

The implementation adds what defenses it can without changing the
protocol. A full analysis is in
[`docs/Q2_vulnerability_report.pdf`](docs/Q2_vulnerability_report.pdf)
(Hebrew). It covers 15 vulnerabilities, each with a CWE class, an attack
scenario, a DREAD risk score and a fix.
