// interop_tool.cpp
// Command-line wrapper around the client's crypto code, driven by
// tests/python/test_interop.py to prove that the C++ client and the Python
// server interoperate on real keys and data.
//
//   interop_tool genkey      <public.der> <private.b64>
//   interop_tool decrypt-key <private.b64> <encrypted.bin> <out.bin>
//   interop_tool encrypt     <aes_key.bin> <plain_file> <cipher_file>
//   interop_tool cksum       <file>

#include "Checksum.h"
#include "Encryption.h"

#include <exception>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <vector>

using namespace encryption;

namespace {

constexpr size_t CHUNK_SIZE = 4096;

Bytes readFile(const std::string& path)
{
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        throw std::runtime_error("cannot open " + path);
    }
    return Bytes(std::istreambuf_iterator<char>(in), {});
}

void writeFile(const std::string& path, ByteView data)
{
    std::ofstream out(path, std::ios::binary);
    out.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    if (!out) {
        throw std::runtime_error("cannot write " + path);
    }
}

void writeText(const std::string& path, const std::string& text)
{
    std::ofstream out(path);
    out << text;
}

std::string readText(const std::string& path)
{
    std::ifstream in(path);
    return std::string(std::istreambuf_iterator<char>(in), {});
}

}  // namespace

int main(int argc, char** argv)
{
    try {
        const std::vector<std::string> args(argv + 1, argv + argc);
        if (args.size() == 3 && args[0] == "genkey") {
            const RsaPrivateKey key = RsaPrivateKey::generate();
            writeFile(args[1], key.publicKeyDer());
            writeText(args[2], key.toBase64());
        } else if (args.size() == 4 && args[0] == "decrypt-key") {
            const RsaPrivateKey key = RsaPrivateKey::fromBase64(readText(args[1]));
            writeFile(args[3], key.decrypt(readFile(args[2])));
        } else if (args.size() == 4 && args[0] == "encrypt") {
            const Bytes plain = readFile(args[2]);
            AesStreamEncryptor encryptor(readFile(args[1]));
            Bytes cipher;
            const ByteView view(plain);
            for (size_t offset = 0; offset < view.size(); offset += CHUNK_SIZE) {
                const Bytes part = encryptor.update(
                    view.subspan(offset, std::min(CHUNK_SIZE, view.size() - offset)));
                cipher.insert(cipher.end(), part.begin(), part.end());
            }
            const Bytes last = encryptor.finish();
            cipher.insert(cipher.end(), last.begin(), last.end());
            writeFile(args[3], cipher);
        } else if (args.size() == 2 && args[0] == "cksum") {
            std::cout << cksum(readFile(args[1])) << '\n';
        } else {
            std::cerr << "usage: see comment at top of interop_tool.cpp\n";
            return 2;
        }
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << '\n';
        return 1;
    }
}
