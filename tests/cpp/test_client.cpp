// test_client.cpp
// Unit tests for client/src/Json.cpp, Config.cpp and Identity.cpp.

#include "Config.h"
#include "Encryption.h"
#include "Identity.h"
#include "Json.h"
#include "TestFramework.h"

#include <filesystem>
#include <fstream>

using test::check;
using test::checkThrows;

namespace {

void testJson()
{
    test::section("JSON");
    const json::Value value =
        json::parse(R"( {"a": {"b": [1, 2.5, -3e2, true, false, null], "s": "x\"y\\zA"}} )");
    const json::Value* a = value.find("a");
    check(a != nullptr && a->isObject(), "nested object");
    check(a->find("s")->asString() == "x\"y\\zA", "string escapes");
    check(value.find("missing") == nullptr, "missing key -> nullptr");

    for (const char* bad : {"", "{", "{\"a\":}", "{\"a\" 1}", "[1,]", "{\"a\":1} x", "\"open",
                            "tru", "{\"a\":01x}", "{\"a\":\"\x01\"}"}) {
        checkThrows<json::ParseError>([&] { json::parse(bad); },
                                      std::string("rejects invalid: ") + bad);
    }
    const std::string deep(json::MAX_DEPTH + 2, '[');
    checkThrows<json::ParseError>([&] { json::parse(deep); }, "rejects excessive nesting");
    const std::string huge(json::MAX_INPUT_SIZE + 1, ' ');
    checkThrows<json::ParseError>([&] { json::parse(huge); }, "rejects oversized input");
}

void testConfig()
{
    test::section("transfer.json");
    const TransferConfig config = parseTransferConfig(R"({
        "server": {"ip": "192.168.1.5", "port": 1265, "client": "MyComputer"}
    })");
    check(config.host == "192.168.1.5" && config.port == 1265 && config.clientName == "MyComputer",
          "assignment example parses");
    check(config.filePath.empty(), "no file field -> empty path");

    const TransferConfig withFile = parseTransferConfig(
        R"({"server": {"ip": "127.0.0.1", "port": 1, "client": "a"}, "file": "dir/data.bin"})");
    check(withFile.filePath == std::filesystem::path("dir/data.bin"), "top-level file field");

    for (const char* key : {"file_path", "filepath", "filename", "file_name", "path"}) {
        const TransferConfig alias = parseTransferConfig(
            std::string(R"({"server": {"ip": "a", "port": 1, "client": "c", ")") + key +
            R"(": "x.bin"}})");
        check(alias.filePath == std::filesystem::path("x.bin"),
              std::string("file field alias \"") + key + "\"");
    }
    const TransferConfig spaced = parseTransferConfig(
        R"({"server": {"ip": "a", "port": 1, "client": "  Shira Zeevi  "}})");
    check(spaced.clientName == "Shira Zeevi", "client name is trimmed");

    const char* invalid[] = {
        R"({"server": {"port": 1265, "client": "x"}})",                         // no ip
        R"({"server": {"ip": "1.2.3.4", "client": "x"}})",                      // no port
        R"({"server": {"ip": "1.2.3.4", "port": 0, "client": "x"}})",           // port 0
        R"({"server": {"ip": "1.2.3.4", "port": 70000, "client": "x"}})",       // port too big
        R"({"server": {"ip": "1.2.3.4", "port": 12.5, "client": "x"}})",        // not integer
        R"({"server": {"ip": "1.2.3.4", "port": "1265", "client": "x"}})",      // string port
        R"({"server": {"ip": "1.2.3.4", "port": 1265}})",                       // no client
        R"({"server": {"ip": "1.2.3.4", "port": 1265, "client": ""}})",         // empty name
        R"({"server": {"ip": "1.2.3.4", "port": 1265, "client": "a\tb"}})",     // control char
        R"({"server": {"ip": "1.2.3.4", "port": 1265, "client": "ש"}})",   // non-ASCII
        R"({"server": "1.2.3.4"})",                                             // not object
    };
    for (const char* text : invalid) {
        checkThrows<ConfigError>([&] { parseTransferConfig(text); },
                                 std::string("rejects: ") + text);
    }
    const std::string longName(MAX_CLIENT_NAME_LENGTH + 1, 'n');
    checkThrows<ConfigError>(
        [&] {
            parseTransferConfig(R"({"server": {"ip": "a", "port": 1, "client": ")" + longName +
                                R"("}})");
        },
        "rejects name longer than 100 characters");
}

void testIdentity()
{
    test::section("me.info / priv.key");
    // Use a directory with Hebrew characters, like the real project path.
    const std::filesystem::path dir =
        std::filesystem::temp_directory_path() / L"client_tests_שלום";
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    const auto meInfo = dir / "me.info";
    const auto privKey = dir / "priv.key";

    check(!loadIdentity(meInfo, privKey).has_value(), "no me.info -> not registered");

    const auto key = encryption::RsaPrivateKey::generate();
    ClientIdentity identity{"Michael Jackson", {}, key.toBase64()};
    for (size_t i = 0; i < identity.id.size(); ++i) {
        identity.id[i] = static_cast<uint8_t>(0xA0 + i);
    }
    saveIdentity(identity, meInfo, privKey);

    const auto loaded = loadIdentity(meInfo, privKey);
    check(loaded && loaded->name == identity.name && loaded->id == identity.id &&
              loaded->privateKeyBase64 == identity.privateKeyBase64,
          "save + load round trip (Hebrew directory)");
    check(clientIdToHex(identity.id) == "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf", "id as hex");

    std::filesystem::remove(privKey);
    const auto fallback = loadIdentity(meInfo, privKey);
    check(fallback && fallback->privateKeyBase64 == identity.privateKeyBase64,
          "falls back to me.info line 3 without priv.key");

    auto writeMeInfo = [&](const std::string& text) {
        std::ofstream(meInfo, std::ios::binary | std::ios::trunc) << text;
    };
    writeMeInfo("OnlyName\n");
    checkThrows<IdentityError>([&] { loadIdentity(meInfo, privKey); }, "rejects missing id");
    writeMeInfo("Name\nnot-hex-not-hex-not-hex-not-hex\nKEY\n");
    checkThrows<IdentityError>([&] { loadIdentity(meInfo, privKey); }, "rejects bad hex id");
    writeMeInfo("Name\na0a1a2\nKEY\n");
    checkThrows<IdentityError>([&] { loadIdentity(meInfo, privKey); }, "rejects short id");
    writeMeInfo("\na0a1a2a3a4a5a6a7a8a9aaabacadaeaf\nKEY\n");
    checkThrows<IdentityError>([&] { loadIdentity(meInfo, privKey); }, "rejects empty name");
    writeMeInfo("Name\na0a1a2a3a4a5a6a7a8a9aaabacadaeaf\n");
    checkThrows<IdentityError>([&] { loadIdentity(meInfo, privKey); }, "rejects missing key");

    std::filesystem::remove_all(dir);
}

}  // namespace

void runClientTests()
{
    testJson();
    testConfig();
    testIdentity();
}
