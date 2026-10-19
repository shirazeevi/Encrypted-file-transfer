// Identity.cpp
// See Identity.h.

#include "Identity.h"

#include "Config.h"

#include <fstream>
#include <sstream>
#include <system_error>
#include <vector>

namespace {

constexpr size_t MAX_IDENTITY_FILE_SIZE = 16 * 1024;
constexpr size_t HEX_CHARS_PER_BYTE = 2;
constexpr int HEX_BASE = 16;
constexpr char HEX_DIGITS[] = "0123456789abcdef";
constexpr size_t ME_INFO_LINES = 3;

std::string trim(const std::string& text)
{
    const auto begin = text.find_first_not_of(" \t\r\n");
    if (begin == std::string::npos) {
        return "";
    }
    const auto end = text.find_last_not_of(" \t\r\n");
    return text.substr(begin, end - begin + 1);
}

std::vector<std::string> readLines(const std::filesystem::path& file)
{
    std::string text;
    try {
        text = readTextFile(file, MAX_IDENTITY_FILE_SIZE);
    } catch (const ConfigError& e) {
        throw IdentityError(e.what());
    }
    std::vector<std::string> lines;
    std::istringstream stream(text);
    for (std::string line; std::getline(stream, line);) {
        lines.push_back(trim(line));
    }
    return lines;
}

void writeFileAtomically(const std::filesystem::path& file, const std::string& contents)
{
    std::filesystem::path temp = file;
    temp += ".tmp";
    {
        std::ofstream out(temp, std::ios::binary | std::ios::trunc);
        out << contents;
        if (!out) {
            throw IdentityError("cannot write " + toUtf8(temp.filename()));
        }
    }
    std::error_code error;
    std::filesystem::rename(temp, file, error);  // replaces an existing file
    if (error) {
        std::filesystem::remove(temp, error);
        throw IdentityError("cannot save " + toUtf8(file.filename()));
    }
}

}  // namespace

std::string clientIdToHex(const protocol::ClientId& id)
{
    std::string hex;
    hex.reserve(id.size() * HEX_CHARS_PER_BYTE);
    for (const uint8_t byte : id) {
        hex.push_back(HEX_DIGITS[byte >> 4]);
        hex.push_back(HEX_DIGITS[byte & 0x0F]);
    }
    return hex;
}

protocol::ClientId clientIdFromHex(const std::string& hex)
{
    protocol::ClientId id{};
    if (hex.size() != id.size() * HEX_CHARS_PER_BYTE) {
        throw IdentityError("client id must be " +
                            std::to_string(id.size() * HEX_CHARS_PER_BYTE) + " hex characters");
    }
    for (size_t i = 0; i < id.size(); ++i) {
        const std::string pair = hex.substr(i * HEX_CHARS_PER_BYTE, HEX_CHARS_PER_BYTE);
        if (pair.find_first_not_of("0123456789abcdefABCDEF") != std::string::npos) {
            throw IdentityError("client id contains non-hex characters");
        }
        id[i] = static_cast<uint8_t>(std::stoi(pair, nullptr, HEX_BASE));
    }
    return id;
}

std::optional<ClientIdentity> loadIdentity(const std::filesystem::path& meInfo,
                                           const std::filesystem::path& privKey)
{
    if (!std::filesystem::exists(meInfo)) {
        return std::nullopt;
    }
    const std::vector<std::string> lines = readLines(meInfo);
    if (lines.size() < ME_INFO_LINES - 1) {
        throw IdentityError("me.info must contain a name and a client id");
    }

    ClientIdentity identity;
    identity.name = lines[0];
    if (identity.name.empty() || identity.name.size() >= protocol::NAME_SIZE ||
        !isPrintableAscii(identity.name)) {
        throw IdentityError("me.info: invalid name on line 1");
    }
    identity.id = clientIdFromHex(lines[1]);

    // The private key: priv.key first, me.info line 3 as a fallback.
    if (std::filesystem::exists(privKey)) {
        const std::vector<std::string> keyLines = readLines(privKey);
        std::string joined;
        for (const auto& line : keyLines) {
            joined += line;
        }
        identity.privateKeyBase64 = joined;
    } else if (lines.size() >= ME_INFO_LINES) {
        identity.privateKeyBase64 = lines[2];
    }
    if (identity.privateKeyBase64.empty()) {
        throw IdentityError("no private key found in priv.key or me.info");
    }
    return identity;
}

void saveIdentity(const ClientIdentity& identity, const std::filesystem::path& meInfo,
                  const std::filesystem::path& privKey)
{
    writeFileAtomically(privKey, identity.privateKeyBase64 + "\n");
    writeFileAtomically(meInfo, identity.name + "\n" + clientIdToHex(identity.id) + "\n" +
                                    identity.privateKeyBase64 + "\n");
}
