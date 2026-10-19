// Config.cpp
// See Config.h.

#include "Config.h"

#include "Json.h"

#include <algorithm>
#include <cmath>
#include <fstream>
#include <iterator>
#include <limits>
#include <vector>

#include "Platform.h"

namespace {

constexpr char PRINTABLE_MIN = 0x20;
constexpr char PRINTABLE_END = 0x7F;
constexpr size_t MAX_HOST_LENGTH = 253;  // longest valid DNS name
constexpr DWORD INITIAL_PATH_BUFFER = MAX_PATH;
constexpr DWORD MAX_PATH_BUFFER = 32768;  // Windows extended-length limit

const json::Value& requireMember(const json::Value& object, std::string_view key)
{
    const json::Value* value = object.find(key);
    if (value == nullptr) {
        throw ConfigError("transfer.json: missing \"" + std::string(key) + "\"");
    }
    return *value;
}

std::string requireString(const json::Value& object, std::string_view key)
{
    const json::Value& value = requireMember(object, key);
    if (!value.isString()) {
        throw ConfigError("transfer.json: \"" + std::string(key) + "\" must be a string");
    }
    return value.asString();
}

uint16_t requirePort(const json::Value& object)
{
    const json::Value& value = requireMember(object, "port");
    if (!value.isNumber()) {
        throw ConfigError("transfer.json: \"port\" must be a number");
    }
    const double port = value.asNumber();
    if (port != std::floor(port) || port < 1 || port > std::numeric_limits<uint16_t>::max()) {
        throw ConfigError("transfer.json: \"port\" must be an integer between 1 and 65535");
    }
    return static_cast<uint16_t>(port);
}

// Accepted names for the field holding the file to send (the assignment's
// example does not define one).
constexpr std::string_view FILE_FIELD_NAMES[] = {"file", "file_path", "filepath",
                                                 "filename", "file_name", "path"};

// "client" and "file" may be inside "server" (as in the assignment's example)
// or at the top level.
const json::Value* findField(const json::Value& root, const json::Value& server,
                             std::string_view key)
{
    const json::Value* value = server.find(key);
    return value != nullptr ? value : root.find(key);
}

std::string trimSpaces(const std::string& text)
{
    const auto begin = text.find_first_not_of(' ');
    if (begin == std::string::npos) {
        return "";
    }
    return text.substr(begin, text.find_last_not_of(' ') - begin + 1);
}

}  // namespace

bool isPrintableAscii(std::string_view text)
{
    return std::all_of(text.begin(), text.end(),
                       [](char ch) { return ch >= PRINTABLE_MIN && ch < PRINTABLE_END; });
}

TransferConfig parseTransferConfig(std::string_view jsonText)
{
    json::Value root;
    try {
        root = json::parse(jsonText);
    } catch (const json::ParseError& e) {
        throw ConfigError(std::string("transfer.json: ") + e.what());
    }
    if (!root.isObject()) {
        throw ConfigError("transfer.json: top level must be an object");
    }
    const json::Value& server = requireMember(root, "server");
    if (!server.isObject()) {
        throw ConfigError("transfer.json: \"server\" must be an object");
    }

    TransferConfig config;
    config.host = requireString(server, "ip");
    if (config.host.empty() || config.host.size() > MAX_HOST_LENGTH ||
        !isPrintableAscii(config.host)) {
        throw ConfigError("transfer.json: invalid \"ip\"");
    }
    config.port = requirePort(server);

    const json::Value* client = findField(root, server, "client");
    if (client == nullptr || !client->isString()) {
        throw ConfigError("transfer.json: missing \"client\" (string)");
    }
    // Surrounding spaces are dropped: me.info is read back trimmed, so they
    // would make the stored name differ from the registered one.
    config.clientName = trimSpaces(client->asString());
    if (config.clientName.empty() || config.clientName.size() > MAX_CLIENT_NAME_LENGTH ||
        !isPrintableAscii(config.clientName)) {
        throw ConfigError("transfer.json: \"client\" must be 1-" +
                          std::to_string(MAX_CLIENT_NAME_LENGTH) +
                          " printable ASCII characters");
    }

    for (const std::string_view key : FILE_FIELD_NAMES) {
        const json::Value* file = findField(root, server, key);
        if (file == nullptr) {
            continue;
        }
        if (!file->isString() || file->asString().empty()) {
            throw ConfigError("transfer.json: \"" + std::string(key) +
                              "\" must be a non-empty string");
        }
        const std::string& utf8 = file->asString();
        config.filePath = std::filesystem::path(std::u8string(utf8.begin(), utf8.end()));
        break;
    }
    return config;
}

std::filesystem::path findTransferConfig(const std::filesystem::path& executableDir)
{
    const std::filesystem::path besideExe = executableDir / TRANSFER_CONFIG_NAME;
    if (std::filesystem::exists(besideExe)) {
        return besideExe;
    }
    std::error_code error;
    const std::filesystem::path inWorkingDir =
        std::filesystem::current_path(error) / TRANSFER_CONFIG_NAME;
    if (!error && std::filesystem::exists(inWorkingDir)) {
        return inWorkingDir;
    }
    throw ConfigError(std::string(TRANSFER_CONFIG_NAME) + " not found next to the executable (" +
                      toUtf8(executableDir) + ")");
}

TransferConfig loadTransferConfig(const std::filesystem::path& file)
{
    return parseTransferConfig(readTextFile(file, json::MAX_INPUT_SIZE));
}

std::string readTextFile(const std::filesystem::path& file, size_t maxSize)
{
    std::error_code error;
    const auto size = std::filesystem::file_size(file, error);
    if (error) {
        throw ConfigError("cannot read " + toUtf8(file.filename()) + ": " + error.message());
    }
    if (size > maxSize) {
        throw ConfigError(toUtf8(file.filename()) + " is too large");
    }
    std::ifstream in(file, std::ios::binary);
    if (!in) {
        throw ConfigError("cannot open " + toUtf8(file.filename()));
    }
    return std::string(std::istreambuf_iterator<char>(in), {});
}

std::filesystem::path executableDirectory()
{
    // GetModuleFileNameW truncates silently if the buffer is too small, so
    // grow the buffer until the full path fits.
    std::vector<wchar_t> buffer(INITIAL_PATH_BUFFER);
    while (true) {
        const DWORD length =
            GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
        if (length == 0) {
            throw ConfigError("cannot determine the executable's location");
        }
        if (length < buffer.size()) {
            return std::filesystem::path(std::wstring(buffer.data(), length)).parent_path();
        }
        if (buffer.size() >= MAX_PATH_BUFFER) {
            throw ConfigError("executable path is too long");
        }
        buffer.resize(buffer.size() * 2);
    }
}

std::string toUtf8(const std::filesystem::path& path)
{
    const std::u8string text = path.u8string();
    return std::string(text.begin(), text.end());
}
