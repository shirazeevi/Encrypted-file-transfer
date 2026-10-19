// TestFramework.h
// Minimal test helpers shared by the client unit tests.

#pragma once

#include <cstdint>
#include <functional>
#include <initializer_list>
#include <iostream>
#include <string>
#include <vector>

namespace test {

inline int failures = 0;

inline void section(const std::string& name)
{
    std::cout << name << '\n';
}

inline void check(bool condition, const std::string& what)
{
    std::cout << (condition ? "  [PASS] " : "  [FAIL] ") << what << '\n';
    if (!condition) {
        ++failures;
    }
}

// Passes if action() throws an exception of type E.
template <typename E>
void checkThrows(const std::function<void()>& action, const std::string& what)
{
    bool threw = false;
    try {
        action();
    } catch (const E&) {
        threw = true;
    }
    check(threw, what);
}

inline std::vector<uint8_t> hex(const std::string& text)
{
    std::vector<uint8_t> out;
    for (size_t i = 0; i + 1 < text.size(); i += 2) {
        out.push_back(static_cast<uint8_t>(std::stoi(text.substr(i, 2), nullptr, 16)));
    }
    return out;
}

inline std::vector<uint8_t> concat(std::initializer_list<std::vector<uint8_t>> parts)
{
    std::vector<uint8_t> out;
    for (const auto& part : parts) {
        out.insert(out.end(), part.begin(), part.end());
    }
    return out;
}

inline std::vector<uint8_t> bytesOf(const std::string& text)
{
    return {text.begin(), text.end()};
}

}  // namespace test

void runProtocolTests();
void runCryptoTests();
void runClientTests();
