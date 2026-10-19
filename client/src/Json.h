// Json.h
// Minimal JSON parser (RFC 8259 subset: objects, arrays, strings, numbers,
// true/false/null) - enough for transfer.json without external libraries.
//
// Defensive limits: nesting depth and input size are bounded, every error
// throws json::ParseError with the position of the problem.

#pragma once

#include <cstddef>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace json {

class ParseError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

constexpr size_t MAX_INPUT_SIZE = 64 * 1024;
constexpr int MAX_DEPTH = 32;

class Value {
public:
    enum class Type { Null, Bool, Number, String, Array, Object };

    Type type() const { return m_type; }
    bool isObject() const { return m_type == Type::Object; }
    bool isString() const { return m_type == Type::String; }
    bool isNumber() const { return m_type == Type::Number; }

    double asNumber() const;
    const std::string& asString() const;

    // Object member lookup; returns nullptr if missing or not an object.
    const Value* find(std::string_view key) const;

private:
    friend class Parser;
    Type m_type = Type::Null;
    bool m_bool = false;
    double m_number = 0;
    std::string m_string;
    std::vector<Value> m_items;       // array elements / object values
    std::vector<std::string> m_keys;  // object keys (parallel to m_items)
};

Value parse(std::string_view text);

}  // namespace json
