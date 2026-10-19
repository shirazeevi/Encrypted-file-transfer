// Json.cpp
// Recursive-descent JSON parser. See Json.h.

#include "Json.h"

#include <charconv>
#include <cstdint>

namespace json {

namespace {

constexpr uint32_t MAX_ASCII = 0x7F;
constexpr uint32_t MAX_TWO_BYTE_UTF8 = 0x7FF;
constexpr int HEX_DIGITS_IN_ESCAPE = 4;

// UTF-8 encoding: a lead byte marks the sequence length, every following
// byte is 10xxxxxx and carries 6 bits of the code point.
constexpr uint32_t UTF8_TWO_BYTE_LEAD = 0xC0;    // 110xxxxx
constexpr uint32_t UTF8_THREE_BYTE_LEAD = 0xE0;  // 1110xxxx
constexpr uint32_t UTF8_CONTINUATION = 0x80;     // 10xxxxxx
constexpr uint32_t UTF8_SIX_BITS = 0x3F;
constexpr int UTF8_BITS_PER_BYTE = 6;

}  // namespace

double Value::asNumber() const
{
    if (m_type != Type::Number) {
        throw ParseError("JSON value is not a number");
    }
    return m_number;
}

const std::string& Value::asString() const
{
    if (m_type != Type::String) {
        throw ParseError("JSON value is not a string");
    }
    return m_string;
}

const Value* Value::find(std::string_view key) const
{
    if (m_type != Type::Object) {
        return nullptr;
    }
    for (size_t i = 0; i < m_keys.size(); ++i) {
        if (m_keys[i] == key) {
            return &m_items[i];
        }
    }
    return nullptr;
}

class Parser {
public:
    explicit Parser(std::string_view text) : m_text(text) {}

    Value parseDocument()
    {
        Value value = parseValue(0);
        skipWhitespace();
        if (m_pos != m_text.size()) {
            fail("unexpected data after the JSON value");
        }
        return value;
    }

private:
    std::string_view m_text;
    size_t m_pos = 0;

    [[noreturn]] void fail(const std::string& message) const
    {
        throw ParseError("JSON error at offset " + std::to_string(m_pos) + ": " + message);
    }

    void skipWhitespace()
    {
        while (m_pos < m_text.size() &&
               (m_text[m_pos] == ' ' || m_text[m_pos] == '\t' || m_text[m_pos] == '\n' ||
                m_text[m_pos] == '\r')) {
            ++m_pos;
        }
    }

    char peek()
    {
        skipWhitespace();
        if (m_pos >= m_text.size()) {
            fail("unexpected end of input");
        }
        return m_text[m_pos];
    }

    void expect(char ch)
    {
        if (peek() != ch) {
            fail(std::string("expected '") + ch + "'");
        }
        ++m_pos;
    }

    bool consumeLiteral(std::string_view literal)
    {
        if (m_text.substr(m_pos, literal.size()) == literal) {
            m_pos += literal.size();
            return true;
        }
        return false;
    }

    Value parseValue(int depth)
    {
        if (depth > MAX_DEPTH) {
            fail("nesting too deep");
        }
        Value value;
        const char ch = peek();
        if (ch == '{') {
            parseObject(value, depth);
        } else if (ch == '[') {
            parseArray(value, depth);
        } else if (ch == '"') {
            value.m_type = Value::Type::String;
            value.m_string = parseString();
        } else if (consumeLiteral("true")) {
            value.m_type = Value::Type::Bool;
            value.m_bool = true;
        } else if (consumeLiteral("false")) {
            value.m_type = Value::Type::Bool;
            value.m_bool = false;
        } else if (consumeLiteral("null")) {
            value.m_type = Value::Type::Null;
        } else {
            value.m_type = Value::Type::Number;
            value.m_number = parseNumber();
        }
        return value;
    }

    void parseObject(Value& value, int depth)
    {
        value.m_type = Value::Type::Object;
        expect('{');
        if (peek() == '}') {
            ++m_pos;
            return;
        }
        while (true) {
            if (peek() != '"') {
                fail("expected a string key");
            }
            std::string key = parseString();
            expect(':');
            value.m_keys.push_back(std::move(key));
            value.m_items.push_back(parseValue(depth + 1));
            if (peek() == ',') {
                ++m_pos;
                continue;
            }
            expect('}');
            return;
        }
    }

    void parseArray(Value& value, int depth)
    {
        value.m_type = Value::Type::Array;
        expect('[');
        if (peek() == ']') {
            ++m_pos;
            return;
        }
        while (true) {
            value.m_items.push_back(parseValue(depth + 1));
            if (peek() == ',') {
                ++m_pos;
                continue;
            }
            expect(']');
            return;
        }
    }

    std::string parseString()
    {
        expect('"');
        std::string out;
        while (true) {
            if (m_pos >= m_text.size()) {
                fail("unterminated string");
            }
            const char ch = m_text[m_pos++];
            if (ch == '"') {
                return out;
            }
            if (static_cast<unsigned char>(ch) < 0x20) {
                fail("control character in string");
            }
            if (ch != '\\') {
                out.push_back(ch);
                continue;
            }
            if (m_pos >= m_text.size()) {
                fail("unterminated escape");
            }
            const char esc = m_text[m_pos++];
            switch (esc) {
            case '"': out.push_back('"'); break;
            case '\\': out.push_back('\\'); break;
            case '/': out.push_back('/'); break;
            case 'b': out.push_back('\b'); break;
            case 'f': out.push_back('\f'); break;
            case 'n': out.push_back('\n'); break;
            case 'r': out.push_back('\r'); break;
            case 't': out.push_back('\t'); break;
            case 'u': appendUtf8(out, parseHex4()); break;
            default: fail("invalid escape sequence");
            }
        }
    }

    uint32_t parseHex4()
    {
        if (m_pos + HEX_DIGITS_IN_ESCAPE > m_text.size()) {
            fail("truncated \\u escape");
        }
        uint32_t code = 0;
        const char* begin = m_text.data() + m_pos;
        const auto [end, error] = std::from_chars(begin, begin + HEX_DIGITS_IN_ESCAPE, code, 16);
        if (error != std::errc{} || end != begin + HEX_DIGITS_IN_ESCAPE) {
            fail("invalid \\u escape");
        }
        m_pos += HEX_DIGITS_IN_ESCAPE;
        return code;
    }

    static void appendUtf8(std::string& out, uint32_t code)
    {
        // Surrogate pairs are not combined: such characters are rejected
        // later anyway because protocol strings must be ASCII.
        if (code <= MAX_ASCII) {
            out.push_back(static_cast<char>(code));
        } else if (code <= MAX_TWO_BYTE_UTF8) {
            out.push_back(static_cast<char>(UTF8_TWO_BYTE_LEAD | (code >> UTF8_BITS_PER_BYTE)));
            out.push_back(static_cast<char>(UTF8_CONTINUATION | (code & UTF8_SIX_BITS)));
        } else {
            out.push_back(
                static_cast<char>(UTF8_THREE_BYTE_LEAD | (code >> (2 * UTF8_BITS_PER_BYTE))));
            out.push_back(static_cast<char>(UTF8_CONTINUATION |
                                            ((code >> UTF8_BITS_PER_BYTE) & UTF8_SIX_BITS)));
            out.push_back(static_cast<char>(UTF8_CONTINUATION | (code & UTF8_SIX_BITS)));
        }
    }

    double parseNumber()
    {
        const size_t start = m_pos;
        while (m_pos < m_text.size() &&
               std::string_view("+-0123456789.eE").find(m_text[m_pos]) != std::string_view::npos) {
            ++m_pos;
        }
        double number = 0;
        const char* begin = m_text.data() + start;
        const char* end = m_text.data() + m_pos;
        const auto [parsedEnd, error] = std::from_chars(begin, end, number);
        if (start == m_pos || error != std::errc{} || parsedEnd != end) {
            m_pos = start;
            fail("invalid value");
        }
        return number;
    }
};

Value parse(std::string_view text)
{
    if (text.size() > MAX_INPUT_SIZE) {
        throw ParseError("JSON input too large");
    }
    return Parser(text).parseDocument();
}

}  // namespace json
