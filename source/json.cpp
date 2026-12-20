#include "json.h"
#include "util.h"

#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace json {

struct Parser {
    const std::string& s;
    size_t i = 0;
    size_t maxDepth;
    bool failed = false;

    explicit Parser(const std::string& text, size_t depth) : s(text), maxDepth(depth) {}

    void skipWs() {
        while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r')) i++;
    }

    bool literal(const char* lit) {
        size_t n = strlen(lit);
        if (s.compare(i, n, lit) == 0) { i += n; return true; }
        return false;
    }

    ValuePtr parseValue(size_t depth) {
        if (depth > maxDepth) { failed = true; return nullptr; }
        skipWs();
        if (i >= s.size()) { failed = true; return nullptr; }
        char c = s[i];
        if (c == '{') return parseObject(depth);
        if (c == '[') return parseArray(depth);
        if (c == '"') {
            ValuePtr v = std::make_shared<Value>();
            v->type = Value::Type::String;
            if (!parseString(v->str)) return nullptr;
            return v;
        }
        if (c == 't') {
            if (literal("true")) { auto v = std::make_shared<Value>(); v->type = Value::Type::Bool; v->boolean = true; return v; }
            failed = true; return nullptr;
        }
        if (c == 'f') {
            if (literal("false")) { auto v = std::make_shared<Value>(); v->type = Value::Type::Bool; v->boolean = false; return v; }
            failed = true; return nullptr;
        }
        if (c == 'n') {
            if (literal("null")) return std::make_shared<Value>();
            failed = true; return nullptr;
        }
        size_t start = i;
        if (s[i] == '-') i++;
        while (i < s.size() && (isdigit((unsigned char)s[i]) || s[i] == '.' || s[i] == 'e' || s[i] == 'E' ||
                                s[i] == '+' || s[i] == '-')) i++;
        if (i == start) { failed = true; return nullptr; }
        ValuePtr v = std::make_shared<Value>();
        v->type = Value::Type::Number;
        v->rawNumber = s.substr(start, i - start);
        v->number = strtod(v->rawNumber.c_str(), nullptr);
        return v;
    }

    bool parseString(std::string& out) {
        if (s[i] != '"') { failed = true; return false; }
        i++;
        out.clear();
        while (i < s.size()) {
            char c = s[i];
            if (c == '"') { i++; return true; }
            if ((unsigned char)c < 0x20) { failed = true; return false; }
            if (c == '\\') {
                i++;
                if (i >= s.size()) { failed = true; return false; }
                char e = s[i++];
                switch (e) {
                    case '"': out += '"'; break;
                    case '\\': out += '\\'; break;
                    case '/': out += '/'; break;
                    case 'b': out += '\b'; break;
                    case 'f': out += '\f'; break;
                    case 'n': out += '\n'; break;
                    case 'r': out += '\r'; break;
                    case 't': out += '\t'; break;
                    case 'u': {
                        if (i + 4 > s.size()) { failed = true; return false; }
                        auto hex4 = [&](const std::string& h) -> bool {
                            uint32_t cp = 0;
                            for (char hc : h) {
                                cp <<= 4;
                                if (hc >= '0' && hc <= '9') cp |= hc - '0';
                                else if (hc >= 'a' && hc <= 'f') cp |= hc - 'a' + 10;
                                else if (hc >= 'A' && hc <= 'F') cp |= hc - 'A' + 10;
                                else return false;
                            }
                            out += (char)cp;
                            return true;
                        };
                        uint32_t cp = 0;
                        bool ok = true;
                        for (int k = 0; k < 4; k++) {
                            char hc = s[i + k];
                            cp <<= 4;
                            if (hc >= '0' && hc <= '9') cp |= hc - '0';
                            else if (hc >= 'a' && hc <= 'f') cp |= hc - 'a' + 10;
                            else if (hc >= 'A' && hc <= 'F') cp |= hc - 'A' + 10;
                            else { ok = false; break; }
                        }
                        (void)hex4;
                        if (!ok) { failed = true; return false; }
                        i += 4;
                        if (cp >= 0xD800 && cp <= 0xDBFF && i + 6 <= s.size() && s[i] == '\\' && s[i + 1] == 'u') {
                            uint32_t lo = 0;
                            bool ok2 = true;
                            for (int k = 0; k < 4; k++) {
                                char hc = s[i + 2 + k];
                                lo <<= 4;
                                if (hc >= '0' && hc <= '9') lo |= hc - '0';
                                else if (hc >= 'a' && hc <= 'f') lo |= hc - 'a' + 10;
                                else if (hc >= 'A' && hc <= 'F') lo |= hc - 'A' + 10;
                                else { ok2 = false; break; }
                            }
                            if (ok2 && lo >= 0xDC00 && lo <= 0xDFFF) {
                                cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                                i += 6;
                            }
                        }
                        if (cp < 0x80) out += (char)cp;
                        else if (cp < 0x800) {
                            out += (char)(0xC0 | (cp >> 6));
                            out += (char)(0x80 | (cp & 0x3F));
                        } else if (cp < 0x10000) {
                            out += (char)(0xE0 | (cp >> 12));
                            out += (char)(0x80 | ((cp >> 6) & 0x3F));
                            out += (char)(0x80 | (cp & 0x3F));
                        } else {
                            out += (char)(0xF0 | (cp >> 18));
                            out += (char)(0x80 | ((cp >> 12) & 0x3F));
                            out += (char)(0x80 | ((cp >> 6) & 0x3F));
                            out += (char)(0x80 | (cp & 0x3F));
                        }
                        break;
                    }
                    default: failed = true; return false;
                }
            } else {
                out += c;
                i++;
            }
        }
        failed = true;
        return false;
    }

    ValuePtr parseObject(size_t depth) {
        i++;
        ValuePtr v = std::make_shared<Value>();
        v->type = Value::Type::Object;
        skipWs();
        if (i < s.size() && s[i] == '}') { i++; return v; }
        while (i < s.size()) {
            skipWs();
            if (i >= s.size() || s[i] != '"') { failed = true; return nullptr; }
            std::string key;
            if (!parseString(key)) return nullptr;
            skipWs();
            if (i >= s.size() || s[i] != ':') { failed = true; return nullptr; }
            i++;
            ValuePtr val = parseValue(depth + 1);
            if (!val) return nullptr;
            v->obj.push_back({key, val});
            skipWs();
            if (i < s.size() && s[i] == ',') { i++; continue; }
            if (i < s.size() && s[i] == '}') { i++; return v; }
            failed = true;
            return nullptr;
        }
        failed = true;
        return nullptr;
    }

    ValuePtr parseArray(size_t depth) {
        i++;
        ValuePtr v = std::make_shared<Value>();
        v->type = Value::Type::Array;
        skipWs();
        if (i < s.size() && s[i] == ']') { i++; return v; }
        while (i < s.size()) {
            ValuePtr val = parseValue(depth + 1);
            if (!val) return nullptr;
            v->arr.push_back(val);
            skipWs();
            if (i < s.size() && s[i] == ',') { i++; continue; }
            if (i < s.size() && s[i] == ']') { i++; return v; }
            failed = true;
            return nullptr;
        }
        failed = true;
        return nullptr;
    }
};

ValuePtr parse(const std::string& text, size_t maxDepth) {
    std::string t = util::trim(text);
    Parser p(t, maxDepth);
    ValuePtr v = p.parseValue(0);
    if (p.failed) {
        size_t a = t.find('{'), b = t.find('[');
        size_t start = std::string::npos;
        if (a != std::string::npos && b != std::string::npos) start = std::min(a, b);
        else if (a != std::string::npos) start = a;
        else if (b != std::string::npos) start = b;
        if (start != std::string::npos && start > 0) {
            Parser p2(t.substr(start), maxDepth);
            ValuePtr v2 = p2.parseValue(0);
            if (!p2.failed) return v2;
        }
        return nullptr;
    }
    return v;
}

static void dumpString(const std::string& s, std::string& out) {
    out += '"';
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    snprintf(buf, sizeof buf, "\\u%04x", c);
                    out += buf;
                } else {
                    out += (char)c;
                }
        }
    }
    out += '"';
}

static void dumpRec(const Value& v, std::string& out) {
    switch (v.type) {
        case Value::Type::Null: out += "null"; break;
        case Value::Type::Bool: out += v.boolean ? "true" : "false"; break;
        case Value::Type::Number: {
            if (!v.rawNumber.empty()) out += v.rawNumber;
            else {
                char buf[32];
                if (v.number == (double)(long long)v.number)
                    snprintf(buf, sizeof buf, "%lld", (long long)v.number);
                else
                    snprintf(buf, sizeof buf, "%g", v.number);
                out += buf;
            }
            break;
        }
        case Value::Type::String: dumpString(v.str, out); break;
        case Value::Type::Array: {
            out += '[';
            for (size_t i = 0; i < v.arr.size(); i++) {
                if (i) out += ',';
                dumpRec(*v.arr[i], out);
            }
            out += ']';
            break;
        }
        case Value::Type::Object: {
            out += '{';
            for (size_t i = 0; i < v.obj.size(); i++) {
                if (i) out += ',';
                dumpString(v.obj[i].first, out);
                out += ':';
                dumpRec(*v.obj[i].second, out);
            }
            out += '}';
            break;
        }
    }
}

std::string escape(const std::string& s) {
    std::string tmp;
    dumpString(s, tmp);
    if (tmp.size() >= 2) tmp = tmp.substr(1, tmp.size() - 2);
    return tmp;
}

std::string dump(const Value& v) {
    std::string out;
    dumpRec(v, out);
    return out;
}

ValuePtr makeObject() { auto v = std::make_shared<Value>(); v->type = Value::Type::Object; return v; }
ValuePtr makeArray() { auto v = std::make_shared<Value>(); v->type = Value::Type::Array; return v; }
ValuePtr makeString(const std::string& s) { auto v = std::make_shared<Value>(); v->type = Value::Type::String; v->str = s; return v; }
ValuePtr makeNumber(double n) { auto v = std::make_shared<Value>(); v->type = Value::Type::Number; v->number = n; return v; }
ValuePtr makeBool(bool b) { auto v = std::make_shared<Value>(); v->type = Value::Type::Bool; v->boolean = b; return v; }
ValuePtr makeNull() { return std::make_shared<Value>(); }

void addField(ValuePtr obj, const std::string& key, ValuePtr v) {
    if (obj && obj->type == Value::Type::Object) obj->obj.push_back({key, v});
}
void pushItem(ValuePtr arr, ValuePtr v) {
    if (arr && arr->type == Value::Type::Array) arr->arr.push_back(v);
}

}