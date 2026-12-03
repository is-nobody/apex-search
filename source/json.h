#pragma once

#include <map>
#include <memory>
#include <string>
#include <vector>

namespace json {

struct Value;
using ValuePtr = std::shared_ptr<Value>;

struct Value {
    enum class Type { Null, Bool, Number, String, Array, Object };
    Type type = Type::Null;

    bool boolean = false;
    double number = 0;
    std::string rawNumber;
    std::string str;
    std::vector<ValuePtr> arr;
    std::vector<std::pair<std::string, ValuePtr>> obj;

    bool isNull() const { return type == Type::Null; }
    bool isObject() const { return type == Type::Object; }
    bool isArray() const { return type == Type::Array; }
    bool isString() const { return type == Type::String; }
    bool isNumber() const { return type == Type::Number; }
    bool isBool() const { return type == Type::Bool; }

    const Value* get(const std::string& key) const {
        if (type != Type::Object) return nullptr;
        for (const auto& kv : obj)
            if (kv.first == key) return kv.second.get();
        return nullptr;
    }
    const Value* at(size_t i) const {
        if (type != Type::Array || i >= arr.size()) return nullptr;
        return arr[i].get();
    }
    size_t size() const {
        if (type == Type::Array) return arr.size();
        if (type == Type::Object) return obj.size();
        return 0;
    }
    std::string asString(const std::string& def = "") const {
        return isString() ? str : def;
    }
    double asNumber(double def = 0) const { return isNumber() ? number : def; }
    int asInt(int def = 0) const { return isNumber() ? (int)number : def; }

    const Value* operator()(const std::string& key) const { return get(key); }
    const Value* operator()(size_t i) const { return at(i); }
};

ValuePtr parse(const std::string& text, size_t maxDepth = 64);

std::string dump(const Value& v);

std::string escape(const std::string& s);

ValuePtr makeObject();
ValuePtr makeArray();
ValuePtr makeString(const std::string& s);
ValuePtr makeNumber(double n);
ValuePtr makeBool(bool b);
ValuePtr makeNull();
void addField(ValuePtr obj, const std::string& key, ValuePtr v);
void pushItem(ValuePtr arr, ValuePtr v);

}