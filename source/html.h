#pragma once

#include <map>
#include <string>
#include <vector>

namespace html {

struct Node {
    bool isText = false;
    std::string text;
    std::string tag;
    std::vector<std::pair<std::string, std::string>> attrs;
    Node* parent = nullptr;
    std::vector<Node*> children;
    bool closing = false;

    const std::string* attr(const std::string& name) const;
    bool hasClass(const std::string& cls) const;
    std::string classList() const;

    std::vector<Node*> select(const std::string& tagName, const std::string& className = "") const;
    std::vector<Node*> selectByAttr(const std::string& attrName, const std::string& attrValue = "") const;
    Node* selectFirst(const std::string& tagName, const std::string& className = "") const;
    Node* firstDescendantWithText() const;

    Node* closest(const std::string& tagName, const std::string& className = "") const;

    std::string textContent() const;
    std::string directText() const;

    ~Node();
    Node() = default;
    Node(const Node&) = delete;
    Node& operator=(const Node&) = delete;
};

struct Document {
    Node root;
    std::vector<Node*> scripts;

    bool parse(const std::string& htmlText);

    std::string scriptContentById(const std::string& id) const;
    std::string firstScriptContaining(const std::string& needle) const;
};

std::string decodeEntities(const std::string& s);

std::string escapeForHtml(const std::string& s);

std::vector<std::string> regexLite(const std::string& text, const std::string& start, const std::string& end);

}