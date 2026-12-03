#include "html.h"
#include "util.h"

#include <cstring>

namespace html {

Node::~Node() {
    for (Node* c : children) delete c;
}

const std::string* Node::attr(const std::string& name) const {
    for (const auto& a : attrs)
        if (util::iequals(a.first, name)) return &a.second;
    return nullptr;
}

bool Node::hasClass(const std::string& cls) const {
    const std::string* c = attr("class");
    if (!c) return false;
    for (const std::string& w : util::split(*c, ' '))
        if (w == cls) return true;
    return false;
}

std::string Node::classList() const {
    const std::string* c = attr("class");
    return c ? *c : "";
}

static void selectRec(const Node* n, const std::string& tagName, const std::string& cls,
                      std::vector<Node*>& out) {
    for (Node* c : n->children) {
        if (c->isText) continue;
        if ((tagName.empty() || c->tag == tagName) && (cls.empty() || c->hasClass(cls)))
            out.push_back(c);
        selectRec(c, tagName, cls, out);
    }
}

std::vector<Node*> Node::select(const std::string& tagName, const std::string& className) const {
    std::vector<Node*> out;
    selectRec(this, tagName, className, out);
    return out;
}

static void selectByAttrRec(const Node* n, const std::string& name, const std::string& value,
                            std::vector<Node*>& out) {
    for (Node* c : n->children) {
        if (c->isText) continue;
        const std::string* v = c->attr(name);
        if (v && (value.empty() || *v == value)) out.push_back(c);
        selectByAttrRec(c, name, value, out);
    }
}

std::vector<Node*> Node::selectByAttr(const std::string& attrName, const std::string& attrValue) const {
    std::vector<Node*> out;
    selectByAttrRec(this, attrName, attrValue, out);
    return out;
}

Node* Node::selectFirst(const std::string& tagName, const std::string& className) const {
    auto v = select(tagName, className);
    return v.empty() ? nullptr : v[0];
}

Node* Node::firstDescendantWithText() const {
    for (Node* c : children) {
        if (c->isText) { if (!util::trim(c->text).empty()) return c; }
        else {
            Node* r = c->firstDescendantWithText();
            if (r) return r;
        }
    }
    return nullptr;
}

Node* Node::closest(const std::string& tagName, const std::string& className) const {
    for (Node* p = parent; p; p = p->parent) {
        if (p->tag.empty()) continue;
        if ((tagName.empty() || p->tag == tagName) && (className.empty() || p->hasClass(className)))
            return p;
    }
    return nullptr;
}

static void textRec(const Node* n, std::string& out) {
    for (Node* c : n->children) {
        if (c->isText) out += c->text;
        else if (c->tag != "script" && c->tag != "style") textRec(c, out);
    }
}

std::string Node::textContent() const {
    std::string out;
    textRec(this, out);
    return out;
}

std::string Node::directText() const {
    std::string out;
    for (Node* c : children)
        if (c->isText) out += c->text;
    return out;
}


static void appendUtf8(std::string& out, uint32_t cp) {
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
}

static const std::pair<const char*, const char*> NAMED_ENTITIES[] = {
    {"amp", "&"}, {"lt", "<"}, {"gt", ">"}, {"quot", "\""}, {"apos", "'"},
    {"nbsp", " "}, {"hellip", "…"}, {"mdash", "—"}, {"ndash", "–"}, {"rsquo", "\xE2\x80\x99"},
    {"lsquo", "\xE2\x80\x98"}, {"rdquo", "\xE2\x80\x9D"}, {"ldquo", "\xE2\x80\x9C"},
    {"laquo", "\xC2\xAB"}, {"raquo", "\xC2\xBB"}, {"times", "\xC3\x97"}, {"middot", "\xC2\xB7"},
    {"bull", "\xE2\x80\xA2"}, {"copy", "\xC2\xA9"}, {"reg", "\xC2\xAE"}, {"trade", "\xE2\x84\xA2"},
    {"deg", "\xC2\xB0"}, {"euro", "\xE2\x82\xAC"}, {"pound", "\xC2\xA3"}, {"sect", "\xC2\xA7"},
    {"para", "\xC2\xB6"}, {"minus", "\xE2\x88\x92"}, {"ensp", " "}, {"emsp", " "},
    {"thinsp", " "}, {"zwnj", ""}, {"zwj", ""}, {"shy", ""},
};

std::string decodeEntities(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); i++) {
        if (s[i] != '&') { out += s[i]; continue; }
        size_t semi = s.find(';', i + 1);
        if (semi == std::string::npos || semi - i > 12) { out += '&'; continue; }
        std::string ent = s.substr(i + 1, semi - i - 1);
        if (ent.empty()) { out += '&'; continue; }
        if (ent[0] == '#') {
            uint32_t cp = 0;
            bool ok = false;
            if (ent.size() > 1 && (ent[1] == 'x' || ent[1] == 'X')) {
                for (size_t k = 2; k < ent.size(); k++) {
                    char c = ent[k];
                    int v = (c >= '0' && c <= '9') ? c - '0' : (c >= 'a' && c <= 'f') ? c - 'a' + 10
                            : (c >= 'A' && c <= 'F') ? c - 'A' + 10 : -1;
                    if (v < 0) break;
                    cp = cp * 16 + (uint32_t)v;
                    ok = k == ent.size() - 1;
                }
            } else {
                for (size_t k = 1; k < ent.size(); k++) {
                    if (!isdigit((unsigned char)ent[k])) break;
                    cp = cp * 10 + (uint32_t)(ent[k] - '0');
                    ok = k == ent.size() - 1;
                }
            }
            if (ok && cp > 0 && cp < 0x110000) {
                appendUtf8(out, cp);
                i = semi;
                continue;
            }
            out += '&';
            continue;
        }
        bool matched = false;
        for (const auto& ne : NAMED_ENTITIES) {
            if (ent == ne.first) {
                out += ne.second;
                matched = true;
                break;
            }
        }
        if (matched) i = semi;
        else out += '&';
    }
    return out;
}

std::string escapeForHtml(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        switch (c) {
            case '&': out += "&amp;"; break;
            case '<': out += "&lt;"; break;
            case '>': out += "&gt;"; break;
            case '"': out += "&quot;"; break;
            case '\'': out += "&#39;"; break;
            default: out += c;
        }
    }
    return out;
}

std::vector<std::string> regexLite(const std::string& text, const std::string& start, const std::string& end) {
    std::vector<std::string> out;
    size_t pos = 0;
    while (true) {
        size_t a = text.find(start, pos);
        if (a == std::string::npos) break;
        a += start.size();
        size_t b = text.find(end, a);
        if (b == std::string::npos) break;
        out.push_back(text.substr(a, b - a));
        pos = b + end.size();
    }
    return out;
}


static const char* VOID_TAGS[] = {
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link",
    "meta", "param", "source", "track", "wbr", "!doctype",
};

static bool isVoid(const std::string& tag) {
    for (const char* t : VOID_TAGS)
        if (tag == t) return true;
    return false;
}

static bool implicitlyCloses(const std::string& openTag, const std::string& newTag) {
    if (openTag == "p" && (newTag == "p" || newTag == "div" || newTag == "ul" || newTag == "ol" ||
                           newTag == "li" || newTag == "h1" || newTag == "h2" || newTag == "h3" ||
                           newTag == "h4" || newTag == "table" || newTag == "blockquote")) return true;
    if (openTag == "li" && newTag == "li") return true;
    if (openTag == "tr" && (newTag == "tr" || newTag == "table")) return true;
    if ((openTag == "td" || openTag == "th") && (newTag == "td" || newTag == "th" || newTag == "tr")) return true;
    if (openTag == "option" && newTag == "option") return true;
    return false;
}

struct TagParse {
    bool isEnd = false;
    bool selfClose = false;
    std::string name;
    std::vector<std::pair<std::string, std::string>> attrs;
};

static bool parseTag(const std::string& s, size_t& pos, TagParse& out) {
    size_t i = pos + 1;
    if (i >= s.size()) return false;
    out = TagParse{};
    if (s[i] == '/') { out.isEnd = true; i++; }
    size_t nameStart = i;
    while (i < s.size() && (isalnum((unsigned char)s[i]) || s[i] == '-' || s[i] == '!' || s[i] == '_' || s[i] == ':'))
        i++;
    out.name = util::toLower(s.substr(nameStart, i - nameStart));
    while (i < s.size() && s[i] != '>') {
        while (i < s.size() && isspace((unsigned char)s[i])) i++;
        if (i >= s.size() || s[i] == '>') break;
        if (s[i] == '/') { out.selfClose = true; i++; continue; }
        size_t anStart = i;
        while (i < s.size() && s[i] != '=' && s[i] != '>' && s[i] != '/' && !isspace((unsigned char)s[i])) i++;
        std::string an = util::toLower(s.substr(anStart, i - anStart));
        std::string av;
        if (i < s.size() && s[i] == '=') {
            i++;
            while (i < s.size() && isspace((unsigned char)s[i])) i++;
            if (i < s.size() && (s[i] == '"' || s[i] == '\'')) {
                char q = s[i++];
                size_t vs = i;
                while (i < s.size() && s[i] != q) i++;
                av = s.substr(vs, i - vs);
                if (i < s.size()) i++;
            } else {
                size_t vs = i;
                while (i < s.size() && !isspace((unsigned char)s[i]) && s[i] != '>') i++;
                av = s.substr(vs, i - vs);
            }
        }
        if (!an.empty()) out.attrs.push_back({an, decodeEntities(av)});
    }
    if (i < s.size() && s[i] == '>') i++;
    pos = i;
    return true;
}

bool Document::parse(const std::string& htmlText) {
    std::vector<Node*> stack{&root};
    const std::string& s = htmlText;
    size_t i = 0;
    bool forceRaw = false;
    std::string rawCloseTag;
    Node* rawTarget = nullptr;

    while (i < s.size()) {
        if (s[i] != '<') {
            size_t next = s.find('<', i);
            if (next == std::string::npos) next = s.size();
            std::string txt = s.substr(i, next - i);
            if (!txt.empty()) {
                Node* n = new Node();
                n->isText = true;
                if (forceRaw && rawTarget) {
                    n->text = txt;
                    n->parent = rawTarget;
                    rawTarget->children.push_back(n);
                } else {
                    n->text = decodeEntities(txt);
                    n->parent = stack.back();
                    stack.back()->children.push_back(n);
                }
            }
            i = next;
            continue;
        }
        if (s.compare(i, 4, "<!--") == 0) {
            size_t e = s.find("-->", i + 4);
            i = (e == std::string::npos) ? s.size() : e + 3;
            continue;
        }
        if (forceRaw) {
            size_t e = std::string::npos;
            for (size_t k = i; k + rawCloseTag.size() <= s.size(); k++) {
                size_t j = 0;
                for (; j < rawCloseTag.size(); j++) {
                    char a = s[k + j], b = rawCloseTag[j];
                    if (a >= 'A' && a <= 'Z') a += 32;
                    if (a != b) break;
                }
                if (j == rawCloseTag.size()) { e = k; break; }
            }
            if (e == std::string::npos) {
                std::string txt = s.substr(i);
                if (!txt.empty()) {
                    Node* n = new Node();
                    n->isText = true;
                    n->text = txt;
                    n->parent = rawTarget;
                    rawTarget->children.push_back(n);
                }
                break;
            }
            if (e > i) {
                Node* n = new Node();
                n->isText = true;
                n->text = s.substr(i, e - i);
                n->parent = rawTarget;
                rawTarget->children.push_back(n);
            }
            forceRaw = false;
            i = e;
            rawTarget = nullptr;
            continue;
        }
        TagParse tp;
        size_t pos = i;
        if (!parseTag(s, pos, tp)) { i++; continue; }
        if (tp.name.empty()) { i = pos; continue; }
        i = pos;

        if (tp.isEnd) {
            int found = -1;
            for (int k = (int)stack.size() - 1; k >= 1; k--) {
                if (stack[k]->tag == tp.name) { found = k; break; }
            }
            if (found > 0) {
                stack.resize((size_t)found);
            }
            continue;
        }
        if (tp.name == "!doctype") continue;

        Node* n = new Node();
        n->tag = tp.name;
        n->attrs = std::move(tp.attrs);
        n->parent = stack.back();
        stack.back()->children.push_back(n);
        if (n->tag == "script") scripts.push_back(n);

        if (n->tag == "script" || n->tag == "style") {
            forceRaw = true;
            rawCloseTag = "</" + n->tag;
            rawTarget = n;
            continue;
        }
        if (!tp.selfClose && !isVoid(n->tag)) {
            while (stack.size() > 1 && implicitlyCloses(stack.back()->tag, n->tag)) {
                stack.pop_back();
            }
            stack.push_back(n);
        }
    }
    return true;
}

std::string Document::scriptContentById(const std::string& id) const {
    for (Node* sc : scripts) {
        const std::string* v = sc->attr("id");
        if (v && *v == id) return sc->textContent();
    }
    return "";
}

std::string Document::firstScriptContaining(const std::string& needle) const {
    for (Node* sc : scripts) {
        std::string t = sc->textContent();
        if (t.find(needle) != std::string::npos) return t;
    }
    return "";
}

}