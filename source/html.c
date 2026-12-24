// source/html.c
// Implementation of HTML for Sinter Search
// https://github.com/is-nobody/sinter-search
// MIT license

#include "html.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// allocates a zeroed html node, aborts on out of memory
static html_node* node_new(void) {
    html_node* n = (html_node*)calloc(1, sizeof *n);  // zeroed: null pointers, empty strings
    if (!n) {
        apx_oom();                                 // fatal on allocation failure
    }
    return n;
}

// frees a node and its whole subtree recursively
void html_node_free(html_node* n) {
    if (!n) return;                                // nothing to free
    for (size_t i = 0; i < n->children_n; i++) html_node_free(n->children[i]);  // free children
    free(n->children);                             // then the child array
    apx_kv_vec_free(&n->attrs);                   // free attribute vector
    apx_str_free(&n->text);                        // free text buffer
    apx_str_free(&n->tag);                         // free tag buffer
    free(n);                                       // free the node itself
}

// looks up an attribute by name, case-insensitive, null when missing
const char* html_node_attr(const html_node* n, const char* name) {
    for (size_t i = 0; i < n->attrs.n; i++)        // scan all attributes
        if (util_iequals(apx_cstr(&n->attrs.items[i].key), name))  // keys stored lowercased
            return apx_cstr(&n->attrs.items[i].val);
    return NULL;                                   // not found
}

// checks whether the space-separated class attribute contains cls
bool html_node_has_class(const html_node* n, const char* cls) {
    const char* c = html_node_attr(n, "class");   // get class attribute
    if (!c) return false;                          // no class attribute
    apx_str_vec words = {0};                       // split into words
    util_split(&words, c, ' ');
    bool found = false;
    for (size_t i = 0; i < words.n; i++)
        if (strcmp(apx_cstr(&words.items[i]), cls) == 0) {  // exact word match
            found = true;
            break;
        }
    apx_str_vec_free(&words);                     // free split vector
    return found;
}

// returns the raw class attribute or an empty string when absent
const char* html_node_class_list(const html_node* n) {
    const char* c = html_node_attr(n, "class");   // may be null
    return c ? c : "";                            // empty string stand-in
}

// growable vector of node pointers used to collect selection results
typedef struct node_ptr_vec {
    html_node** items;                             // backing array
    size_t n, cap;                                 // element count and capacity
} node_ptr_vec;

// appends a node pointer, growing the array geometrically
static void npv_push(node_ptr_vec* v, html_node* n) {
    if (v->n == v->cap) {                          // need to grow
        v->cap = v->cap ? v->cap * 2 : 16;         // double capacity, start at 16
        v->items = (html_node**)realloc(v->items, v->cap * sizeof(html_node*));
        if (!v->items) {
            apx_oom();                             // fatal on allocation failure
        }
    }
    v->items[v->n++] = n;                          // store and advance count
}

// recursively collects element descendants matching tag and/or class
static void select_rec(const html_node* n, const char* tagName, const char* cls,
                       node_ptr_vec* out) {
    for (size_t i = 0; i < n->children_n; i++) {
        html_node* c = n->children[i];
        if (c->is_text) continue;                  // skip text nodes
        if ((!tagName || !tagName[0] || strcmp(apx_cstr(&c->tag), tagName) == 0) &&   // tag matches
            (!cls || !cls[0] || html_node_has_class(c, cls)))   // class matches
            npv_push(out, c);
        select_rec(c, tagName, cls, out);          // recurse into subtree
    }
}

// collects all descendants matching tag and/or class, caller frees the array
void html_node_select(const html_node* n, const char* tagName, const char* className,
                      html_node*** out, size_t* out_n) {
    node_ptr_vec v = {0};                          // result accumulator
    select_rec(n, tagName, className, &v);
    *out = v.items;                                // hand out the array
    *out_n = v.n;                                  // and its length
}

// recursively collects descendants with a given attribute (and optional value)
static void select_by_attr_rec(const html_node* n, const char* name, const char* value,
                               node_ptr_vec* out) {
    for (size_t i = 0; i < n->children_n; i++) {
        html_node* c = n->children[i];
        if (c->is_text) continue;                  // skip text nodes
        const char* v = html_node_attr(c, name);   // attribute value or null
        if (v && (!value || !value[0] || strcmp(v, value) == 0)) npv_push(out, c);  // match, push
        select_by_attr_rec(c, name, value, out);   // recurse into subtree
    }
}

// collects all descendants having the attribute, caller frees the array
void html_node_select_by_attr(const html_node* n, const char* attrName, const char* attrValue,
                              html_node*** out, size_t* out_n) {
    node_ptr_vec v = {0};                          // result accumulator
    select_by_attr_rec(n, attrName, attrValue, &v);
    *out = v.items;                                // hand out the array
    *out_n = v.n;                                  // and its length
}

// returns the first descendant matching tag and/or class, null when none
html_node* html_node_select_first(const html_node* n, const char* tagName, const char* className) {
    html_node** v = NULL;
    size_t vn = 0;
    html_node_select(n, tagName, className, &v, &vn);  // full selection
    html_node* r = vn ? v[0] : NULL;              // first result or null
    free(v);                                       // free temp array
    return r;
}

// returns the first descendant holding non-blank text, depth-first
html_node* html_node_first_descendant_with_text(const html_node* n) {
    for (size_t i = 0; i < n->children_n; i++) {
        html_node* c = n->children[i];
        if (c->is_text) {
            apx_str t = {0};
            apx_str_assign(&t, apx_cstr(&c->text), c->text.len);
            util_trim(&t);                         // trim to test for blank
            bool empty = t.len == 0;               // blank after trim?
            apx_str_free(&t);
            if (!empty) return c;                  // first non-blank text node
        } else {
            html_node* r = html_node_first_descendant_with_text(c);  // recurse deeper
            if (r) return r;
        }
    }
    return NULL;                                   // nothing found
}

// walks ancestors to find the nearest match for tag and/or class
html_node* html_node_closest(const html_node* n, const char* tagName, const char* className) {
    for (html_node* p = n->parent; p; p = p->parent) {  // walk up the chain
        if (p->tag.len == 0) continue;             // skip text/synthetic nodes
        if ((!tagName || !tagName[0] || strcmp(apx_cstr(&p->tag), tagName) == 0) &&
            (!className || !className[0] || html_node_has_class(p, className)))
            return p;                              // nearest matching ancestor
    }
    return NULL;
}

// recursively accumulates text, skipping script and style subtrees
static void text_rec(const html_node* n, apx_str* out) {
    for (size_t i = 0; i < n->children_n; i++) {
        html_node* c = n->children[i];
        if (c->is_text) apx_str_append(out, apx_cstr(&c->text), c->text.len);  // direct text
        else if (strcmp(apx_cstr(&c->tag), "script") != 0 &&
                 strcmp(apx_cstr(&c->tag), "style") != 0)   // skip script and style
            text_rec(c, out);
    }
}

// replaces out with all text content below the node
void html_node_text_content(const html_node* n, apx_str* out) {
    apx_str_clear(out);                            // start fresh
    text_rec(n, out);
}

// replaces out with only the direct text children, no recursion
void html_node_direct_text(const html_node* n, apx_str* out) {
    apx_str_clear(out);                            // start fresh
    for (size_t i = 0; i < n->children_n; i++)
        if (n->children[i]->is_text)               // text children only
            apx_str_append(out, apx_cstr(&n->children[i]->text), n->children[i]->text.len);
}

// appends a unicode code point to out as utf-8 bytes
static void append_utf8(apx_str* out, uint32_t cp) {
    if (cp < 0x80) {                               // 1-byte ascii
        apx_str_append_ch(out, (char)cp);
    } else if (cp < 0x800) {                       // 2-byte sequence
        apx_str_append_ch(out, (char)(0xC0 | (cp >> 6)));   // lead byte, top 5 bits
        apx_str_append_ch(out, (char)(0x80 | (cp & 0x3F))); // continuation, low 6 bits
    } else if (cp < 0x10000) {                     // 3-byte sequence
        apx_str_append_ch(out, (char)(0xE0 | (cp >> 12)));        // lead byte
        apx_str_append_ch(out, (char)(0x80 | ((cp >> 6) & 0x3F))); // middle byte
        apx_str_append_ch(out, (char)(0x80 | (cp & 0x3F)));       // last byte
    } else {                                       // 4-byte sequence
        apx_str_append_ch(out, (char)(0xF0 | (cp >> 18)));        // lead byte
        apx_str_append_ch(out, (char)(0x80 | ((cp >> 12) & 0x3F))); // second byte
        apx_str_append_ch(out, (char)(0x80 | ((cp >> 6) & 0x3F)));  // third byte
        apx_str_append_ch(out, (char)(0x80 | (cp & 0x3F)));         // last byte
    }
}

// maps an entity name to its literal replacement text
typedef struct named_entity {
    const char* name;                              // entity name without & and ;
    const char* value;                              // replacement string, utf-8
} named_entity;

// common html entities beyond the numeric forms, matched by exact name
static const named_entity NAMED_ENTITIES[] = {
    {"amp", "&"}, {"lt", "<"}, {"gt", ">"}, {"quot", "\""}, {"apos", "'"},
    {"nbsp", " "}, {"hellip", "\xE2\x80\xA6"}, {"mdash", "\xE2\x80\x94"}, {"ndash", "\xE2\x80\x93"},
    {"rsquo", "\xE2\x80\x99"},
    {"lsquo", "\xE2\x80\x98"}, {"rdquo", "\xE2\x80\x9D"}, {"ldquo", "\xE2\x80\x9C"},
    {"laquo", "\xC2\xAB"}, {"raquo", "\xC2\xBB"}, {"times", "\xC3\x97"}, {"middot", "\xC2\xB7"},
    {"bull", "\xE2\x80\xA2"}, {"copy", "\xC2\xA9"}, {"reg", "\xC2\xAE"}, {"trade", "\xE2\x84\xA2"},
    {"deg", "\xC2\xB0"}, {"euro", "\xE2\x82\xAC"}, {"pound", "\xC2\xA3"}, {"sect", "\xC2\xA7"},
    {"para", "\xC2\xB6"}, {"minus", "\xE2\x88\x92"}, {"ensp", " "}, {"emsp", " "},
    {"thinsp", " "}, {"zwnj", ""}, {"zwj", ""}, {"shy", ""},
};

// decodes html entities in a raw run: named, decimal and hex numeric forms,
// appending the decoded text to out; anything unrecognised emits the '&' as-is
void html_decode_entities(apx_str* out, const char* s, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (s[i] != '&') {                          // not an entity start
            apx_str_append_ch(out, s[i]);           // copy verbatim
            continue;
        }
        const char* semi = memchr(s + i + 1, ';', n - i - 1);  // find the terminator
        if (!semi || (size_t)(semi - s) - i > 12) {  // missing ; or too long
            apx_str_append_ch(out, '&');            // emit the & literally
            continue;
        }
        size_t entLen = (size_t)(semi - s) - i - 1; // name length between & and ;
        char ent[16];
        if (entLen >= sizeof ent) {                // cannot fit the scratch buffer
            apx_str_append_ch(out, '&');
            continue;
        }
        memcpy(ent, s + i + 1, entLen);             // copy the entity body
        ent[entLen] = '\0';
        if (entLen == 0) {                          // "&;" keeps the literal &
            apx_str_append_ch(out, '&');
            continue;
        }
        if (ent[0] == '#') {                        // numeric character reference
            uint32_t cp = 0;
            bool ok = false;
            if (entLen > 1 && (ent[1] == 'x' || ent[1] == 'X')) {  // hex form
                for (size_t k = 2; k < entLen; k++) {
                    char c = ent[k];
                    int v = (c >= '0' && c <= '9') ? c - '0'
                            : (c >= 'a' && c <= 'f') ? c - 'a' + 10
                            : (c >= 'A' && c <= 'F') ? c - 'A' + 10 : -1;
                    if (v < 0) break;                // invalid hex digit
                    cp = cp * 16 + (uint32_t)v;      // accumulate value
                    ok = k == entLen - 1;            // full body consumed
                }
            } else {                                // decimal form
                for (size_t k = 1; k < entLen; k++) {
                    if (!isdigit((unsigned char)ent[k])) break;  // not a digit
                    cp = cp * 10 + (uint32_t)(ent[k] - '0');
                    ok = k == entLen - 1;
                }
            }
            if (ok && cp > 0 && cp < 0x110000) {    // valid unicode scalar value
                append_utf8(out, cp);                // emit utf-8
                i = (size_t)(semi - s);             // skip past the entity
                continue;
            }
            apx_str_append_ch(out, '&');            // invalid number, literal &
            continue;
        }
        bool matched = false;                       // named entity lookup
        for (size_t k = 0; k < sizeof NAMED_ENTITIES / sizeof NAMED_ENTITIES[0]; k++) {
            if (strcmp(ent, NAMED_ENTITIES[k].name) == 0) {
                apx_str_append_c(out, NAMED_ENTITIES[k].value);  // emit replacement
                matched = true;
                break;
            }
        }
        if (matched) i = (size_t)(semi - s);        // skip past the entity
        else apx_str_append_ch(out, '&');            // unknown name, literal &
    }
}

// extracts every substring between literal start and end markers
void html_regex_lite(apx_str_vec* out, const char* text, const char* start, const char* end) {
    size_t sn = strlen(start), en = strlen(end), tn = strlen(text);
    size_t pos = 0;                                 // scan position
    for (;;) {
        const char* a = NULL;
        if (pos + sn <= tn) a = strstr(text + pos, start);  // find opening marker
        if (!a) break;                              // no more opens
        size_t ai = (size_t)(a - text) + sn;         // content starts after marker
        const char* b = NULL;
        if (ai + en <= tn) b = strstr(text + ai, end);  // find closing marker
        if (!b) break;
        apx_str hit = {0};                          // captured inner text
        apx_str_assign(&hit, text + ai, (size_t)(b - text) - ai);
        apx_str_vec_push(out, hit);
        pos = (size_t)(b - text) + en;              // continue after this close
    }
}

// tags that never hold children, so they close themselves
static const char* const VOID_TAGS[] = {
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link",
    "meta", "param", "source", "track", "wbr", "!doctype",
};

// checks whether a tag is in the void set
static bool is_void_tag(const char* tag) {
    for (size_t i = 0; i < sizeof VOID_TAGS / sizeof VOID_TAGS[0]; i++)
        if (strcmp(tag, VOID_TAGS[i]) == 0) return true;  // found in the set
    return false;
}

// html5 implied close rules: some open tags are implicitly ended by the next
// sibling tag instead of an explicit close tag, so the parser pops them early
static bool implicitly_closes(const char* openTag, const char* newTag) {
    if (strcmp(openTag, "p") == 0 &&                // <p> closed by block starters
        (strcmp(newTag, "p") == 0 || strcmp(newTag, "div") == 0 || strcmp(newTag, "ul") == 0 ||
         strcmp(newTag, "ol") == 0 || strcmp(newTag, "li") == 0 || strcmp(newTag, "h1") == 0 ||
         strcmp(newTag, "h2") == 0 || strcmp(newTag, "h3") == 0 || strcmp(newTag, "h4") == 0 ||
         strcmp(newTag, "table") == 0 || strcmp(newTag, "blockquote") == 0))
        return true;
    if (strcmp(openTag, "li") == 0 && strcmp(newTag, "li") == 0) return true;  // new li closes li
    if (strcmp(openTag, "tr") == 0 &&
        (strcmp(newTag, "tr") == 0 || strcmp(newTag, "table") == 0))
        return true;
    if ((strcmp(openTag, "td") == 0 || strcmp(openTag, "th") == 0) &&
        (strcmp(newTag, "td") == 0 || strcmp(newTag, "th") == 0 || strcmp(newTag, "tr") == 0))
        return true;                                // new cell or row closes a cell
    if (strcmp(openTag, "option") == 0 && strcmp(newTag, "option") == 0) return true;  // new option
    return false;                                  // no implied close
}

// scratch record for one parsed tag: name, flags and attributes
typedef struct tag_parse {
    bool is_end;                                    // true when this is a close tag
    bool self_close;                                // true when it ends with />
    apx_str name;                                   // lowercased tag name
    apx_kv_vec attrs;                               // parsed attributes
} tag_parse;

// zeroes a tag parse record
static void tag_parse_init(tag_parse* tp) {
    memset(tp, 0, sizeof *tp);                      // zero everything
}

// frees the strings owned by a tag parse record
static void tag_parse_free(tag_parse* tp) {
    apx_str_free(&tp->name);                        // free name
    apx_kv_vec_free(&tp->attrs);                    // free attributes
}

// parses one tag starting at s[*pos] ('<') into out, advancing *pos past '>';
// handles close tags, self-close markers and quoted or bare attribute values,
// with names lowercased and values entity-decoded before storage
static bool parse_tag(const char* s, size_t sn, size_t* pos, tag_parse* out) {
    size_t i = *pos + 1;                            // skip '<'
    if (i >= sn) return false;                      // truncated tag
    if (s[i] == '/') {                              // close tag marker
        out->is_end = true;
        i++;
    }
    size_t nameStart = i;
    while (i < sn && (isalnum((unsigned char)s[i]) || s[i] == '-' || s[i] == '!' || s[i] == '_' ||
                      s[i] == ':'))                 // consume tag name chars
        i++;
    apx_str_assign(&out->name, s + nameStart, i - nameStart);
    util_to_lower(&out->name);                      // normalize to lowercase
    while (i < sn && s[i] != '>') {                 // attribute loop
        while (i < sn && isspace((unsigned char)s[i])) i++;  // skip whitespace
        if (i >= sn || s[i] == '>') break;          // end of tag
        if (s[i] == '/') {                          // self-close marker
            out->self_close = true;
            i++;
            continue;
        }
        size_t anStart = i;                        // attribute name starts here
        // scan up to '=', '>', '/' or whitespace to end the name
        while (i < sn && s[i] != '=' && s[i] != '>' && s[i] != '/' && !isspace((unsigned char)s[i]))
            i++;
        apx_str an = {0};
        apx_str_assign(&an, s + anStart, i - anStart);
        util_to_lower(&an);                         // attribute names lowercase
        apx_str av = {0};
        if (i < sn && s[i] == '=') {                // optional value
            i++;
            while (i < sn && isspace((unsigned char)s[i])) i++;  // skip space after '='
            if (i < sn && (s[i] == '"' || s[i] == '\'')) {  // quoted value
                char q = s[i++];                    // remember quote char
                size_t vs = i;
                while (i < sn && s[i] != q) i++;    // scan to closing quote
                apx_str_assign(&av, s + vs, i - vs);
                if (i < sn) i++;                    // skip the closing quote
            } else {                                // bare unquoted value
                size_t vs = i;
                while (i < sn && !isspace((unsigned char)s[i]) && s[i] != '>') i++;
                apx_str_assign(&av, s + vs, i - vs);
            }
        }
        if (an.len) {
            apx_str decoded = {0};
            html_decode_entities(&decoded, apx_cstr(&av), av.len);  // decode entities in value
            apx_kv kv = {an, decoded};
            apx_kv_vec_push(&out->attrs, kv);       // store key/value
        } else {
            apx_str_free(&an);                      // empty name, drop it
        }
        apx_str_free(&av);                          // av copied/decoded already
    }
    if (i < sn && s[i] == '>') i++;                 // consume '>'
    *pos = i;                                       // report new position
    return true;
}

// zeroes a document before parsing
void html_document_init(html_document* doc) {
    memset(doc, 0, sizeof *doc);                   // zero everything
}

// frees the document tree and script list, resetting to empty
void html_document_free(html_document* doc) {
    for (size_t i = 0; i < doc->root.children_n; i++) html_node_free(doc->root.children[i]);
    free(doc->root.children);                       // then the child array
    apx_kv_vec_free(&doc->root.attrs);
    apx_str_free(&doc->root.tag);
    apx_str_free(&doc->root.text);
    free(doc->scripts);                            // free script pointer array
    memset(doc, 0, sizeof *doc);                   // reset to empty
}

// appends a child node and registers script nodes on the document side list
static void doc_add_child(html_document* doc, html_node* parent, html_node* n) {
    (void)doc;                                      // doc used only for scripts below
    if (parent->children_n == parent->children_cap) {  // grow child array
        parent->children_cap = parent->children_cap ? parent->children_cap * 2 : 8;
        parent->children =
            (html_node**)realloc(parent->children, parent->children_cap * sizeof(html_node*));
        if (!parent->children) {
            apx_oom();                              // fatal on allocation failure
        }
    }
    parent->children[parent->children_n++] = n;     // append child
    if (doc && strcmp(apx_cstr(&n->tag), "script") == 0 && !n->is_text) {  // track scripts
        if (doc->scripts_n == doc->scripts_cap) {    // grow script array
            doc->scripts_cap = doc->scripts_cap ? doc->scripts_cap * 2 : 8;
            doc->scripts =
                (html_node**)realloc(doc->scripts, doc->scripts_cap * sizeof(html_node*));
            if (!doc->scripts) {
                apx_oom();                          // fatal on allocation failure
            }
        }
        doc->scripts[doc->scripts_n++] = n;
    }
}

// parses an html document into a tree under doc->root, tolerating malformed
// input: void tags, implied closes, script/style raw text and stray close tags
// are all recovered silently, so the function always returns true
bool html_document_parse(html_document* doc, const char* html_text, size_t sn) {
    html_document_free(doc);                       // drop any previous tree
    html_document_init(doc);

    const char* s = html_text;

    html_node** stack = NULL;                      // open element stack
    size_t stack_n = 0, stack_cap = 0;
// push a node onto the open-element stack, growing it geometrically
#define STACK_PUSH(p)                                                      \
    do {                                                                   \
        if (stack_n == stack_cap) {                                        \
            stack_cap = stack_cap ? stack_cap * 2 : 32;                    \
            stack = (html_node**)realloc(stack, stack_cap * sizeof *stack); \
            if (!stack) {                                                  \
                fprintf(stderr, "sinter: out of memory\n");                  \
                abort();                                                   \
            }                                                              \
        }                                                                  \
        stack[stack_n++] = (p);                                            \
    } while (0)

    STACK_PUSH(&doc->root);                       // root is always open

    size_t i = 0;                                  // scan position
    bool forceRaw = false;                         // raw text mode flag
    apx_str rawCloseTag = {0};                     // expected close tag text
    html_node* rawTarget = NULL;                   // node collecting raw text

    while (i < sn) {
        if (s[i] != '<') {                          // plain text run
            size_t next = i;
            while (next < sn && s[next] != '<') next++;  // scan to next '<'
            if (next > i) {
                html_node* n = node_new();
                n->is_text = true;                  // make a text node
                if (forceRaw && rawTarget) {        // inside script/style: raw text
                    apx_str_assign(&n->text, s + i, next - i);  // no entity decoding
                    n->parent = rawTarget;
                    doc_add_child(NULL, rawTarget, n);
                } else {                            // normal text: decode entities
                    html_decode_entities(&n->text, s + i, next - i);
                    n->parent = stack[stack_n - 1];
                    doc_add_child(NULL, stack[stack_n - 1], n);
                }
            }
            i = next;
            continue;
        }
        if (sn - i >= 4 && memcmp(s + i, "<!--", 4) == 0) {  // html comment
            const char* e = NULL;
            for (size_t k = i + 4; k + 3 <= sn; k++) {
                if (s[k] == '-' && s[k + 1] == '-' && s[k + 2] == '>') {  // find "-->"
                    e = s + k;
                    break;
                }
            }
            i = e ? (size_t)(e - s) + 3 : sn;       // skip past comment or rest
            continue;
        }
        if (forceRaw) {                             // looking for raw close tag
            size_t rct = rawCloseTag.len;            // e.g. "</script>"
            size_t e = sn;
            for (size_t k = i; k + rct <= sn; k++) {  // scan case-insensitively
                size_t j = 0;
                for (; j < rct; j++) {
                    char a = s[k + j], b = rawCloseTag.data[j];
                    if (a >= 'A' && a <= 'Z') a += 32;  // fold case
                    if (a != b) break;
                }
                if (j == rct) {                      // full match
                    e = k;
                    break;
                }
            }
            if (e == sn) {                           // no close tag found
                if (sn - i > 0) {                    // rest is raw text
                    html_node* n = node_new();
                    n->is_text = true;
                    apx_str_assign(&n->text, s + i, sn - i);
                    n->parent = rawTarget;
                    doc_add_child(NULL, rawTarget, n);
                }
                break;                               // stop at end of input
            }
            if (e > i) {                             // emit preceding raw text
                html_node* n = node_new();
                n->is_text = true;
                apx_str_assign(&n->text, s + i, e - i);
                n->parent = rawTarget;
                doc_add_child(NULL, rawTarget, n);
            }
            forceRaw = false;                         // leave raw mode
            i = e;
            rawTarget = NULL;
            continue;
        }
        tag_parse tp;
        tag_parse_init(&tp);
        size_t pos = i;
        if (!parse_tag(s, sn, &pos, &tp)) {          // unparseable fragment
            tag_parse_free(&tp);
            i++;
            continue;
        }
        if (tp.name.len == 0) {                      // no tag name, skip it
            tag_parse_free(&tp);
            i = pos;
            continue;
        }
        i = pos;

        if (tp.is_end) {                             // close tag
            int found = -1;
            for (int k = (int)stack_n - 1; k >= 1; k--) {  // find matching open
                if (strcmp(apx_cstr(&stack[k]->tag), apx_cstr(&tp.name)) == 0) {
                    found = k;
                    break;
                }
            }
            if (found > 0) stack_n = (size_t)found;   // pop through the match
            tag_parse_free(&tp);
            continue;
        }
        if (strcmp(apx_cstr(&tp.name), "!doctype") == 0) {  // doctype: skip
            tag_parse_free(&tp);
            continue;
        }

        html_node* n = node_new();                   // create element node
        apx_str_assign(&n->tag, apx_cstr(&tp.name), tp.name.len);
        n->attrs = tp.attrs;                         // take ownership
        tp.attrs.items = NULL;                       // so tp free leaves them alone
        tp.attrs.n = tp.attrs.cap = 0;
        n->parent = stack[stack_n - 1];
        doc_add_child(doc, stack[stack_n - 1], n);

        // script and style contents are consumed as raw text below
        if (strcmp(apx_cstr(&n->tag), "script") == 0 || strcmp(apx_cstr(&n->tag), "style") == 0) {
            forceRaw = true;                         // contents are raw text
            apx_str_clear(&rawCloseTag);
            apx_str_append_c(&rawCloseTag, "</");   // build "</script" matcher
            apx_str_append_str(&rawCloseTag, &n->tag);
            rawTarget = n;
            tag_parse_free(&tp);
            continue;
        }
        if (!tp.self_close && !is_void_tag(apx_cstr(&n->tag))) {  // stays open
            while (stack_n > 1 &&
                   implicitly_closes(apx_cstr(&stack[stack_n - 1]->tag), apx_cstr(&n->tag)))
                stack_n--;                           // pop implicitly closed tags
            STACK_PUSH(n);                          // push as current open
        }
        tag_parse_free(&tp);
    }

    apx_str_free(&rawCloseTag);                     // free scratch
    free(stack);                                     // free open stack
#undef STACK_PUSH
    return true;                                     // parse never fails outright
}

// writes the text content of the script element with the given id
void html_document_script_content_by_id(const html_document* doc, const char* id, apx_str* out) {
    apx_str_clear(out);
    for (size_t i = 0; i < doc->scripts_n; i++) {    // scan script side list
        const char* v = html_node_attr(doc->scripts[i], "id");
        if (v && strcmp(v, id) == 0) {              // id matches
            html_node_text_content(doc->scripts[i], out);
            return;
        }
    }
}

// writes the text of the first script whose content contains needle
void html_document_first_script_containing(const html_document* doc, const char* needle,
                                           apx_str* out) {
    apx_str_clear(out);
    for (size_t i = 0; i < doc->scripts_n; i++) {    // scan script side list
        html_node_text_content(doc->scripts[i], out);
        if (util_contains(apx_cstr(out), needle)) return;  // found it
        apx_str_clear(out);                          // reset for next script
    }
}