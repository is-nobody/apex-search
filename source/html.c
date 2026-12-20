#include "html.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static html_node* node_new(void) {
    html_node* n = (html_node*)calloc(1, sizeof *n);
    if (!n) {
        apx_oom();
    }
    return n;
}

void html_node_free(html_node* n) {
    if (!n) return;
    for (size_t i = 0; i < n->children_n; i++) html_node_free(n->children[i]);
    free(n->children);
    apx_kv_vec_free(&n->attrs);
    apx_str_free(&n->text);
    apx_str_free(&n->tag);
    free(n);
}

const char* html_node_attr(const html_node* n, const char* name) {
    for (size_t i = 0; i < n->attrs.n; i++)
        if (util_iequals(apx_cstr(&n->attrs.items[i].key), name))
            return apx_cstr(&n->attrs.items[i].val);
    return NULL;
}

bool html_node_has_class(const html_node* n, const char* cls) {
    const char* c = html_node_attr(n, "class");
    if (!c) return false;
    apx_str_vec words = {0};
    util_split(&words, c, ' ');
    bool found = false;
    for (size_t i = 0; i < words.n; i++)
        if (strcmp(apx_cstr(&words.items[i]), cls) == 0) {
            found = true;
            break;
        }
    apx_str_vec_free(&words);
    return found;
}

const char* html_node_class_list(const html_node* n) {
    const char* c = html_node_attr(n, "class");
    return c ? c : "";
}

typedef struct node_ptr_vec {
    html_node** items;
    size_t n, cap;
} node_ptr_vec;

static void npv_push(node_ptr_vec* v, html_node* n) {
    if (v->n == v->cap) {
        v->cap = v->cap ? v->cap * 2 : 16;
        v->items = (html_node**)realloc(v->items, v->cap * sizeof(html_node*));
        if (!v->items) {
            apx_oom();
        }
    }
    v->items[v->n++] = n;
}

static void select_rec(const html_node* n, const char* tagName, const char* cls,
                       node_ptr_vec* out) {
    for (size_t i = 0; i < n->children_n; i++) {
        html_node* c = n->children[i];
        if (c->is_text) continue;
        if ((!tagName || !tagName[0] || strcmp(apx_cstr(&c->tag), tagName) == 0) &&
            (!cls || !cls[0] || html_node_has_class(c, cls)))
            npv_push(out, c);
        select_rec(c, tagName, cls, out);
    }
}

void html_node_select(const html_node* n, const char* tagName, const char* className,
                      html_node*** out, size_t* out_n) {
    node_ptr_vec v = {0};
    select_rec(n, tagName, className, &v);
    *out = v.items;
    *out_n = v.n;
}

static void select_by_attr_rec(const html_node* n, const char* name, const char* value,
                               node_ptr_vec* out) {
    for (size_t i = 0; i < n->children_n; i++) {
        html_node* c = n->children[i];
        if (c->is_text) continue;
        const char* v = html_node_attr(c, name);
        if (v && (!value || !value[0] || strcmp(v, value) == 0)) npv_push(out, c);
        select_by_attr_rec(c, name, value, out);
    }
}

void html_node_select_by_attr(const html_node* n, const char* attrName, const char* attrValue,
                              html_node*** out, size_t* out_n) {
    node_ptr_vec v = {0};
    select_by_attr_rec(n, attrName, attrValue, &v);
    *out = v.items;
    *out_n = v.n;
}

html_node* html_node_select_first(const html_node* n, const char* tagName, const char* className) {
    html_node** v = NULL;
    size_t vn = 0;
    html_node_select(n, tagName, className, &v, &vn);
    html_node* r = vn ? v[0] : NULL;
    free(v);
    return r;
}

html_node* html_node_first_descendant_with_text(const html_node* n) {
    for (size_t i = 0; i < n->children_n; i++) {
        html_node* c = n->children[i];
        if (c->is_text) {
            apx_str t = {0};
            apx_str_assign(&t, apx_cstr(&c->text), c->text.len);
            util_trim(&t);
            bool empty = t.len == 0;
            apx_str_free(&t);
            if (!empty) return c;
        } else {
            html_node* r = html_node_first_descendant_with_text(c);
            if (r) return r;
        }
    }
    return NULL;
}

html_node* html_node_closest(const html_node* n, const char* tagName, const char* className) {
    for (html_node* p = n->parent; p; p = p->parent) {
        if (p->tag.len == 0) continue;
        if ((!tagName || !tagName[0] || strcmp(apx_cstr(&p->tag), tagName) == 0) &&
            (!className || !className[0] || html_node_has_class(p, className)))
            return p;
    }
    return NULL;
}

static void text_rec(const html_node* n, apx_str* out) {
    for (size_t i = 0; i < n->children_n; i++) {
        html_node* c = n->children[i];
        if (c->is_text) apx_str_append(out, apx_cstr(&c->text), c->text.len);
        else if (strcmp(apx_cstr(&c->tag), "script") != 0 &&
                 strcmp(apx_cstr(&c->tag), "style") != 0)
            text_rec(c, out);
    }
}

void html_node_text_content(const html_node* n, apx_str* out) {
    apx_str_clear(out);
    text_rec(n, out);
}

void html_node_direct_text(const html_node* n, apx_str* out) {
    apx_str_clear(out);
    for (size_t i = 0; i < n->children_n; i++)
        if (n->children[i]->is_text)
            apx_str_append(out, apx_cstr(&n->children[i]->text), n->children[i]->text.len);
}

static void append_utf8(apx_str* out, uint32_t cp) {
    if (cp < 0x80) {
        apx_str_append_ch(out, (char)cp);
    } else if (cp < 0x800) {
        apx_str_append_ch(out, (char)(0xC0 | (cp >> 6)));
        apx_str_append_ch(out, (char)(0x80 | (cp & 0x3F)));
    } else if (cp < 0x10000) {
        apx_str_append_ch(out, (char)(0xE0 | (cp >> 12)));
        apx_str_append_ch(out, (char)(0x80 | ((cp >> 6) & 0x3F)));
        apx_str_append_ch(out, (char)(0x80 | (cp & 0x3F)));
    } else {
        apx_str_append_ch(out, (char)(0xF0 | (cp >> 18)));
        apx_str_append_ch(out, (char)(0x80 | ((cp >> 12) & 0x3F)));
        apx_str_append_ch(out, (char)(0x80 | ((cp >> 6) & 0x3F)));
        apx_str_append_ch(out, (char)(0x80 | (cp & 0x3F)));
    }
}

typedef struct named_entity {
    const char* name;
    const char* value;
} named_entity;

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

void html_decode_entities(apx_str* out, const char* s, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (s[i] != '&') {
            apx_str_append_ch(out, s[i]);
            continue;
        }
        const char* semi = memchr(s + i + 1, ';', n - i - 1);
        if (!semi || (size_t)(semi - s) - i > 12) {
            apx_str_append_ch(out, '&');
            continue;
        }
        size_t entLen = (size_t)(semi - s) - i - 1;
        char ent[16];
        if (entLen >= sizeof ent) {
            apx_str_append_ch(out, '&');
            continue;
        }
        memcpy(ent, s + i + 1, entLen);
        ent[entLen] = '\0';
        if (entLen == 0) {
            apx_str_append_ch(out, '&');
            continue;
        }
        if (ent[0] == '#') {
            uint32_t cp = 0;
            bool ok = false;
            if (entLen > 1 && (ent[1] == 'x' || ent[1] == 'X')) {
                for (size_t k = 2; k < entLen; k++) {
                    char c = ent[k];
                    int v = (c >= '0' && c <= '9') ? c - '0'
                            : (c >= 'a' && c <= 'f') ? c - 'a' + 10
                            : (c >= 'A' && c <= 'F') ? c - 'A' + 10 : -1;
                    if (v < 0) break;
                    cp = cp * 16 + (uint32_t)v;
                    ok = k == entLen - 1;
                }
            } else {
                for (size_t k = 1; k < entLen; k++) {
                    if (!isdigit((unsigned char)ent[k])) break;
                    cp = cp * 10 + (uint32_t)(ent[k] - '0');
                    ok = k == entLen - 1;
                }
            }
            if (ok && cp > 0 && cp < 0x110000) {
                append_utf8(out, cp);
                i = (size_t)(semi - s);
                continue;
            }
            apx_str_append_ch(out, '&');
            continue;
        }
        bool matched = false;
        for (size_t k = 0; k < sizeof NAMED_ENTITIES / sizeof NAMED_ENTITIES[0]; k++) {
            if (strcmp(ent, NAMED_ENTITIES[k].name) == 0) {
                apx_str_append_c(out, NAMED_ENTITIES[k].value);
                matched = true;
                break;
            }
        }
        if (matched) i = (size_t)(semi - s);
        else apx_str_append_ch(out, '&');
    }
}

void html_regex_lite(apx_str_vec* out, const char* text, const char* start, const char* end) {
    size_t sn = strlen(start), en = strlen(end), tn = strlen(text);
    size_t pos = 0;
    for (;;) {
        const char* a = NULL;
        if (pos + sn <= tn) a = strstr(text + pos, start);
        if (!a) break;
        size_t ai = (size_t)(a - text) + sn;
        const char* b = NULL;
        if (ai + en <= tn) b = strstr(text + ai, end);
        if (!b) break;
        apx_str hit = {0};
        apx_str_assign(&hit, text + ai, (size_t)(b - text) - ai);
        apx_str_vec_push(out, hit);
        pos = (size_t)(b - text) + en;
    }
}

static const char* const VOID_TAGS[] = {
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link",
    "meta", "param", "source", "track", "wbr", "!doctype",
};

static bool is_void_tag(const char* tag) {
    for (size_t i = 0; i < sizeof VOID_TAGS / sizeof VOID_TAGS[0]; i++)
        if (strcmp(tag, VOID_TAGS[i]) == 0) return true;
    return false;
}

static bool implicitly_closes(const char* openTag, const char* newTag) {
    if (strcmp(openTag, "p") == 0 &&
        (strcmp(newTag, "p") == 0 || strcmp(newTag, "div") == 0 || strcmp(newTag, "ul") == 0 ||
         strcmp(newTag, "ol") == 0 || strcmp(newTag, "li") == 0 || strcmp(newTag, "h1") == 0 ||
         strcmp(newTag, "h2") == 0 || strcmp(newTag, "h3") == 0 || strcmp(newTag, "h4") == 0 ||
         strcmp(newTag, "table") == 0 || strcmp(newTag, "blockquote") == 0))
        return true;
    if (strcmp(openTag, "li") == 0 && strcmp(newTag, "li") == 0) return true;
    if (strcmp(openTag, "tr") == 0 &&
        (strcmp(newTag, "tr") == 0 || strcmp(newTag, "table") == 0))
        return true;
    if ((strcmp(openTag, "td") == 0 || strcmp(openTag, "th") == 0) &&
        (strcmp(newTag, "td") == 0 || strcmp(newTag, "th") == 0 || strcmp(newTag, "tr") == 0))
        return true;
    if (strcmp(openTag, "option") == 0 && strcmp(newTag, "option") == 0) return true;
    return false;
}

typedef struct tag_parse {
    bool is_end;
    bool self_close;
    apx_str name;
    apx_kv_vec attrs;
} tag_parse;

static void tag_parse_init(tag_parse* tp) {
    memset(tp, 0, sizeof *tp);
}

static void tag_parse_free(tag_parse* tp) {
    apx_str_free(&tp->name);
    apx_kv_vec_free(&tp->attrs);
}

static bool parse_tag(const char* s, size_t sn, size_t* pos, tag_parse* out) {
    size_t i = *pos + 1;
    if (i >= sn) return false;
    if (s[i] == '/') {
        out->is_end = true;
        i++;
    }
    size_t nameStart = i;
    while (i < sn && (isalnum((unsigned char)s[i]) || s[i] == '-' || s[i] == '!' || s[i] == '_' ||
                      s[i] == ':'))
        i++;
    apx_str_assign(&out->name, s + nameStart, i - nameStart);
    util_to_lower(&out->name);
    while (i < sn && s[i] != '>') {
        while (i < sn && isspace((unsigned char)s[i])) i++;
        if (i >= sn || s[i] == '>') break;
        if (s[i] == '/') {
            out->self_close = true;
            i++;
            continue;
        }
        size_t anStart = i;
        while (i < sn && s[i] != '=' && s[i] != '>' && s[i] != '/' && !isspace((unsigned char)s[i]))
            i++;
        apx_str an = {0};
        apx_str_assign(&an, s + anStart, i - anStart);
        util_to_lower(&an);
        apx_str av = {0};
        if (i < sn && s[i] == '=') {
            i++;
            while (i < sn && isspace((unsigned char)s[i])) i++;
            if (i < sn && (s[i] == '"' || s[i] == '\'')) {
                char q = s[i++];
                size_t vs = i;
                while (i < sn && s[i] != q) i++;
                apx_str_assign(&av, s + vs, i - vs);
                if (i < sn) i++;
            } else {
                size_t vs = i;
                while (i < sn && !isspace((unsigned char)s[i]) && s[i] != '>') i++;
                apx_str_assign(&av, s + vs, i - vs);
            }
        }
        if (an.len) {
            apx_str decoded = {0};
            html_decode_entities(&decoded, apx_cstr(&av), av.len);
            apx_kv kv = {an, decoded};
            apx_kv_vec_push(&out->attrs, kv);
        } else {
            apx_str_free(&an);
        }
        apx_str_free(&av);
    }
    if (i < sn && s[i] == '>') i++;
    *pos = i;
    return true;
}

void html_document_init(html_document* doc) {
    memset(doc, 0, sizeof *doc);
}

void html_document_free(html_document* doc) {
    for (size_t i = 0; i < doc->root.children_n; i++) html_node_free(doc->root.children[i]);
    free(doc->root.children);
    apx_kv_vec_free(&doc->root.attrs);
    apx_str_free(&doc->root.tag);
    apx_str_free(&doc->root.text);
    free(doc->scripts);
    memset(doc, 0, sizeof *doc);
}

static void doc_add_child(html_document* doc, html_node* parent, html_node* n) {
    (void)doc;
    if (parent->children_n == parent->children_cap) {
        parent->children_cap = parent->children_cap ? parent->children_cap * 2 : 8;
        parent->children =
            (html_node**)realloc(parent->children, parent->children_cap * sizeof(html_node*));
        if (!parent->children) {
            apx_oom();
        }
    }
    parent->children[parent->children_n++] = n;
    if (doc && strcmp(apx_cstr(&n->tag), "script") == 0 && !n->is_text) {
        if (doc->scripts_n == doc->scripts_cap) {
            doc->scripts_cap = doc->scripts_cap ? doc->scripts_cap * 2 : 8;
            doc->scripts =
                (html_node**)realloc(doc->scripts, doc->scripts_cap * sizeof(html_node*));
            if (!doc->scripts) {
                apx_oom();
            }
        }
        doc->scripts[doc->scripts_n++] = n;
    }
}

bool html_document_parse(html_document* doc, const char* html_text, size_t sn) {
    html_document_free(doc);
    html_document_init(doc);

    const char* s = html_text;

    html_node** stack = NULL;
    size_t stack_n = 0, stack_cap = 0;
#define STACK_PUSH(p)                                                      \
    do {                                                                   \
        if (stack_n == stack_cap) {                                        \
            stack_cap = stack_cap ? stack_cap * 2 : 32;                    \
            stack = (html_node**)realloc(stack, stack_cap * sizeof *stack); \
            if (!stack) {                                                  \
                fprintf(stderr, "apex: out of memory\n");                  \
                abort();                                                   \
            }                                                              \
        }                                                                  \
        stack[stack_n++] = (p);                                            \
    } while (0)

    STACK_PUSH(&doc->root);

    size_t i = 0;
    bool forceRaw = false;
    apx_str rawCloseTag = {0};
    html_node* rawTarget = NULL;

    while (i < sn) {
        if (s[i] != '<') {
            size_t next = i;
            while (next < sn && s[next] != '<') next++;
            if (next > i) {
                html_node* n = node_new();
                n->is_text = true;
                if (forceRaw && rawTarget) {
                    apx_str_assign(&n->text, s + i, next - i);
                    n->parent = rawTarget;
                    doc_add_child(NULL, rawTarget, n);
                } else {
                    html_decode_entities(&n->text, s + i, next - i);
                    n->parent = stack[stack_n - 1];
                    doc_add_child(NULL, stack[stack_n - 1], n);
                }
            }
            i = next;
            continue;
        }
        if (sn - i >= 4 && memcmp(s + i, "<!--", 4) == 0) {
            const char* e = NULL;
            for (size_t k = i + 4; k + 3 <= sn; k++) {
                if (s[k] == '-' && s[k + 1] == '-' && s[k + 2] == '>') {
                    e = s + k;
                    break;
                }
            }
            i = e ? (size_t)(e - s) + 3 : sn;
            continue;
        }
        if (forceRaw) {
            size_t rct = rawCloseTag.len;
            size_t e = sn;
            for (size_t k = i; k + rct <= sn; k++) {
                size_t j = 0;
                for (; j < rct; j++) {
                    char a = s[k + j], b = rawCloseTag.data[j];
                    if (a >= 'A' && a <= 'Z') a += 32;
                    if (a != b) break;
                }
                if (j == rct) {
                    e = k;
                    break;
                }
            }
            if (e == sn) {
                if (sn - i > 0) {
                    html_node* n = node_new();
                    n->is_text = true;
                    apx_str_assign(&n->text, s + i, sn - i);
                    n->parent = rawTarget;
                    doc_add_child(NULL, rawTarget, n);
                }
                break;
            }
            if (e > i) {
                html_node* n = node_new();
                n->is_text = true;
                apx_str_assign(&n->text, s + i, e - i);
                n->parent = rawTarget;
                doc_add_child(NULL, rawTarget, n);
            }
            forceRaw = false;
            i = e;
            rawTarget = NULL;
            continue;
        }
        tag_parse tp;
        tag_parse_init(&tp);
        size_t pos = i;
        if (!parse_tag(s, sn, &pos, &tp)) {
            tag_parse_free(&tp);
            i++;
            continue;
        }
        if (tp.name.len == 0) {
            tag_parse_free(&tp);
            i = pos;
            continue;
        }
        i = pos;

        if (tp.is_end) {
            int found = -1;
            for (int k = (int)stack_n - 1; k >= 1; k--) {
                if (strcmp(apx_cstr(&stack[k]->tag), apx_cstr(&tp.name)) == 0) {
                    found = k;
                    break;
                }
            }
            if (found > 0) stack_n = (size_t)found;
            tag_parse_free(&tp);
            continue;
        }
        if (strcmp(apx_cstr(&tp.name), "!doctype") == 0) {
            tag_parse_free(&tp);
            continue;
        }

        html_node* n = node_new();
        apx_str_assign(&n->tag, apx_cstr(&tp.name), tp.name.len);
        n->attrs = tp.attrs;
        tp.attrs.items = NULL;
        tp.attrs.n = tp.attrs.cap = 0;
        n->parent = stack[stack_n - 1];
        doc_add_child(doc, stack[stack_n - 1], n);

        if (strcmp(apx_cstr(&n->tag), "script") == 0 || strcmp(apx_cstr(&n->tag), "style") == 0) {
            forceRaw = true;
            apx_str_clear(&rawCloseTag);
            apx_str_append_c(&rawCloseTag, "</");
            apx_str_append_str(&rawCloseTag, &n->tag);
            rawTarget = n;
            tag_parse_free(&tp);
            continue;
        }
        if (!tp.self_close && !is_void_tag(apx_cstr(&n->tag))) {
            while (stack_n > 1 &&
                   implicitly_closes(apx_cstr(&stack[stack_n - 1]->tag), apx_cstr(&n->tag)))
                stack_n--;
            STACK_PUSH(n);
        }
        tag_parse_free(&tp);
    }

    apx_str_free(&rawCloseTag);
    free(stack);
#undef STACK_PUSH
    return true;
}

void html_document_script_content_by_id(const html_document* doc, const char* id, apx_str* out) {
    apx_str_clear(out);
    for (size_t i = 0; i < doc->scripts_n; i++) {
        const char* v = html_node_attr(doc->scripts[i], "id");
        if (v && strcmp(v, id) == 0) {
            html_node_text_content(doc->scripts[i], out);
            return;
        }
    }
}

void html_document_first_script_containing(const html_document* doc, const char* needle,
                                           apx_str* out) {
    apx_str_clear(out);
    for (size_t i = 0; i < doc->scripts_n; i++) {
        html_node_text_content(doc->scripts[i], out);
        if (util_contains(apx_cstr(out), needle)) return;
        apx_str_clear(out);
    }
}