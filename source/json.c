// source/json.c
// Implementation of JSON for Sinter Search
// https://github.com/is-nobody/sinter-search
// MIT license

#include "json.h"

#include <ctype.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// cursor state for one parse run
typedef struct json_parser {
    const char* s;                                // the text being parsed
    size_t n;                                     // text length
    size_t i;                                     // current byte offset
    size_t max_depth;                             // recursion cap
    bool failed;                                  // set on any parse error
} json_parser;

// skips spaces, tabs, carriage returns and newlines
static void jp_skip_ws(json_parser* p) {
    while (p->i < p->n &&
           (p->s[p->i] == ' ' || p->s[p->i] == '\t' || p->s[p->i] == '\n' || p->s[p->i] == '\r'))
        p->i++;
}

// consumes lit at the cursor when it matches, true on match
static bool jp_literal(json_parser* p, const char* lit) {
    size_t k = strlen(lit);
    if (p->i + k <= p->n && memcmp(p->s + p->i, lit, k) == 0) {  // matches in range
        p->i += k;
        return true;
    }
    return false;
}

static json_value* jp_parse_value(json_parser* p, size_t depth);   // forward declaration

// parses a json string literal into out. handles the backslash escapes and
// \u escapes, including surrogate pairs, which are combined into one code
// point and then re-encoded as utf-8 bytes.
static bool jp_parse_string(json_parser* p, apx_str* out) {
    if (p->i >= p->n || p->s[p->i] != '"') {
        p->failed = true;                         // must open with a quote
        return false;
    }
    p->i++;                                       // consume opening quote
    apx_str_clear(out);
    apx_str_reserve(out, 1);
    while (p->i < p->n) {
        char c = p->s[p->i];
        if (c == '"') {
            p->i++;                               // consume closing quote
            return true;
        }
        if ((unsigned char)c < 0x20) {
            p->failed = true;                     // raw control chars are invalid
            return false;
        }
        if (c == '\\') {
            p->i++;                               // past the backslash
            if (p->i >= p->n) {
                p->failed = true;                 // escape cut off at the end
                return false;
            }
            char e = p->s[p->i++];
            switch (e) {
                case '"': apx_str_append_ch(out, '"'); break;
                case '\\': apx_str_append_ch(out, '\\'); break;
                case '/': apx_str_append_ch(out, '/'); break;
                case 'b': apx_str_append_ch(out, '\b'); break;
                case 'f': apx_str_append_ch(out, '\f'); break;
                case 'n': apx_str_append_ch(out, '\n'); break;
                case 'r': apx_str_append_ch(out, '\r'); break;
                case 't': apx_str_append_ch(out, '\t'); break;
                case 'u': {
                    if (p->i + 4 > p->n) {
                        p->failed = true;         // truncated hex digits
                        return false;
                    }
                    uint32_t cp = 0;
                    bool ok = true;
                    for (int k = 0; k < 4; k++) { // four hex digits
                        char hc = p->s[p->i + k];
                        cp <<= 4;
                        if (hc >= '0' && hc <= '9') cp |= (uint32_t)(hc - '0');
                        else if (hc >= 'a' && hc <= 'f') cp |= (uint32_t)(hc - 'a' + 10);
                        else if (hc >= 'A' && hc <= 'F') cp |= (uint32_t)(hc - 'A' + 10);
                        else {
                            ok = false;           // not a hex digit
                            break;
                        }
                    }
                    if (!ok) {
                        p->failed = true;
                        return false;
                    }
                    p->i += 4;                   // consumed the four digits
                    // a high surrogate may be followed by its low half
                    if (cp >= 0xD800 && cp <= 0xDBFF && p->i + 6 <= p->n && p->s[p->i] == '\\' &&
                        p->s[p->i + 1] == 'u') {
                        uint32_t lo = 0;
                        bool ok2 = true;
                        for (int k = 0; k < 4; k++) {  // four more hex digits
                            char hc = p->s[p->i + 2 + k];
                            lo <<= 4;
                            if (hc >= '0' && hc <= '9') lo |= (uint32_t)(hc - '0');
                            else if (hc >= 'a' && hc <= 'f') lo |= (uint32_t)(hc - 'a' + 10);
                            else if (hc >= 'A' && hc <= 'F') lo |= (uint32_t)(hc - 'A' + 10);
                            else {
                                ok2 = false;     // not a hex digit
                                break;
                            }
                        }
                        if (ok2 && lo >= 0xDC00 && lo <= 0xDFFF) {  // valid low surrogate
                            cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);  // combine
                            p->i += 6;
                        }
                    }
                    if (cp < 0x80) {
                        apx_str_append_ch(out, (char)cp);  // 1-byte utf-8
                    } else if (cp < 0x800) {
                        // 2-byte utf-8 sequence
                        apx_str_append_ch(out, (char)(0xC0 | (cp >> 6)));
                        apx_str_append_ch(out, (char)(0x80 | (cp & 0x3F)));
                    } else if (cp < 0x10000) {
                        // 3-byte utf-8 sequence
                        apx_str_append_ch(out, (char)(0xE0 | (cp >> 12)));
                        apx_str_append_ch(out, (char)(0x80 | ((cp >> 6) & 0x3F)));
                        apx_str_append_ch(out, (char)(0x80 | (cp & 0x3F)));
                    } else {
                        // 4-byte utf-8 sequence
                        apx_str_append_ch(out, (char)(0xF0 | (cp >> 18)));
                        apx_str_append_ch(out, (char)(0x80 | ((cp >> 12) & 0x3F)));
                        apx_str_append_ch(out, (char)(0x80 | ((cp >> 6) & 0x3F)));
                        apx_str_append_ch(out, (char)(0x80 | (cp & 0x3F)));
                    }
                    break;
                }
                default:
                    p->failed = true;            // unknown escape letter
                    return false;
            }
        } else {
            apx_str_append_ch(out, c);          // plain byte
            p->i++;
        }
    }
    p->failed = true;                           // end of text, unterminated
    return false;
}

// allocates a zeroed value of type t, aborts on oom
static json_value* json_new(json_type t) {
    json_value* v = (json_value*)calloc(1, sizeof *v);
    if (!v) {
        fprintf(stderr, "sinter: out of memory\n");
        abort();                                   // no recovery possible
    }
    v->type = t;
    return v;
}

// parses an object literal, "key": value pairs separated by commas
static json_value* jp_parse_object(json_parser* p, size_t depth) {
    p->i++;                                       // consume '{'
    json_value* v = json_new(JSON_OBJECT);
    jp_skip_ws(p);
    if (p->i < p->n && p->s[p->i] == '}') {       // empty object shortcut
        p->i++;
        return v;
    }
    while (p->i < p->n) {
        jp_skip_ws(p);
        if (p->i >= p->n || p->s[p->i] != '"') { // keys must be strings
            p->failed = true;
            json_value_free(v);
            return NULL;
        }
        apx_str key = {0};
        if (!jp_parse_string(p, &key)) {          // parse the member key
            apx_str_free(&key);
            json_value_free(v);
            return NULL;
        }
        jp_skip_ws(p);
        if (p->i >= p->n || p->s[p->i] != ':') {  // key must be followed by ':'
            p->failed = true;
            apx_str_free(&key);
            json_value_free(v);
            return NULL;
        }
        p->i++;                                   // consume ':'
        json_value* val = jp_parse_value(p, depth + 1);  // recurse for the value
        if (!val) {
            apx_str_free(&key);
            json_value_free(v);
            return NULL;
        }
        if (v->obj_n == v->obj_cap) {             // grow the member array
            v->obj_cap = v->obj_cap ? v->obj_cap * 2 : 8;
            v->obj = (json_member*)realloc(v->obj, v->obj_cap * sizeof(json_member));
            if (!v->obj) {
                fprintf(stderr, "sinter: out of memory\n");
                abort();
            }
        }
        v->obj[v->obj_n].key = key;               // takes key ownership
        v->obj[v->obj_n].val = val;
        v->obj_n++;
        jp_skip_ws(p);
        if (p->i < p->n && p->s[p->i] == ',') {  // another member follows
            p->i++;
            continue;
        }
        if (p->i < p->n && p->s[p->i] == '}') {   // closing brace, done
            p->i++;
            return v;
        }
        p->failed = true;                        // neither ',' nor '}' found
        json_value_free(v);
        return NULL;
    }
    p->failed = true;                            // ran out of text
    json_value_free(v);
    return NULL;
}

// parses an array literal, values separated by commas
static json_value* jp_parse_array(json_parser* p, size_t depth) {
    p->i++;                                       // consume '['
    json_value* v = json_new(JSON_ARRAY);
    jp_skip_ws(p);
    if (p->i < p->n && p->s[p->i] == ']') {       // empty array shortcut
        p->i++;
        return v;
    }
    while (p->i < p->n) {
        json_value* val = jp_parse_value(p, depth + 1);  // recurse for an item
        if (!val) {
            json_value_free(v);
            return NULL;
        }
        if (v->arr_n == v->arr_cap) {             // grow the item array
            v->arr_cap = v->arr_cap ? v->arr_cap * 2 : 8;
            v->arr = (json_value**)realloc(v->arr, v->arr_cap * sizeof(json_value*));
            if (!v->arr) {
                fprintf(stderr, "sinter: out of memory\n");
                abort();
            }
        }
        v->arr[v->arr_n++] = val;
        jp_skip_ws(p);
        if (p->i < p->n && p->s[p->i] == ',') {  // another item follows
            p->i++;
            continue;
        }
        if (p->i < p->n && p->s[p->i] == ']') {   // closing bracket, done
            p->i++;
            return v;
        }
        p->failed = true;                        // neither ',' nor ']' found
        json_value_free(v);
        return NULL;
    }
    p->failed = true;                            // ran out of text
    json_value_free(v);
    return NULL;
}

// dispatches on the first character to the matching parse function
static json_value* jp_parse_value(json_parser* p, size_t depth) {
    if (depth > p->max_depth) {                  // recursion cap, stops stack abuse
        p->failed = true;
        return NULL;
    }
    jp_skip_ws(p);
    if (p->i >= p->n) {                          // nothing left to parse
        p->failed = true;
        return NULL;
    }
    char c = p->s[p->i];
    if (c == '{') return jp_parse_object(p, depth);
    if (c == '[') return jp_parse_array(p, depth);
    if (c == '"') {
        json_value* v = json_new(JSON_STRING);   // parse into the value's own str
        if (!jp_parse_string(p, &v->str)) {
            json_value_free(v);
            return NULL;
        }
        return v;
    }
    if (c == 't') {
        if (jp_literal(p, "true")) {
            json_value* v = json_new(JSON_BOOL);
            v->boolean = true;
            return v;
        }
        p->failed = true;
        return NULL;
    }
    if (c == 'f') {
        if (jp_literal(p, "false")) {
            json_value* v = json_new(JSON_BOOL);
            v->boolean = false;
            return v;
        }
        p->failed = true;
        return NULL;
    }
    if (c == 'n') {
        if (jp_literal(p, "null")) return json_new(JSON_NULL);
        p->failed = true;
        return NULL;
    }
    size_t start = p->i;                         // number text start
    if (p->s[p->i] == '-') p->i++;               // leading minus
    while (p->i < p->n &&
           (isdigit((unsigned char)p->s[p->i]) || p->s[p->i] == '.' || p->s[p->i] == 'e' ||
            p->s[p->i] == 'E' || p->s[p->i] == '+' || p->s[p->i] == '-'))
        p->i++;                                  // digits, dot and exponent
    if (p->i == start) {                         // no number at all
        p->failed = true;
        return NULL;
    }
    json_value* v = json_new(JSON_NUMBER);
    apx_str_assign(&v->raw_number, p->s + start, p->i - start);  // keep the raw text
    v->number = strtod(v->raw_number.data, NULL);  // and the parsed value
    return v;
}

// parses text into a value tree, null when invalid. some engines wrap their
// json in junk like "while(1);{...}", so on failure a second attempt is made
// from the first '{' or '[' found in the input before giving up entirely.
json_value* json_parse(const char* text, size_t max_depth) {
    apx_str t = {0};
    apx_str_assign_c(&t, text);
    util_trim(&t);                              // drop surrounding noise

    json_parser p = {t.data, t.len, 0, max_depth, false};
    json_value* v = jp_parse_value(&p, 0);
    if (p.failed) {
        json_value_free(v);
        const char* a = strchr(t.data, '{');   // first object opener
        const char* b = strchr(t.data, '[');    // first array opener
        const char* start = NULL;
        if (a && b) start = a < b ? a : b;     // whichever comes first
        else if (a) start = a;
        else if (b) start = b;
        if (start && start > t.data) {         // retry from the first opener
            json_parser p2 = {start, t.len - (size_t)(start - t.data), 0, max_depth, false};
            json_value* v2 = jp_parse_value(&p2, 0);
            if (!p2.failed) {
                apx_str_free(&t);
                return v2;                      // rescued the payload
            }
            json_value_free(v2);
        }
        apx_str_free(&t);
        return NULL;                            // unrecoverable input
    }
    apx_str_free(&t);
    return v;
}

// frees a value tree recursively
void json_value_free(json_value* v) {
    if (!v) return;
    apx_str_free(&v->raw_number);
    apx_str_free(&v->str);
    for (size_t i = 0; i < v->arr_n; i++) json_value_free(v->arr[i]);  // free each item
    free(v->arr);
    for (size_t i = 0; i < v->obj_n; i++) {     // free each member
        apx_str_free(&v->obj[i].key);
        json_value_free(v->obj[i].val);
    }
    free(v->obj);
    free(v);
}

// object field lookup by key, null when missing
const json_value* json_get(const json_value* v, const char* key) {
    if (!v || v->type != JSON_OBJECT) return NULL;
    for (size_t i = 0; i < v->obj_n; i++)      // linear scan, objects stay small
        if (strcmp(apx_cstr(&v->obj[i].key), key) == 0) return v->obj[i].val;
    return NULL;
}

// array element lookup by index, null when out of range
const json_value* json_at(const json_value* v, size_t i) {
    if (!v || v->type != JSON_ARRAY || i >= v->arr_n) return NULL;
    return v->arr[i];
}

// element count for arrays and objects, zero otherwise
size_t json_size(const json_value* v) {
    if (!v) return 0;
    if (v->type == JSON_ARRAY) return v->arr_n;
    if (v->type == JSON_OBJECT) return v->obj_n;
    return 0;
}

// appends s as a quoted json string with the mandatory escapes
static void dump_string(apx_str* out, const char* s) {
    apx_str_append_ch(out, '"');
    for (const unsigned char* p = (const unsigned char*)s; *p; p++) {
        unsigned char c = *p;
        switch (c) {
            case '"': apx_str_append_c(out, "\\\""); break;
            case '\\': apx_str_append_c(out, "\\\\"); break;
            case '\b': apx_str_append_c(out, "\\b"); break;
            case '\f': apx_str_append_c(out, "\\f"); break;
            case '\n': apx_str_append_c(out, "\\n"); break;
            case '\r': apx_str_append_c(out, "\\r"); break;
            case '\t': apx_str_append_c(out, "\\t"); break;
            default:
                if (c < 0x20) {                  // control char, escape as \u
                    char buf[8];
                    snprintf(buf, sizeof buf, "\\u%04x", c);
                    apx_str_append_c(out, buf);
                } else {
                    apx_str_append_ch(out, (char)c);  // printable, as-is
                }
        }
    }
    apx_str_append_ch(out, '"');
}

// recursive serializer producing compact json text
static void dump_rec(apx_str* out, const json_value* v) {
    if (!v) return;
    switch (v->type) {
        case JSON_NULL:
            apx_str_append_c(out, "null");
            break;
        case JSON_BOOL:
            apx_str_append_c(out, v->boolean ? "true" : "false");
            break;
        case JSON_NUMBER: {
            if (v->raw_number.len) {              // keep original text when we have it
                apx_str_append_str(out, &v->raw_number);
            } else {
                char buf[32];
                // integral values print without a decimal point
                if (v->number == (double)(long long)v->number)
                    snprintf(buf, sizeof buf, "%lld", (long long)v->number);
                else
                    snprintf(buf, sizeof buf, "%g", v->number);
                apx_str_append_c(out, buf);
            }
            break;
        }
        case JSON_STRING:
            dump_string(out, apx_cstr(&v->str));
            break;
        case JSON_ARRAY: {
            apx_str_append_ch(out, '[');
            for (size_t i = 0; i < v->arr_n; i++) {
                if (i) apx_str_append_ch(out, ',');  // comma between items
                dump_rec(out, v->arr[i]);
            }
            apx_str_append_ch(out, ']');
            break;
        }
        case JSON_OBJECT: {
            apx_str_append_ch(out, '{');
            for (size_t i = 0; i < v->obj_n; i++) {
                if (i) apx_str_append_ch(out, ',');  // comma between members
                dump_string(out, apx_cstr(&v->obj[i].key));
                apx_str_append_ch(out, ':');
                dump_rec(out, v->obj[i].val);
            }
            apx_str_append_ch(out, '}');
            break;
        }
    }
}

// appends s escaped as json string content, without the surrounding quotes
void json_escape(apx_str* out, const char* s) {
    apx_str tmp = {0};
    dump_string(&tmp, s);                        // reuse the dumper, then
    if (tmp.len >= 2) apx_str_append(out, tmp.data + 1, tmp.len - 2);  // strip quotes
    apx_str_free(&tmp);
}

// serializes v to compact json text
void json_dump(apx_str* out, const json_value* v) {
    dump_rec(out, v);
}

// creates an empty object value
json_value* json_make_object(void) { return json_new(JSON_OBJECT); }
// creates an empty array value
json_value* json_make_array(void) { return json_new(JSON_ARRAY); }
// creates a string value copying s
json_value* json_make_string(const char* s) {
    json_value* v = json_new(JSON_STRING);
    apx_str_assign_c(&v->str, s);
    return v;
}
// creates a number value
json_value* json_make_number(double n) {
    json_value* v = json_new(JSON_NUMBER);
    v->number = n;
    return v;
}
// creates a bool value
json_value* json_make_bool(bool b) {
    json_value* v = json_new(JSON_BOOL);
    v->boolean = b;
    return v;
}
// creates a null value
json_value* json_make_null(void) { return json_new(JSON_NULL); }

// appends a field to obj, frees v and returns false on wrong container
bool json_add_field(json_value* obj, const char* key, json_value* v) {
    if (!obj || obj->type != JSON_OBJECT || !v) {  // wrong container or null
        json_value_free(v);                       // caller expects ownership transfer
        return false;
    }
    if (obj->obj_n == obj->obj_cap) {             // grow the member array
        obj->obj_cap = obj->obj_cap ? obj->obj_cap * 2 : 8;
        obj->obj = (json_member*)realloc(obj->obj, obj->obj_cap * sizeof(json_member));
        if (!obj->obj) {
            fprintf(stderr, "sinter: out of memory\n");
            abort();
        }
    }
    obj->obj[obj->obj_n].key = (apx_str){0};
    apx_str_assign_c(&obj->obj[obj->obj_n].key, key);
    obj->obj[obj->obj_n].val = v;
    obj->obj_n++;
    return true;
}

// appends v to arr, frees v and returns false on wrong container
bool json_push_item(json_value* arr, json_value* v) {
    if (!arr || arr->type != JSON_ARRAY || !v) {  // wrong container or null
        json_value_free(v);                       // caller expects ownership transfer
        return false;
    }
    if (arr->arr_n == arr->arr_cap) {             // grow the item array
        arr->arr_cap = arr->arr_cap ? arr->arr_cap * 2 : 8;
        arr->arr = (json_value**)realloc(arr->arr, arr->arr_cap * sizeof(json_value*));
        if (!arr->arr) {
            fprintf(stderr, "sinter: out of memory\n");
            abort();
        }
    }
    arr->arr[arr->arr_n++] = v;
    return true;
}