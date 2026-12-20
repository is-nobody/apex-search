#ifndef APEX_JSON_H
#define APEX_JSON_H

#include <stdbool.h>
#include <stddef.h>

#include "util.h"

typedef enum json_type {
    JSON_NULL = 0,
    JSON_BOOL,
    JSON_NUMBER,
    JSON_STRING,
    JSON_ARRAY,
    JSON_OBJECT
} json_type;

typedef struct json_member {
    apx_str key;
    struct json_value* val;
} json_member;

typedef struct json_value {
    json_type type;

    bool boolean;
    double number;
    apx_str raw_number;
    apx_str str;
    struct json_value** arr;
    size_t arr_n, arr_cap;
    json_member* obj;
    size_t obj_n, obj_cap;
} json_value;

json_value* json_parse(const char* text, size_t max_depth);

void json_value_free(json_value* v);

const json_value* json_get(const json_value* v, const char* key);
const json_value* json_at(const json_value* v, size_t i);
size_t json_size(const json_value* v);

static inline bool json_is_null(const json_value* v) { return v && v->type == JSON_NULL; }
static inline bool json_is_object(const json_value* v) { return v && v->type == JSON_OBJECT; }
static inline bool json_is_array(const json_value* v) { return v && v->type == JSON_ARRAY; }
static inline bool json_is_string(const json_value* v) { return v && v->type == JSON_STRING; }
static inline bool json_is_number(const json_value* v) { return v && v->type == JSON_NUMBER; }
static inline bool json_is_bool(const json_value* v) { return v && v->type == JSON_BOOL; }

static inline const char* json_as_string(const json_value* v) {
    return (v && v->type == JSON_STRING) ? v->str.data : "";
}
static inline double json_as_number(const json_value* v, double def) {
    return (v && v->type == JSON_NUMBER) ? v->number : def;
}
static inline int json_as_int(const json_value* v, int def) {
    return (v && v->type == JSON_NUMBER) ? (int)v->number : def;
}

void json_dump(apx_str* out, const json_value* v);
void json_escape(apx_str* out, const char* s);

json_value* json_make_object(void);
json_value* json_make_array(void);
json_value* json_make_string(const char* s);
json_value* json_make_number(double n);
json_value* json_make_bool(bool b);
json_value* json_make_null(void);

bool json_add_field(json_value* obj, const char* key, json_value* v);
bool json_push_item(json_value* arr, json_value* v);

#endif