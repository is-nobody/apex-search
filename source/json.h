// source/json.h
// Implementation of JSON for Sinter Search
// https://github.com/is-nobody/sinter-search
// MIT license

#ifndef SINTER_JSON_H
#define SINTER_JSON_H

#include <stdbool.h>
#include <stddef.h>

#include "util.h"

// kinds of json values
typedef enum json_type {
    JSON_NULL = 0,   // null literal
    JSON_BOOL,       // true or false
    JSON_NUMBER,     // double plus raw text
    JSON_STRING,     // utf-8 string
    JSON_ARRAY,      // list of values
    JSON_OBJECT      // key/value pairs
} json_type;

// one key/value entry of an object
typedef struct json_member {
    apx_str key;                                   // member key
    struct json_value* val;                        // owned member value
} json_member;

// tagged union holding any json value
typedef struct json_value {
    json_type type;                                // discriminant

    bool boolean;                                  // payload when type is bool
    double number;                                 // parsed payload for numbers
    apx_str raw_number;                            // original number text
    apx_str str;                                   // payload when type is string
    struct json_value** arr;                       // array items
    size_t arr_n, arr_cap;                         // array count and capacity
    json_member* obj;                              // object members
    size_t obj_n, obj_cap;                         // member count and capacity
} json_value;

// parses text into a value tree, null when invalid
json_value* json_parse(const char* text, size_t max_depth);

// frees a value tree recursively
void json_value_free(json_value* v);

// object field lookup by key, null when missing
const json_value* json_get(const json_value* v, const char* key);
// array element lookup by index, null when out of range
const json_value* json_at(const json_value* v, size_t i);
// element count for arrays and objects, zero otherwise
size_t json_size(const json_value* v);

// true when v exists and is null
static inline bool json_is_null(const json_value* v) { return v && v->type == JSON_NULL; }
// true when v exists and is an object
static inline bool json_is_object(const json_value* v) { return v && v->type == JSON_OBJECT; }
// true when v exists and is an array
static inline bool json_is_array(const json_value* v) { return v && v->type == JSON_ARRAY; }
// true when v exists and is a string
static inline bool json_is_string(const json_value* v) { return v && v->type == JSON_STRING; }
// true when v exists and is a number
static inline bool json_is_number(const json_value* v) { return v && v->type == JSON_NUMBER; }
// true when v exists and is a bool
static inline bool json_is_bool(const json_value* v) { return v && v->type == JSON_BOOL; }

// string payload or "" when v is not a string
static inline const char* json_as_string(const json_value* v) {
    return (v && v->type == JSON_STRING) ? v->str.data : "";
}
// number payload or def when v is not a number
static inline double json_as_number(const json_value* v, double def) {
    return (v && v->type == JSON_NUMBER) ? v->number : def;
}
// number payload truncated to int, or def
static inline int json_as_int(const json_value* v, int def) {
    return (v && v->type == JSON_NUMBER) ? (int)v->number : def;
}

// serializes v to compact json text
void json_dump(apx_str* out, const json_value* v);
// appends s escaped as json string content
void json_escape(apx_str* out, const char* s);

// creates an empty object value
json_value* json_make_object(void);
// creates an empty array value
json_value* json_make_array(void);
// creates a string value copying s
json_value* json_make_string(const char* s);
// creates a number value
json_value* json_make_number(double n);
// creates a bool value
json_value* json_make_bool(bool b);
// creates a null value
json_value* json_make_null(void);

// appends a field to obj, frees v on wrong container
bool json_add_field(json_value* obj, const char* key, json_value* v);
// appends v to arr, frees v on wrong container
bool json_push_item(json_value* arr, json_value* v);

#endif