#ifndef APEX_HTML_H
#define APEX_HTML_H

#include <stdbool.h>
#include <stddef.h>

#include "util.h"

typedef struct html_node html_node;

struct html_node {
    bool is_text;
    apx_str text;
    apx_str tag;
    apx_kv_vec attrs;
    html_node* parent;
    html_node** children;
    size_t children_n, children_cap;
    bool closing;
};

void html_node_free(html_node* n);

const char* html_node_attr(const html_node* n, const char* name);
bool html_node_has_class(const html_node* n, const char* cls);
const char* html_node_class_list(const html_node* n);

void html_node_select(const html_node* n, const char* tagName, const char* className,
                      html_node*** out, size_t* out_n);
void html_node_select_by_attr(const html_node* n, const char* attrName, const char* attrValue,
                              html_node*** out, size_t* out_n);
html_node* html_node_select_first(const html_node* n, const char* tagName, const char* className);
html_node* html_node_first_descendant_with_text(const html_node* n);
html_node* html_node_closest(const html_node* n, const char* tagName, const char* className);

void html_node_text_content(const html_node* n, apx_str* out);
void html_node_direct_text(const html_node* n, apx_str* out);

typedef struct html_document {
    html_node root;
    html_node** scripts;
    size_t scripts_n, scripts_cap;
} html_document;

void html_document_init(html_document* doc);
void html_document_free(html_document* doc);
bool html_document_parse(html_document* doc, const char* html_text, size_t len);

void html_document_script_content_by_id(const html_document* doc, const char* id, apx_str* out);
void html_document_first_script_containing(const html_document* doc, const char* needle,
                                           apx_str* out);

void html_decode_entities(apx_str* out, const char* s, size_t n);

void html_regex_lite(apx_str_vec* out, const char* text, const char* start, const char* end);

#endif