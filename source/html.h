// source/html.h
// Implementation of HTML for Sinter Search
// https://github.com/is-nobody/sinter-search
// MIT license

#ifndef SINTER_HTML_H
#define SINTER_HTML_H

#include <stdbool.h>
#include <stddef.h>

#include "util.h"

typedef struct html_node html_node;   // one node of the parsed dom tree

// a dom node: either a text run (is_text) or an element with attributes
struct html_node {
    bool is_text;                              // true when this node holds plain text
    apx_str text;                              // text content when is_text is set
    apx_str tag;                               // lowercased tag name for elements
    apx_kv_vec attrs;                          // element attributes, keys lowercased
    html_node* parent;                         // parent node or null at the root
    html_node** children;                      // child node array
    size_t children_n, children_cap;           // child count and array capacity
    bool closing;                              // unused by the current parser
};

// frees a node and its whole subtree recursively
void html_node_free(html_node* n);

// looks up an attribute by name, case-insensitive, null when missing
const char* html_node_attr(const html_node* n, const char* name);
// checks whether the class attribute contains the given class
bool html_node_has_class(const html_node* n, const char* cls);
// returns the raw class attribute or an empty string when absent
const char* html_node_class_list(const html_node* n);

// collects descendants matching a tag name and/or class, caller frees the array
void html_node_select(const html_node* n, const char* tagName, const char* className,
                      html_node*** out, size_t* out_n);
// collects descendants having an attribute, optionally matching its value
void html_node_select_by_attr(const html_node* n, const char* attrName, const char* attrValue,
                              html_node*** out, size_t* out_n);
// returns the first descendant matching tag and/or class, null when none
html_node* html_node_select_first(const html_node* n, const char* tagName, const char* className);
// returns the first descendant whose direct text is non-blank after trimming
html_node* html_node_first_descendant_with_text(const html_node* n);
// walks ancestors for the nearest match of tag and/or class
html_node* html_node_closest(const html_node* n, const char* tagName, const char* className);

// appends all text content below the node, skipping script and style
void html_node_text_content(const html_node* n, apx_str* out);
// appends only the direct text children of the node, no recursion
void html_node_direct_text(const html_node* n, apx_str* out);

// a parsed html document: a synthetic root plus a side list of script nodes
typedef struct html_document {
    html_node root;                            // synthetic root holding top-level nodes
    html_node** scripts;                       // script nodes collected during parse
    size_t scripts_n, scripts_cap;              // script count and array capacity
} html_document;

// zeroes a document before parsing
void html_document_init(html_document* doc);
// frees the document tree and the script list
void html_document_free(html_document* doc);
// parses html text into the document tree, tolerating malformed input
bool html_document_parse(html_document* doc, const char* html_text, size_t len);

// writes the text content of the script element with the given id
void html_document_script_content_by_id(const html_document* doc, const char* id, apx_str* out);
// writes the text of the first script whose content contains needle
void html_document_first_script_containing(const html_document* doc, const char* needle,
                                           apx_str* out);

// decodes html entities (named, decimal and hex) from a raw byte run
void html_decode_entities(apx_str* out, const char* s, size_t n);

// extracts every substring between literal start and end markers
void html_regex_lite(apx_str_vec* out, const char* text, const char* start, const char* end);

#endif