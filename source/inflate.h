// source/inflate.h
// Implementation of Inflate for Sinter Search
// https://github.com/is-nobody/sinter-search
// MIT license

#ifndef SINTER_INFLATE_H
#define SINTER_INFLATE_H

#include <stdbool.h>
#include <stddef.h>

#include "util.h"

// wrapper format around the raw deflate payload
// auto sniffs gzip/zlib magic bytes and otherwise assumes raw deflate
typedef enum inflate_format {
    INFLATE_GZIP,                                  // gzip member with header and trailer
    INFLATE_ZLIB,                                  // zlib stream with a 2-byte header
    INFLATE_RAW,                                   // bare deflate data
    INFLATE_AUTO                                   // sniff the input, else raw
} inflate_format;

// decompresses gzip/zlib/raw deflate input into out, capped at max_output
bool inflate_decompress(const char* in, size_t in_len, apx_str* out, inflate_format format,
                        size_t max_output);

#endif