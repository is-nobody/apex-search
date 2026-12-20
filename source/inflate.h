#ifndef APEX_INFLATE_H
#define APEX_INFLATE_H

#include <stdbool.h>
#include <stddef.h>

#include "util.h"

typedef enum inflate_format {
    INFLATE_GZIP,
    INFLATE_ZLIB,
    INFLATE_RAW,
    INFLATE_AUTO
} inflate_format;

bool inflate_decompress(const char* in, size_t in_len, apx_str* out, inflate_format format,
                        size_t max_output);

#endif