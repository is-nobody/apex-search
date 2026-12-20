#include "inflate.h"

#include <string.h>

typedef struct bit_reader {
    const uint8_t* data;
    size_t size;
    size_t pos;
    uint32_t bit_buf;
    int bit_count;
} bit_reader;

static bool br_refill(bit_reader* br) {
    while (br->bit_count <= 24) {
        if (br->pos >= br->size) return false;
        br->bit_buf |= (uint32_t)br->data[br->pos++] << br->bit_count;
        br->bit_count += 8;
    }
    return true;
}

static int br_get_bit(bit_reader* br) {
    if (br->bit_count == 0 && !br_refill(br)) return -1;
    int b = br->bit_buf & 1;
    br->bit_buf >>= 1;
    br->bit_count--;
    return b;
}

static uint32_t br_get_bits(bit_reader* br, int n) {
    if (n == 0) return 0;
    while (br->bit_count < n) {
        if (br->pos >= br->size) return 0xFFFFFFFFu;
        br->bit_buf |= (uint32_t)br->data[br->pos++] << br->bit_count;
        br->bit_count += 8;
    }
    uint32_t v = br->bit_buf & ((1u << n) - 1);
    br->bit_buf >>= n;
    br->bit_count -= n;
    return v;
}

static void br_align_byte(bit_reader* br) {
    int drop = br->bit_count & 7;
    br->bit_buf >>= drop;
    br->bit_count -= drop;
}

static bool br_read_bytes(bit_reader* br, uint8_t* dst, size_t n) {
    while (n > 0) {
        if (br->bit_count >= 8) {
            *dst++ = (uint8_t)(br->bit_buf & 0xFF);
            br->bit_buf >>= 8;
            br->bit_count -= 8;
            n--;
        } else if (br->pos < br->size) {
            *dst++ = br->data[br->pos++];
            n--;
        } else {
            return false;
        }
    }
    return true;
}

typedef struct huffman {
    uint16_t counts[16];
    uint16_t symbols[288];
    int max_len;
} huffman;

static bool huffman_build(huffman* h, const uint8_t* lengths, int n) {
    memset(h->counts, 0, sizeof h->counts);
    for (int i = 0; i < n; i++) {
        if (lengths[i] > 15) return false;
        h->counts[lengths[i]]++;
    }
    h->counts[0] = 0;
    int left = 1;
    for (int len = 1; len <= 15; len++) {
        left <<= 1;
        left -= h->counts[len];
        if (left < 0) return false;
    }
    uint16_t offs[16];
    offs[0] = 0;
    offs[1] = 0;
    for (int len = 1; len < 15; len++) offs[len + 1] = offs[len] + h->counts[len];
    for (int i = 0; i < n; i++)
        if (lengths[i]) h->symbols[offs[lengths[i]]++] = (uint16_t)i;
    h->max_len = 0;
    for (int len = 15; len >= 1; len--)
        if (h->counts[len]) {
            h->max_len = len;
            break;
        }
    return true;
}

static int huffman_decode(const huffman* h, bit_reader* br) {
    int code = 0, first = 0, index = 0;
    for (int len = 1; len <= 15; len++) {
        int b = br_get_bit(br);
        if (b < 0) return -2;
        code |= b;
        int count = h->counts[len];
        if (code - count < first) return h->symbols[index + (code - first)];
        index += count;
        first += count;
        first <<= 1;
        code <<= 1;
    }
    return -1;
}

static const uint16_t LEN_BASE[29] = {3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
                                      35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258};
static const uint8_t LEN_EXTRA[29] = {0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
                                      3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0};
static const uint16_t DIST_BASE[30] = {1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
                                       257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145,
                                       8193, 12289, 16385, 24577};
static const uint8_t DIST_EXTRA[30] = {0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
                                       7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13};
static const uint8_t CLC_ORDER[19] = {16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15};

static bool inflate_raw(bit_reader* br, apx_str* out, size_t max_output) {
    for (;;) {
        int final_bit = br_get_bit(br);
        if (final_bit < 0) return false;
        uint32_t type = br_get_bits(br, 2);
        if (type == 0xFFFFFFFFu) return false;

        if (type == 0) {
            br_align_byte(br);
            uint8_t hdr[4];
            if (!br_read_bytes(br, hdr, 4)) return false;
            uint16_t len = (uint16_t)(hdr[0] | (hdr[1] << 8));
            uint16_t nlen = (uint16_t)(hdr[2] | (hdr[3] << 8));
            if ((uint16_t)~nlen != len) return false;
            if (out->len + len > max_output) return false;
            for (uint16_t i = 0; i < len; i++) {
                uint8_t b;
                if (!br_read_bytes(br, &b, 1)) return false;
                apx_str_append_ch(out, (char)b);
            }
        } else if (type == 1 || type == 2) {
            huffman lit, dist;
            if (type == 1) {
                uint8_t lengths[288];
                int i = 0;
                for (; i < 144; i++) lengths[i] = 8;
                for (; i < 256; i++) lengths[i] = 9;
                for (; i < 280; i++) lengths[i] = 7;
                for (; i < 288; i++) lengths[i] = 8;
                if (!huffman_build(&lit, lengths, 288)) return false;
                uint8_t dlengths[30];
                for (i = 0; i < 30; i++) dlengths[i] = 5;
                if (!huffman_build(&dist, dlengths, 30)) return false;
            } else {
                uint32_t hlit = br_get_bits(br, 5) + 257;
                uint32_t hdist = br_get_bits(br, 5) + 1;
                uint32_t hclen = br_get_bits(br, 4) + 4;
                if (hlit > 286 || hdist > 30) return false;
                uint8_t clc[19] = {0};
                for (uint32_t i = 0; i < hclen; i++) {
                    uint32_t v = br_get_bits(br, 3);
                    if (v == 0xFFFFFFFFu) return false;
                    clc[CLC_ORDER[i]] = (uint8_t)v;
                }
                huffman clh;
                if (!huffman_build(&clh, clc, 19)) return false;
                uint8_t lengths[288 + 32] = {0};
                uint32_t total = hlit + hdist, idx = 0;
                while (idx < total) {
                    int sym = huffman_decode(&clh, br);
                    if (sym < 0) return false;
                    if (sym < 16) {
                        lengths[idx++] = (uint8_t)sym;
                    } else if (sym == 16) {
                        if (idx == 0) return false;
                        uint8_t prev = lengths[idx - 1];
                        uint32_t rep = 3 + br_get_bits(br, 2);
                        if (rep == 0xFFFFFFFFu) return false;
                        while (rep-- && idx < total) lengths[idx++] = prev;
                    } else if (sym == 17) {
                        uint32_t rep = 3 + br_get_bits(br, 3);
                        if (rep == 0xFFFFFFFFu) return false;
                        while (rep-- && idx < total) lengths[idx++] = 0;
                    } else {
                        uint32_t rep = 11 + br_get_bits(br, 7);
                        if (rep == 0xFFFFFFFFu) return false;
                        while (rep-- && idx < total) lengths[idx++] = 0;
                    }
                }
                if (!huffman_build(&lit, lengths, (int)hlit)) return false;
                if (!huffman_build(&dist, lengths + hlit, (int)hdist)) return false;
            }
            for (;;) {
                int sym = huffman_decode(&lit, br);
                if (sym < 0) return false;
                if (sym < 256) {
                    if (out->len + 1 > max_output) return false;
                    apx_str_append_ch(out, (char)sym);
                } else if (sym == 256) {
                    break;
                } else {
                    sym -= 257;
                    if (sym >= 29) return false;
                    uint32_t extra = br_get_bits(br, LEN_EXTRA[sym]);
                    if (extra == 0xFFFFFFFFu) return false;
                    uint32_t len = LEN_BASE[sym] + extra;
                    int dsym = huffman_decode(&dist, br);
                    if (dsym < 0) return false;
                    if (dsym >= 30) return false;
                    uint32_t dextra = br_get_bits(br, DIST_EXTRA[dsym]);
                    if (dextra == 0xFFFFFFFFu) return false;
                    uint32_t dist = DIST_BASE[dsym] + dextra;
                    if (dist == 0 || dist > out->len) return false;
                    if (out->len + len > max_output) return false;
                    size_t src = out->len - dist;
                    for (uint32_t k = 0; k < len; k++)
                        apx_str_append_ch(out, out->data[src + k]);
                }
            }
        } else {
            return false;
        }
        if (final_bit == 1) break;
    }
    return true;
}

bool inflate_decompress(const char* in, size_t in_len, apx_str* out, inflate_format format,
                        size_t max_output) {
    if (in_len == 0) return false;
    const uint8_t* d = (const uint8_t*)in;
    size_t n = in_len;
    size_t off = 0;
    inflate_format fmt = format;

    if (fmt == INFLATE_AUTO) {
        if (n >= 2 && d[0] == 0x1F && d[1] == 0x8B) fmt = INFLATE_GZIP;
        else if (n >= 2 && ((d[0] & 0x0F) == 8) && ((((uint32_t)d[0] << 8) | d[1]) % 31 == 0))
            fmt = INFLATE_ZLIB;
        else
            fmt = INFLATE_RAW;
    }

    if (fmt == INFLATE_GZIP) {
        if (n < 18 || d[0] != 0x1F || d[1] != 0x8B || d[2] != 8) return false;
        uint8_t flg = d[3];
        off = 10;
        if (flg & 0x04) {
            if (off + 2 > n) return false;
            uint16_t xlen = (uint16_t)(d[off] | (d[off + 1] << 8));
            off += 2 + xlen;
        }
        if (flg & 0x08) {
            while (off < n && d[off]) off++;
            off++;
        }
        if (flg & 0x10) {
            while (off < n && d[off]) off++;
            off++;
        }
        if (flg & 0x02) off += 2;
        if (off >= n) return false;
    } else if (fmt == INFLATE_ZLIB) {
        if (n < 6) return false;
        if ((d[0] & 0x0F) != 8) return false;
        if ((d[1] & 0x20)) return false;
        off = 2;
    }

    bit_reader br = {d + off, n - off, 0, 0, 0};
    apx_str_clear(out);
    apx_str_reserve(out, in_len * 3);
    return inflate_raw(&br, out, max_output);
}