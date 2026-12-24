// source/inflate.c
// Implementation of Inflate for Sinter Search
// https://github.com/is-nobody/sinter-search
// MIT license

#include "inflate.h"

#include <string.h>

// lsb-first bit reader over a byte buffer, per rfc 1951 bit ordering
typedef struct bit_reader {
    const uint8_t* data;                           // input bytes
    size_t size;                                  // input size in bytes
    size_t pos;                                   // next byte to load into the bit buffer
    uint32_t bit_buf;                             // pending bits, lowest bit first
    int bit_count;                                // valid bits in bit_buf
} bit_reader;

// fills the bit buffer until at least 25 bits are pending, false at end of input
static bool br_refill(bit_reader* br) {
    while (br->bit_count <= 24) {                  // keep 3+ bytes buffered
        if (br->pos >= br->size) return false;      // ran out of input
        br->bit_buf |= (uint32_t)br->data[br->pos++] << br->bit_count;  // insert above old bits
        br->bit_count += 8;                        // eight more bits
    }
    return true;
}

// returns one bit from the front of the buffer, -1 when input is exhausted
static int br_get_bit(bit_reader* br) {
    if (br->bit_count == 0 && !br_refill(br)) return -1;  // refill or fail
    int b = br->bit_buf & 1;                       // lowest bit is next
    br->bit_buf >>= 1;
    br->bit_count--;
    return b;
}

// reads n (<= 25) bits lsb-first, returns all-ones on truncated input
static uint32_t br_get_bits(bit_reader* br, int n) {
    if (n == 0) return 0;                          // nothing to read
    while (br->bit_count < n) {                    // load enough bytes
        if (br->pos >= br->size) return 0xFFFFFFFFu;  // truncated input sentinel
        br->bit_buf |= (uint32_t)br->data[br->pos++] << br->bit_count;
        br->bit_count += 8;
    }
    uint32_t v = br->bit_buf & ((1u << n) - 1);   // low n bits
    br->bit_buf >>= n;
    br->bit_count -= n;
    return v;
}

// discards partial bits so the next read starts on a byte boundary
static void br_align_byte(bit_reader* br) {
    int drop = br->bit_count & 7;                  // bits below a byte boundary
    br->bit_buf >>= drop;
    br->bit_count -= drop;
}

// copies n whole bytes out of the reader, buffered bits first
static bool br_read_bytes(bit_reader* br, uint8_t* dst, size_t n) {
    while (n > 0) {
        if (br->bit_count >= 8) {                  // drain the bit buffer first
            *dst++ = (uint8_t)(br->bit_buf & 0xFF);
            br->bit_buf >>= 8;
            br->bit_count -= 8;
            n--;
        } else if (br->pos < br->size) {           // take a raw input byte
            *dst++ = br->data[br->pos++];
            n--;
        } else {
            return false;                          // not enough bytes left
        }
    }
    return true;
}

// canonical huffman table: counts per code length plus symbols in code order
typedef struct huffman {
    uint16_t counts[16];                           // number of codes of each length 1..15
    uint16_t symbols[288];                         // symbols ordered by code value
    int max_len;                                  // longest code length present
} huffman;

// builds a canonical huffman table from per-symbol code lengths (rfc 1951 3.2.2).
// counts are tallied per length, slot offsets are derived from prefix sums, and
// each symbol is dropped into its slot; the kraft-style check (left < 0) rejects
// over-subscribed code sets, and any length above 15 is rejected outright
static bool huffman_build(huffman* h, const uint8_t* lengths, int n) {
    memset(h->counts, 0, sizeof h->counts);        // clear the tallies
    for (int i = 0; i < n; i++) {
        if (lengths[i] > 15) return false;          // deflate uses at most 15-bit codes
        h->counts[lengths[i]]++;                   // tally this length
    }
    h->counts[0] = 0;                             // zero-length means unused symbol
    int left = 1;                                 // kraft remainder, full tree starts at 1
    for (int len = 1; len <= 15; len++) {
        left <<= 1;                                // each level doubles capacity
        left -= h->counts[len];                    // codes of this length consume it
        if (left < 0) return false;                // over-subscribed code set
    }
    uint16_t offs[16];                             // starting slot per length
    offs[0] = 0;
    offs[1] = 0;                                  // length 1 starts at slot 0
    for (int len = 1; len < 15; len++) offs[len + 1] = offs[len] + h->counts[len];  // prefix sums
    for (int i = 0; i < n; i++)                     // place symbols in canonical order
        if (lengths[i]) h->symbols[offs[lengths[i]]++] = (uint16_t)i;
    h->max_len = 0;
    for (int len = 15; len >= 1; len--)            // find the longest used length
        if (h->counts[len]) {
            h->max_len = len;
            break;
        }
    return true;
}

// decodes the next symbol without a lookup table (the "puff" algorithm): code,
// first and index track the smallest code value per length; once the partial code
// falls below first + count the symbol is symbols[index + (code - first)]
static int huffman_decode(const huffman* h, bit_reader* br) {
    int code = 0, first = 0, index = 0;            // code value, base, symbol offset
    for (int len = 1; len <= 15; len++) {
        int b = br_get_bit(br);                    // read one more bit
        if (b < 0) return -2;                      // input exhausted mid-code
        code |= b;
        int count = h->counts[len];                // codes of this length
        if (code - count < first) return h->symbols[index + (code - first)];  // hit
        index += count;                            // skip this length block
        first += count;
        first <<= 1;                               // widen base for next length
        code <<= 1;
    }
    return -1;                                    // no code matched: invalid table
}

// rfc 1951 3.2.5 tables: symbol codes for match length and distance map to a
// base value plus a number of extra bits read after the symbol itself
static const uint16_t LEN_BASE[29] = {3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
                                      35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258};
static const uint8_t LEN_EXTRA[29] = {0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
                                      3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0};
static const uint16_t DIST_BASE[30] = {1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
                                       257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145,
                                       8193, 12289, 16385, 24577};
static const uint8_t DIST_EXTRA[30] = {0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
                                       7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13};
// zigzag order in which code-length code lengths appear in dynamic blocks
static const uint8_t CLC_ORDER[19] = {16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15};

// decodes a raw deflate stream into out, capped at max_output bytes. each block
// is either stored (type 0), compressed with fixed codes (type 1) or with dynamic
// tables (type 2); the final-bit flag ends the block loop. any malformed input
// returns false so callers can fail gracefully
static bool inflate_raw(bit_reader* br, apx_str* out, size_t max_output) {
    for (;;) {
        int final_bit = br_get_bit(br);             // last-block flag
        if (final_bit < 0) return false;            // truncated header
        uint32_t type = br_get_bits(br, 2);         // block type 0..3
        if (type == 0xFFFFFFFFu) return false;

        if (type == 0) {                           // stored (uncompressed) block
            br_align_byte(br);                     // skip to byte boundary
            uint8_t hdr[4];
            if (!br_read_bytes(br, hdr, 4)) return false;  // len and nlen header
            uint16_t len = (uint16_t)(hdr[0] | (hdr[1] << 8));   // little-endian len
            uint16_t nlen = (uint16_t)(hdr[2] | (hdr[3] << 8));  // its complement
            if ((uint16_t)~nlen != len) return false;  // integrity check failed
            if (out->len + len > max_output) return false;  // would exceed the cap
            for (uint16_t i = 0; i < len; i++) {
                uint8_t b;
                if (!br_read_bytes(br, &b, 1)) return false;  // copy raw byte
                apx_str_append_ch(out, (char)b);
            }
        } else if (type == 1 || type == 2) {       // compressed block
            huffman lit, dist;                     // literal and distance tables
            if (type == 1) {                       // fixed codes (rfc 1951 3.2.6)
                uint8_t lengths[288];
                int i = 0;
                for (; i < 144; i++) lengths[i] = 8;   // literals 0..143: 8 bits
                for (; i < 256; i++) lengths[i] = 9;   // literals 144..255: 9 bits
                for (; i < 280; i++) lengths[i] = 7;   // end/length codes: 7 bits
                for (; i < 288; i++) lengths[i] = 8;   // remaining codes: 8 bits
                if (!huffman_build(&lit, lengths, 288)) return false;
                uint8_t dlengths[30];
                for (i = 0; i < 30; i++) dlengths[i] = 5;  // all distance codes: 5 bits
                if (!huffman_build(&dist, dlengths, 30)) return false;
            } else {                               // dynamic code tables
                uint32_t hlit = br_get_bits(br, 5) + 257;  // literal/length count
                uint32_t hdist = br_get_bits(br, 5) + 1;   // distance count
                uint32_t hclen = br_get_bits(br, 4) + 4;   // code-length count
                if (hlit > 286 || hdist > 30) return false;  // beyond the alphabets
                uint8_t clc[19] = {0};              // code-length code lengths
                for (uint32_t i = 0; i < hclen; i++) {
                    uint32_t v = br_get_bits(br, 3);
                    if (v == 0xFFFFFFFFu) return false;
                    clc[CLC_ORDER[i]] = (uint8_t)v;  // stored in the zigzag order
                }
                huffman clh;                       // code-length huffman table
                if (!huffman_build(&clh, clc, 19)) return false;
                uint8_t lengths[288 + 32] = {0};    // lit lengths then dist lengths
                uint32_t total = hlit + hdist, idx = 0;
                while (idx < total) {
                    int sym = huffman_decode(&clh, br);  // next length symbol
                    if (sym < 0) return false;
                    if (sym < 16) {                 // a literal length value
                        lengths[idx++] = (uint8_t)sym;
                    } else if (sym == 16) {         // repeat the previous length
                        if (idx == 0) return false;  // nothing to repeat
                        uint8_t prev = lengths[idx - 1];
                        uint32_t rep = 3 + br_get_bits(br, 2);  // 3..6 times
                        if (rep == 0xFFFFFFFFu) return false;
                        while (rep-- && idx < total) lengths[idx++] = prev;
                    } else if (sym == 17) {         // run of zeros, short form
                        uint32_t rep = 3 + br_get_bits(br, 3);  // 3..10 zeros
                        if (rep == 0xFFFFFFFFu) return false;
                        while (rep-- && idx < total) lengths[idx++] = 0;
                    } else {                       // run of zeros, long form
                        uint32_t rep = 11 + br_get_bits(br, 7);  // 11..138 zeros
                        if (rep == 0xFFFFFFFFu) return false;
                        while (rep-- && idx < total) lengths[idx++] = 0;
                    }
                }
                if (!huffman_build(&lit, lengths, (int)hlit)) return false;        // literal table
                if (!huffman_build(&dist, lengths + hlit, (int)hdist)) return false;  // dist table
            }
            for (;;) {                             // decode this block's symbols
                int sym = huffman_decode(&lit, br);
                if (sym < 0) return false;
                if (sym < 256) {                   // literal byte
                    if (out->len + 1 > max_output) return false;
                    apx_str_append_ch(out, (char)sym);
                } else if (sym == 256) {          // end-of-block marker
                    break;
                } else {                           // length/distance pair
                    sym -= 257;                    // index into length tables
                    if (sym >= 29) return false;    // invalid length code
                    uint32_t extra = br_get_bits(br, LEN_EXTRA[sym]);
                    if (extra == 0xFFFFFFFFu) return false;
                    uint32_t len = LEN_BASE[sym] + extra;  // match length
                    int dsym = huffman_decode(&dist, br);  // distance symbol
                    if (dsym < 0) return false;
                    if (dsym >= 30) return false;
                    uint32_t dextra = br_get_bits(br, DIST_EXTRA[dsym]);
                    if (dextra == 0xFFFFFFFFu) return false;
                    uint32_t dist = DIST_BASE[dsym] + dextra;  // match distance
                    if (dist == 0 || dist > out->len) return false;  // must reach back
                    if (out->len + len > max_output) return false;
                    size_t src = out->len - dist;   // lz77 back-reference origin
                    for (uint32_t k = 0; k < len; k++)
                        apx_str_append_ch(out, out->data[src + k]);  // byte-wise so overlaps work
                }
            }
        } else {
            return false;                          // type 3 is reserved/invalid
        }
        if (final_bit == 1) break;                 // last block done
    }
    return true;
}

// decompresses gzip, zlib or raw deflate input into out, capped at max_output
bool inflate_decompress(const char* in, size_t in_len, apx_str* out, inflate_format format,
                        size_t max_output) {
    if (in_len == 0) return false;                 // nothing to decode
    const uint8_t* d = (const uint8_t*)in;
    size_t n = in_len;
    size_t off = 0;                                // header size to skip
    inflate_format fmt = format;

    if (fmt == INFLATE_AUTO) {                     // sniff the magic bytes
        if (n >= 2 && d[0] == 0x1F && d[1] == 0x8B) fmt = INFLATE_GZIP;  // gzip magic
        // zlib has cm=8 in the low nibble and a header divisible by 31
        else if (n >= 2 && ((d[0] & 0x0F) == 8) && ((((uint32_t)d[0] << 8) | d[1]) % 31 == 0))
            fmt = INFLATE_ZLIB;
        else
            fmt = INFLATE_RAW;                     // assume raw deflate
    }

    if (fmt == INFLATE_GZIP) {                     // parse the gzip header
        if (n < 18 || d[0] != 0x1F || d[1] != 0x8B || d[2] != 8) return false;  // magic and cm
        uint8_t flg = d[3];                        // flags for optional fields
        off = 10;                                  // fixed header size
        if (flg & 0x04) {                          // extra field present
            if (off + 2 > n) return false;
            uint16_t xlen = (uint16_t)(d[off] | (d[off + 1] << 8));
            off += 2 + xlen;                       // skip xlen bytes of extras
        }
        if (flg & 0x08) {                          // file name present
            while (off < n && d[off]) off++;       // zero-terminated
            off++;                                 // skip the terminator
        }
        if (flg & 0x10) {                          // comment present
            while (off < n && d[off]) off++;
            off++;
        }
        if (flg & 0x02) off += 2;                   // 16-bit header crc
        if (off >= n) return false;                // no payload left
    } else if (fmt == INFLATE_ZLIB) {              // skip the 2-byte zlib header
        if (n < 6) return false;                   // too small to be valid
        if ((d[0] & 0x0F) != 8) return false;     // cm must be 8 (deflate)
        if ((d[1] & 0x20)) return false;           // preset dictionary unsupported
        off = 2;                                   // header is two bytes
    }

    bit_reader br = {d + off, n - off, 0, 0, 0};   // reader over the payload
    apx_str_clear(out);                            // start empty
    apx_str_reserve(out, in_len * 3);              // rough capacity hint
    return inflate_raw(&br, out, max_output);
}