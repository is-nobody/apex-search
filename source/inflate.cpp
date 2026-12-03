#include "inflate.h"

#include <cstring>

namespace inflate {

struct BitReader {
    const uint8_t* data;
    size_t size;
    size_t pos = 0;
    uint32_t bitBuf = 0;
    int bitCount = 0;

    BitReader(const uint8_t* d, size_t s) : data(d), size(s) {}

    bool refill() {
        while (bitCount <= 24) {
            if (pos >= size) return false;
            bitBuf |= (uint32_t)data[pos++] << bitCount;
            bitCount += 8;
        }
        return true;
    }
    int getBit() {
        if (bitCount == 0 && !refill()) return -1;
        int b = bitBuf & 1;
        bitBuf >>= 1;
        bitCount--;
        return b;
    }
    uint32_t getBits(int n) {
        if (n == 0) return 0;
        while (bitCount < n) {
            if (pos >= size) return 0xFFFFFFFFu;
            bitBuf |= (uint32_t)data[pos++] << bitCount;
            bitCount += 8;
        }
        uint32_t v = bitBuf & ((1u << n) - 1);
        bitBuf >>= n;
        bitCount -= n;
        return v;
    }
    void alignByte() {
        int drop = bitCount & 7;
        bitBuf >>= drop;
        bitCount -= drop;
    }
    bool readBytes(uint8_t* dst, size_t n) {
        while (n > 0) {
            if (bitCount >= 8) {
                *dst++ = (uint8_t)(bitBuf & 0xFF);
                bitBuf >>= 8;
                bitCount -= 8;
                n--;
            } else if (pos < size) {
                *dst++ = data[pos++];
                n--;
            } else {
                return false;
            }
        }
        return true;
    }
};

struct Huffman {
    uint16_t counts[16] = {0};
    uint16_t symbols[288] = {0};
    int maxLen = 0;

    bool build(const uint8_t* lengths, int n) {
        memset(counts, 0, sizeof counts);
        for (int i = 0; i < n; i++) {
            if (lengths[i] > 15) return false;
            counts[lengths[i]]++;
        }
        counts[0] = 0;
        int left = 1;
        for (int len = 1; len <= 15; len++) {
            left <<= 1;
            left -= counts[len];
            if (left < 0) return false;
        }
        uint16_t offs[16];
        offs[0] = 0;
        offs[1] = 0;
        for (int len = 1; len < 15; len++) offs[len + 1] = offs[len] + counts[len];
        for (int i = 0; i < n; i++)
            if (lengths[i]) symbols[offs[lengths[i]]++] = (uint16_t)i;
        for (int len = 15; len >= 1; len--)
            if (counts[len]) { maxLen = len; break; }
        return true;
    }

    int decode(BitReader& br) const {
        int code = 0, first = 0, index = 0;
        for (int len = 1; len <= 15; len++) {
            int b = br.getBit();
            if (b < 0) return -2;
            code |= b;
            int count = counts[len];
            if (code - count < first) return symbols[index + (code - first)];
            index += count;
            first += count;
            first <<= 1;
            code <<= 1;
        }
        return -1;
    }
};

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

static bool inflateRaw(BitReader& br, std::string& out, size_t maxOutput) {
    for (;;) {
        int finalBit = br.getBit();
        if (finalBit < 0) return false;
        uint32_t type = br.getBits(2);
        if (type == 0xFFFFFFFFu) return false;

        if (type == 0) {
            br.alignByte();
            uint8_t hdr[4];
            if (!br.readBytes(hdr, 4)) return false;
            uint16_t len = (uint16_t)(hdr[0] | (hdr[1] << 8));
            uint16_t nlen = (uint16_t)(hdr[2] | (hdr[3] << 8));
            if ((uint16_t)~nlen != len) return false;
            if (out.size() + len > maxOutput) return false;
            size_t start = out.size();
            out.resize(start + len);
            if (!br.readBytes((uint8_t*)&out[start], len)) return false;
        } else if (type == 1 || type == 2) {
            Huffman lit, dist;
            if (type == 1) {
                uint8_t lengths[288];
                int i = 0;
                for (; i < 144; i++) lengths[i] = 8;
                for (; i < 256; i++) lengths[i] = 9;
                for (; i < 280; i++) lengths[i] = 7;
                for (; i < 288; i++) lengths[i] = 8;
                if (!lit.build(lengths, 288)) return false;
                uint8_t dlengths[30];
                for (i = 0; i < 30; i++) dlengths[i] = 5;
                if (!dist.build(dlengths, 30)) return false;
            } else {
                uint32_t hlit = br.getBits(5) + 257;
                uint32_t hdist = br.getBits(5) + 1;
                uint32_t hclen = br.getBits(4) + 4;
                if (hlit > 286 || hdist > 30) return false;
                uint8_t clc[19] = {0};
                for (uint32_t i = 0; i < hclen; i++) {
                    uint32_t v = br.getBits(3);
                    if (v == 0xFFFFFFFFu) return false;
                    clc[CLC_ORDER[i]] = (uint8_t)v;
                }
                Huffman clh;
                if (!clh.build(clc, 19)) return false;
                uint8_t lengths[288 + 32] = {0};
                uint32_t total = hlit + hdist, idx = 0;
                while (idx < total) {
                    int sym = clh.decode(br);
                    if (sym < 0) return false;
                    if (sym < 16) {
                        lengths[idx++] = (uint8_t)sym;
                    } else if (sym == 16) {
                        if (idx == 0) return false;
                        uint8_t prev = lengths[idx - 1];
                        uint32_t rep = 3 + br.getBits(2);
                        if (rep == 0xFFFFFFFFu) return false;
                        while (rep-- && idx < total) lengths[idx++] = prev;
                    } else if (sym == 17) {
                        uint32_t rep = 3 + br.getBits(3);
                        if (rep == 0xFFFFFFFFu) return false;
                        while (rep-- && idx < total) lengths[idx++] = 0;
                    } else {
                        uint32_t rep = 11 + br.getBits(7);
                        if (rep == 0xFFFFFFFFu) return false;
                        while (rep-- && idx < total) lengths[idx++] = 0;
                    }
                }
                if (!lit.build(lengths, (int)hlit)) return false;
                if (!dist.build(lengths + hlit, (int)hdist)) return false;
            }
            for (;;) {
                int sym = lit.decode(br);
                if (sym < 0) return false;
                if (sym < 256) {
                    if (out.size() + 1 > maxOutput) return false;
                    out += (char)sym;
                } else if (sym == 256) {
                    break;
                } else {
                    sym -= 257;
                    if (sym >= 29) return false;
                    uint32_t extra = br.getBits(LEN_EXTRA[sym]);
                    if (extra == 0xFFFFFFFFu) return false;
                    uint32_t len = LEN_BASE[sym] + extra;
                    int dsym = dist.decode(br);
                    if (dsym < 0) return false;
                    if (dsym >= 30) return false;
                    uint32_t dextra = br.getBits(DIST_EXTRA[dsym]);
                    if (dextra == 0xFFFFFFFFu) return false;
                    uint32_t dist = DIST_BASE[dsym] + dextra;
                    if (dist == 0 || dist > out.size()) return false;
                    if (out.size() + len > maxOutput) return false;
                    size_t src = out.size() - dist;
                    for (uint32_t k = 0; k < len; k++) out += out[src + k];
                }
            }
        } else {
            return false;
        }
        if (finalBit == 1) break;
    }
    return true;
}

bool decompress(const std::string& in, std::string& out, Format format, size_t maxOutput) {
    if (in.empty()) return false;
    const uint8_t* d = (const uint8_t*)in.data();
    size_t n = in.size();
    size_t off = 0;
    Format fmt = format;

    if (fmt == Format::Auto) {
        if (n >= 2 && d[0] == 0x1F && d[1] == 0x8B) fmt = Format::Gzip;
        else if (n >= 2 && ((d[0] & 0x0F) == 8) && ((((uint32_t)d[0] << 8) | d[1]) % 31 == 0)) fmt = Format::Zlib;
        else fmt = Format::Raw;
    }

    if (fmt == Format::Gzip) {
        if (n < 18 || d[0] != 0x1F || d[1] != 0x8B || d[2] != 8) return false;
        uint8_t flg = d[3];
        off = 10;
        if (flg & 0x04) {
            if (off + 2 > n) return false;
            uint16_t xlen = d[off] | (d[off + 1] << 8);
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
    } else if (fmt == Format::Zlib) {
        if (n < 6) return false;
        if ((d[0] & 0x0F) != 8) return false;
        if ((d[1] & 0x20)) return false;
        off = 2;
    }

    BitReader br(d + off, n - off);
    out.clear();
    out.reserve(in.size() * 3);
    return inflateRaw(br, out, maxOutput);
}

}