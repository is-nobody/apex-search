#include "tls.h"

#include "crypto.h"
#include "x25519.h"
#include "util.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

namespace tls {

struct Buf {
    std::vector<uint8_t> b;
    void u8(uint8_t v) { b.push_back(v); }
    void u16(uint16_t v) { b.push_back(v >> 8); b.push_back(v & 0xff); }
    void u24(uint32_t v) { b.push_back((v >> 16) & 0xff); b.push_back((v >> 8) & 0xff); b.push_back((v & 0xff)); }
    void bytes(const void* p, size_t n) { const uint8_t* q = (const uint8_t*)p; b.insert(b.end(), q, q + n); }
    void vec8(const void* p, size_t n) { u8((uint8_t)n); bytes(p, n); }
    void vec16(const void* p, size_t n) { u16((uint16_t)n); bytes(p, n); }
};

namespace {

uint16_t greaseValue() {
    static const uint16_t kGrease[] = {
        0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a,
        0x8a8a, 0x9a9a, 0xaaaa, 0xbaba, 0xcaca, 0xdada, 0xeaea, 0xfafa,
    };
    uint8_t idx = 0;
    util::randomBytes(&idx, 1);
    return kGrease[idx & 0xf];
}

}

struct Reader {
    const uint8_t* p;
    size_t n, off = 0;
    Reader(const uint8_t* d, size_t len) : p(d), n(len) {}
    bool ok() const { return off <= n; }
    size_t left() const { return n - off; }
    uint8_t u8() { return off < n ? p[off++] : (fail(), 0); }
    uint16_t u16() { if (off + 2 > n) { fail(); return 0; } uint16_t v = (uint16_t)((p[off] << 8) | p[off + 1]); off += 2; return v; }
    uint32_t u24() { if (off + 3 > n) { fail(); return 0; } uint32_t v = ((uint32_t)p[off] << 16) | ((uint32_t)p[off + 1] << 8) | p[off + 2]; off += 3; return v; }
    const uint8_t* take(size_t k) { if (off + k > n) { fail(); return nullptr; } const uint8_t* r = p + off; off += k; return r; }
    void skip(size_t k) { if (off + k > n) { fail(); return; } off += k; }
    void fail() { bad = true; off = n; }
    bool bad = false;
};


struct Aead {
    virtual ~Aead() = default;
    virtual size_t tagLen() const = 0;
    virtual void seal(const uint8_t* nonce, const uint8_t* aad, size_t aadLen,
                      const uint8_t* pt, size_t ptLen, uint8_t* out) const = 0;
    virtual bool open(const uint8_t* nonce, const uint8_t* aad, size_t aadLen,
                      const uint8_t* ct, size_t ctLen, uint8_t* pt) const = 0;
};

struct GcmAead : Aead {
    crypto::Gcm g;
    void init(const uint8_t* key, size_t keyLen) { g.init(key, keyLen); }
    size_t tagLen() const override { return 16; }
    void seal(const uint8_t* nonce, const uint8_t* aad, size_t aadLen,
              const uint8_t* pt, size_t ptLen, uint8_t* out) const override {
        g.encrypt(nonce, pt, ptLen, aad, aadLen, out, out + ptLen);
    }
    bool open(const uint8_t* nonce, const uint8_t* aad, size_t aadLen,
              const uint8_t* ct, size_t ctLen, uint8_t* pt) const override {
        if (ctLen < 16) return false;
        return g.decrypt(nonce, ct, ctLen - 16, aad, aadLen, ct + ctLen - 16, pt);
    }
};

struct ChaChaAead : Aead {
    crypto::ChaCha20Poly1305 c;
    void init(const uint8_t* key) { c.init(key); }
    size_t tagLen() const override { return 16; }
    void seal(const uint8_t* nonce, const uint8_t* aad, size_t aadLen,
              const uint8_t* pt, size_t ptLen, uint8_t* out) const override {
        c.encrypt(pt, ptLen, aad, aadLen, nonce, out, out + ptLen);
    }
    bool open(const uint8_t* nonce, const uint8_t* aad, size_t aadLen,
              const uint8_t* ct, size_t ctLen, uint8_t* pt) const override {
        if (ctLen < 16) return false;
        return c.decrypt(ct, ctLen - 16, aad, aadLen, nonce, ct + ctLen - 16, pt);
    }
};

struct DirectionalKeys {
    std::unique_ptr<Aead> aead;
    uint8_t iv[12];
    uint64_t seq = 0;
};


enum Suite {
    SUITE_UNKNOWN = 0,
    TLS_AES_128_GCM_SHA256 = 0x1301,
    TLS_CHACHA20_POLY1305_SHA256 = 0x1303,
    ECDHE_RSA_AES128_GCM_SHA256 = 0xc02f,
    ECDHE_ECDSA_AES128_GCM_SHA256 = 0xc02b,
    ECDHE_RSA_CHACHA20 = 0xcca8,
    ECDHE_ECDSA_CHACHA20 = 0xcca9,
};


static const char* suiteName(uint16_t s) {
    switch (s) {
        case 0x1301: return "TLS_AES_128_GCM_SHA256";
        case 0x1303: return "TLS_CHACHA20_POLY1305_SHA256";
        case 0xc02f: return "ECDHE_RSA_AES128_GCM_SHA256";
        case 0xc02b: return "ECDHE_ECDSA_AES128_GCM_SHA256";
        case 0xcca8: return "ECDHE_RSA_CHACHA20_POLY1305";
        case 0xcca9: return "ECDHE_ECDSA_CHACHA20_POLY1305";
        default: return "unknown";
    }
}


static void hkdfExtract32(const uint8_t* salt, const uint8_t* ikm, uint8_t out[32]) {
    crypto::hkdfExtract(salt, 32, ikm, 32, out);
}

static void expandLabel(const uint8_t* secret, const char* label, const uint8_t* ctx, size_t ctxLen,
                        uint8_t* out, size_t outLen) {
    uint8_t info[300];
    size_t n = 0;
    info[n++] = (uint8_t)(outLen >> 8);
    info[n++] = (uint8_t)(outLen & 0xff);
    std::string full = "tls13 " + std::string(label);
    info[n++] = (uint8_t)full.size();
    memcpy(info + n, full.data(), full.size());
    n += full.size();
    info[n++] = (uint8_t)ctxLen;
    if (ctxLen) memcpy(info + n, ctx, ctxLen);
    n += ctxLen;
    crypto::hkdfExpand(secret, 32, info, n, out, outLen);
}

static void deriveSecret(const uint8_t* secret, const char* label, const std::vector<uint8_t>& transcript,
                         uint8_t out[32]) {
    uint8_t hash[32];
    crypto::sha256(transcript.data(), transcript.size(), hash);
    expandLabel(secret, label, hash, 32, out, 32);
}

static std::string parseAlpnList(const uint8_t* ev, uint16_t el) {
    Reader r(ev, el);
    uint16_t total = r.u16();
    if (total > el) return "";
    uint8_t len = r.u8();
    const uint8_t* p = r.take(len);
    if (!p) return "";
    return std::string((const char*)p, len);
}


struct Client::Impl {
    net::Socket sock;
    std::string host;
    std::vector<std::string> alpn;
    std::string negotiatedProto;

    bool v13 = false;
    bool ems = false;
    uint16_t suite = SUITE_UNKNOWN;

    uint8_t earlySecret[32], handshakeSecret[32], masterSecret[32];
    uint8_t cHsSecret[32], sHsSecret[32], cApSecret[32], sApSecret[32];
    uint8_t clientRandom[32], serverRandom[32];
    uint8_t sessionId[32];
    uint8_t sessionIdLen = 0;

    uint8_t privKey[32], pubKey[32];

    uint8_t preMaster[32], master12[48], keyBlock[128];

    DirectionalKeys readKeys, writeKeys;

    std::vector<uint8_t> transcript;

    std::vector<uint8_t> inBuf;
    size_t inOff = 0;

    std::vector<uint8_t> appBacklog;
    size_t appBacklogOff = 0;

    std::string err;
    bool established = false;

    void setError(const std::string& e) {
        if (err.empty()) err = e;
    }

    int remaining(int timeoutMs, int64_t start) {
        if (timeoutMs < 0) return -1;
        int used = (int)(util::steadyMs() - start);
        int left = timeoutMs - used;
        return left < 1 ? 1 : left;
    }

    bool sendRecord(uint8_t type, const uint8_t* payload, size_t len, int timeoutMs) {
        uint8_t hdr[5] = {type, 0x03, 0x03, (uint8_t)(len >> 8), (uint8_t)(len & 0xff)};
        if (!sock.writeAll(hdr, 5, timeoutMs)) {
            setError("net: " + sock.error());
            return false;
        }
        if (len && !sock.writeAll(payload, len, timeoutMs)) {
            setError("net: " + sock.error());
            return false;
        }
        return true;
    }

    bool fillInput(size_t n, int timeoutMs) {
        while (inBuf.size() - inOff < n) {
            if (inOff > 0 && inOff == inBuf.size()) { inBuf.clear(); inOff = 0; }
            uint8_t tmp[16384];
            int r = sock.readSome(tmp, sizeof tmp, timeoutMs);
            if (r < 0) { setError("net: " + sock.error()); return false; }
            if (r == 0) { setError("tls: connection closed by peer"); return false; }
            inBuf.insert(inBuf.end(), tmp, tmp + r);
        }
        return true;
    }

    bool readRecord(uint8_t& type, std::vector<uint8_t>& body, int timeoutMs) {
        if (!fillInput(5, timeoutMs)) return false;
        type = inBuf[inOff];
        uint16_t len = (uint16_t)((inBuf[inOff + 3] << 8) | inBuf[inOff + 4]);
        if (len > 17000) { setError("tls: record too large"); return false; }
        inOff += 5;
        if (!fillInput(len, timeoutMs)) return false;
        body.assign(inBuf.begin() + inOff, inBuf.begin() + inOff + len);
        inOff += len;
        if (inOff == inBuf.size()) { inBuf.clear(); inOff = 0; }
        return true;
    }

    static void makeKeys13(const uint8_t secret[32], uint16_t suite, DirectionalKeys& k) {
        uint8_t key[32], iv[12];
        bool chacha = (suite == TLS_CHACHA20_POLY1305_SHA256);
        expandLabel(secret, "key", nullptr, 0, key, chacha ? 32 : 16);
        expandLabel(secret, "iv", nullptr, 0, iv, 12);
        if (suite == TLS_AES_128_GCM_SHA256) {
            auto g = std::make_unique<GcmAead>();
            g->init(key, 16);
            k.aead = std::move(g);
        } else {
            auto c = std::make_unique<ChaChaAead>();
            c->init(key);
            k.aead = std::move(c);
        }
        memcpy(k.iv, iv, 12);
        k.seq = 0;
    }

    static void nonce13(const DirectionalKeys& k, uint8_t out[12]) {
        memcpy(out, k.iv, 12);
        uint64_t s = k.seq;
        for (int i = 0; i < 8; i++) out[11 - i] ^= (uint8_t)(s >> (8 * i));
    }

    bool sendEncrypted13(uint8_t innerType, const uint8_t* data, size_t len, int timeoutMs) {
        size_t ptLen = len + 1;
        std::vector<uint8_t> pt(data, data + len);
        pt.push_back(innerType);
        std::vector<uint8_t> out(ptLen + 16);
        uint8_t nonce[12], aad[5] = {23, 3, 3, (uint8_t)((ptLen + 16) >> 8), (uint8_t)((ptLen + 16) & 0xff)};
        nonce13(writeKeys, nonce);
        writeKeys.aead->seal(nonce, aad, 5, pt.data(), ptLen, out.data());
        writeKeys.seq++;
        return sendRecord(23, out.data(), out.size(), timeoutMs);
    }

    bool decrypt13(std::vector<uint8_t>& body, uint8_t& innerType, std::vector<uint8_t>& content) {
        if (body.size() < 17) { setError("tls: bad encrypted record"); return false; }
        std::vector<uint8_t> pt(body.size() - 16);
        uint8_t nonce[12], aad[5] = {23, 3, 3, (uint8_t)(body.size() >> 8), (uint8_t)(body.size() & 0xff)};
        nonce13(readKeys, nonce);
        if (!readKeys.aead->open(nonce, aad, 5, body.data(), body.size(), pt.data())) {
            setError("tls: record authentication failed");
            return false;
        }
        readKeys.seq++;
        size_t end = pt.size();
        while (end > 0 && pt[end - 1] == 0) end--;
        if (end == 0) { setError("tls: empty decrypted record"); return false; }
        innerType = pt[end - 1];
        content.assign(pt.begin(), pt.begin() + (end - 1));
        return true;
    }

    bool sendEncrypted12(uint8_t type, const uint8_t* data, size_t len, int timeoutMs) {
        bool gcm = (suite == ECDHE_RSA_AES128_GCM_SHA256 || suite == ECDHE_ECDSA_AES128_GCM_SHA256);
        size_t explicitLen = gcm ? 8 : 0;
        size_t total = explicitLen + len + 16;
        std::vector<uint8_t> rec(total);
        uint64_t seq = writeKeys.seq;
        if (gcm) for (int i = 0; i < 8; i++) rec[explicitLen - 1 - i] = (uint8_t)(seq >> (8 * i));
        uint8_t nonce[12], aad[13];
        for (int i = 0; i < 8; i++) aad[i] = (uint8_t)(seq >> (8 * (7 - i)));
        aad[8] = type; aad[9] = 3; aad[10] = 3;
        aad[11] = (uint8_t)(len >> 8); aad[12] = (uint8_t)(len & 0xff);
        if (gcm) {
            memcpy(nonce, writeKeys.iv, 4);
            memcpy(nonce + 4, rec.data(), 8);
            auto g = static_cast<GcmAead*>(writeKeys.aead.get());
            g->g.encrypt(nonce, data, len, aad, 13, rec.data() + explicitLen, rec.data() + explicitLen + len);
        } else {
            memcpy(nonce, writeKeys.iv, 12);
            for (int i = 0; i < 8; i++) nonce[11 - i] ^= (uint8_t)(seq >> (8 * i));
            auto c = static_cast<ChaChaAead*>(writeKeys.aead.get());
            c->c.encrypt(data, len, aad, 13, nonce, rec.data() + explicitLen, rec.data() + explicitLen + len);
        }
        writeKeys.seq++;
        return sendRecord(type, rec.data(), rec.size(), timeoutMs);
    }

    bool decrypt12(uint8_t type, std::vector<uint8_t>& body, std::vector<uint8_t>& content) {
        bool gcm = (suite == ECDHE_RSA_AES128_GCM_SHA256 || suite == ECDHE_ECDSA_AES128_GCM_SHA256);
        size_t explicitLen = gcm ? 8 : 0;
        if (body.size() < explicitLen + 16) { setError("tls: bad 1.2 record"); return false; }
        size_t ctLen = body.size() - explicitLen - 16;
        uint8_t nonce[12], aad[13];
        uint64_t seq = readKeys.seq;
        for (int i = 0; i < 8; i++) aad[i] = (uint8_t)(seq >> (8 * (7 - i)));
        aad[8] = type; aad[9] = 3; aad[10] = 3;
        aad[11] = (uint8_t)(ctLen >> 8); aad[12] = (uint8_t)(ctLen & 0xff);
        if (gcm) {
            memcpy(nonce, readKeys.iv, 4);
            memcpy(nonce + 4, body.data(), 8);
        } else {
            memcpy(nonce, readKeys.iv, 12);
            for (int i = 0; i < 8; i++) nonce[11 - i] ^= (uint8_t)(seq >> (8 * i));
        }
        content.resize(ctLen);
        bool ok = false;
        if (gcm) {
            ok = static_cast<GcmAead*>(readKeys.aead.get())
                     ->g.decrypt(nonce, body.data() + explicitLen, ctLen, aad, 13,
                                 body.data() + explicitLen + ctLen, content.data());
        } else {
            ok = static_cast<ChaChaAead*>(readKeys.aead.get())
                     ->c.decrypt(body.data() + explicitLen, ctLen, aad, 13, nonce,
                                 body.data() + explicitLen + ctLen, content.data());
        }
        if (!ok) { setError("tls: 1.2 record authentication failed"); return false; }
        readKeys.seq++;
        return true;
    }

    std::vector<uint8_t> hsFrag;

    bool nextHandshakeMessage(int timeoutMs, uint8_t& msgType, std::vector<uint8_t>& body,
                              bool expectEncrypted) {
        for (;;) {
            if (hsFrag.size() >= 4) {
                size_t mlen = ((size_t)hsFrag[1] << 16) | ((size_t)hsFrag[2] << 8) | hsFrag[3];
                if (mlen > 1 << 19) { setError("tls: oversized handshake message"); return false; }
                if (hsFrag.size() >= 4 + mlen) {
                    msgType = hsFrag[0];
                    body.assign(hsFrag.begin() + 4, hsFrag.begin() + 4 + mlen);
                    transcript.insert(transcript.end(), hsFrag.begin(), hsFrag.begin() + 4 + mlen);
                    hsFrag.erase(hsFrag.begin(), hsFrag.begin() + 4 + mlen);
                    return true;
                }
            }
            uint8_t type;
            std::vector<uint8_t> rec;
            if (!readRecord(type, rec, timeoutMs)) return false;
            if (type == 20) continue;
            if (type == 21) {
                if (rec.size() >= 2) {
                    int level = rec[0], desc = rec[1];
                    char buf[64];
                    snprintf(buf, sizeof buf, "tls: alert from server (level %d, %d)", level, desc);
                    setError(buf);
                } else setError("tls: bad alert");
                return false;
            }
            if (v13 && type == 23) {
                uint8_t inner;
                std::vector<uint8_t> content;
                if (!decrypt13(rec, inner, content)) return false;
                if (inner == 22) {
                    hsFrag.insert(hsFrag.end(), content.begin(), content.end());
                    continue;
                }
                if (inner == 23) {
                    appBacklog.insert(appBacklog.end(), content.begin(), content.end());
                    continue;
                }
                if (inner == 21) {
                    setError("tls: encrypted alert during handshake");
                    return false;
                }
                setError("tls: unexpected encrypted record type during handshake");
                return false;
            }
            if (type == 22) {
                if (expectEncrypted) { setError("tls: unexpected plaintext handshake record"); return false; }
                hsFrag.insert(hsFrag.end(), rec.begin(), rec.end());
                continue;
            }
            setError("tls: unexpected record type during handshake");
            return false;
        }
    }

    void queueAppData(const uint8_t* p, size_t n) {
        appBacklog.insert(appBacklog.end(), p, p + n);
    }

    std::vector<uint8_t> buildClientHello() {
        Buf body;
        body.u16(0x0303);
        util::randomBytes(clientRandom, 32);
        body.bytes(clientRandom, 32);
        sessionIdLen = 32;
        util::randomBytes(sessionId, 32);
        body.vec8(sessionId, 32);
        const uint16_t grease = greaseValue();
        uint16_t suites[] = {grease, 0x1301, 0x1303, 0xc02f, 0xc02b, 0xcca8, 0xcca9};
        body.u16(sizeof suites / 2 * 2);
        for (uint16_t s : suites) body.u16(s);
        body.u8(1); body.u8(0);

        Buf ext;
        ext.u16(grease); ext.u16(0);
        {
            Buf list;
            Buf entry;
            entry.u8(0);
            entry.u16((uint16_t)host.size());
            entry.bytes(host.data(), host.size());
            list.u16((uint16_t)entry.b.size());
            list.bytes(entry.b.data(), entry.b.size());
            ext.u16(0);
            ext.u16((uint16_t)list.b.size());
            ext.bytes(list.b.data(), list.b.size());
        }
        ext.u16(23); ext.u16(0);
        ext.u16(0xff01); ext.u16(1); ext.u8(0);
        ext.u16(10); ext.u16(6); ext.u16(4); ext.u16(grease); ext.u16(0x001d);
        ext.u16(11); ext.u16(2); ext.u8(1); ext.u8(0);
        ext.u16(35); ext.u16(0);
        ext.u16(22); ext.u16(0);
        {
            uint16_t algs[] = {0x0404, 0x0804, 0x0503, 0x0805, 0x0501, 0x0403, 0x0806};
            Buf a;
            a.u16(sizeof algs / 2 * 2);
            for (uint16_t x : algs) a.u16(x);
            ext.u16(13);
            ext.u16((uint16_t)a.b.size());
            ext.bytes(a.b.data(), a.b.size());
        }
        ext.u16(43); ext.u16(7); ext.u8(6); ext.u16(grease); ext.u16(0x0304); ext.u16(0x0303);
        ext.u16(29); ext.u16(2); ext.u8(1); ext.u8(1);
        {
            util::randomBytes(privKey, 32);
            crypto::x25519PublicKey(pubKey, privKey);
            Buf share;
            share.u16(grease);
            share.u16(1);
            share.u8(0x42);
            share.u16(0x001d);
            share.u16(32);
            share.bytes(pubKey, 32);
            Buf ks;
            ks.u16((uint16_t)share.b.size());
            ks.bytes(share.b.data(), share.b.size());
            ext.u16(51);
            ext.u16((uint16_t)ks.b.size());
            ext.bytes(ks.b.data(), ks.b.size());
        }
        if (!alpn.empty()) {
            Buf proto;
            for (const auto& p : alpn) {
                if (p.size() > 255) continue;
                proto.vec8(p.data(), p.size());
            }
            Buf alpnBody;
            alpnBody.u16((uint16_t)proto.b.size());
            alpnBody.bytes(proto.b.data(), proto.b.size());
            ext.u16(16);
            ext.u16((uint16_t)alpnBody.b.size());
            ext.bytes(alpnBody.b.data(), alpnBody.b.size());
        }

        body.u16((uint16_t)ext.b.size());
        body.bytes(ext.b.data(), ext.b.size());

        Buf msg;
        msg.u8(1);
        msg.u24(body.b.size());
        msg.bytes(body.b.data(), body.b.size());
        return msg.b;
    }
};

Client::Client() : impl_(new Impl) {}
Client::~Client() { close(); }

void Client::setAlpn(const std::vector<std::string>& protos) {
    if (impl_) impl_->alpn = protos;
}

void Client::close() {
    if (impl_) {
        impl_->sock.close();
        impl_->established = false;
    }
    state_ = State::Closed;
}

bool Client::connect(const std::string& host, uint16_t port, int timeoutMs) {
    int64_t start = util::steadyMs();
    impl_->host = host;
    impl_->negotiatedProto.clear();
    proto_.clear();
    if (impl_->alpn.empty()) impl_->alpn = {"http/1.1"};
    impl_->err.clear();
    impl_->transcript.clear();
    impl_->hsFrag.clear();
    impl_->appBacklog.clear();
    impl_->appBacklogOff = 0;
    impl_->inBuf.clear();
    impl_->inOff = 0;

    if (!impl_->sock.connect(host, port, timeoutMs < 0 ? -1 : timeoutMs)) {
        err_ = impl_->sock.error();
        return false;
    }
    auto t = [&]() { return impl_->remaining(timeoutMs, start); };

    std::vector<uint8_t> ch = impl_->buildClientHello();
    impl_->transcript.insert(impl_->transcript.end(), ch.begin(), ch.end());
    if (!impl_->sendRecord(22, ch.data(), ch.size(), t())) {
        err_ = impl_->err;
        return false;
    }

    uint8_t msgType;
    std::vector<uint8_t> sh;
    if (!impl_->nextHandshakeMessage(t(), msgType, sh, false) || msgType != 2) {
        err_ = impl_->err.empty() ? "tls: expected ServerHello" : impl_->err;
        return false;
    }
    Reader r(sh.data(), sh.size());
    uint16_t legacyVersion = r.u16();
    (void)legacyVersion;
    const uint8_t* srvRandom = r.take(32);
    if (!srvRandom) { err_ = "tls: bad ServerHello"; return false; }
    memcpy(impl_->serverRandom, srvRandom, 32);
    uint8_t sidLen = r.u8();
    if (sidLen > 32) { err_ = "tls: bad session id echo"; return false; }
    r.skip(sidLen);
    uint16_t suite = r.u16();
    impl_->suite = suite;
    uint8_t comp = r.u8();
    if (comp != 0) { err_ = "tls: compression must be null"; return false; }

    bool haveSupportedVersions = false;
    bool sawEms = false;
    uint16_t shVersion = 0;
    std::vector<uint8_t> serverKeyShare;
    uint16_t extLen = r.u16();
    const uint8_t* exts = r.take(extLen);
    if (!exts && extLen) { err_ = "tls: bad ServerHello extensions"; return false; }
    if (exts) {
        Reader er(exts, extLen);
        while (er.ok() && er.left() >= 4) {
            uint16_t et = er.u16();
            uint16_t el = er.u16();
            const uint8_t* ev = er.take(el);
            if (!ev) break;
            if (et == 43 && el >= 2) {
                haveSupportedVersions = true;
                shVersion = (uint16_t)((ev[0] << 8) | ev[1]);
            } else if (et == 23) {
                sawEms = true;
            } else if (et == 16 && el >= 2) {
                impl_->negotiatedProto = parseAlpnList(ev, el);
            } else if (et == 51 && el >= 36) {
                Reader kr(ev, el);
                uint16_t group = kr.u16();
                uint16_t klen = kr.u16();
                const uint8_t* k = kr.take(klen);
                if (k && group == 0x001d && klen == 32)
                    serverKeyShare.assign(k, k + 32);
            }
        }
    }
    if (haveSupportedVersions && shVersion == 0x0304) {
        impl_->v13 = true;
        version_ = "TLS 1.3";
        if (serverKeyShare.empty()) { err_ = "tls: server did not send an x25519 key share"; return false; }
        if (!handshake13(serverKeyShare, timeoutMs, start)) {
            if (err_.empty()) err_ = impl_->err.empty() ? "tls: TLS 1.3 handshake failed" : impl_->err;
            return false;
        }
        proto_ = impl_->negotiatedProto;
        return true;
    }
    impl_->v13 = false;
    impl_->ems = sawEms;
    version_ = "TLS 1.2";
    if (suite != 0xc02f && suite != 0xc02b && suite != 0xcca8 && suite != 0xcca9) {
        err_ = std::string("tls: server chose unsupported suite ") + suiteName(suite);
        return false;
    }
    if (!handshake12(timeoutMs, start)) {
        if (err_.empty()) err_ = impl_->err.empty() ? "tls: TLS 1.2 handshake failed" : impl_->err;
        return false;
    }
    proto_ = impl_->negotiatedProto;
    return true;
}


bool Client::handshake13(std::vector<uint8_t>& serverKeyShare, int timeoutMs, int64_t start) {
    Impl& I = *impl_;
    auto t = [&]() { return I.remaining(timeoutMs, start); };

    uint8_t zero[32] = {0};
    hkdfExtract32(zero, zero, I.earlySecret);
    uint8_t derived[32];
    deriveSecret(I.earlySecret, "derived", {}, derived);

    uint8_t shared[32];
    crypto::x25519(shared, I.privKey, serverKeyShare.data());
    static const uint8_t allZeroShared[32] = {0};
    if (memcmp(shared, allZeroShared, 32) == 0) {
        I.setError("tls: x25519 shared secret is zero");
        return false;
    }
    hkdfExtract32(derived, shared, I.handshakeSecret);

    deriveSecret(I.handshakeSecret, "c hs traffic", I.transcript, I.cHsSecret);
    deriveSecret(I.handshakeSecret, "s hs traffic", I.transcript, I.sHsSecret);

    Impl::makeKeys13(I.cHsSecret, I.suite, I.writeKeys);
    Impl::makeKeys13(I.sHsSecret, I.suite, I.readKeys);

    bool sawFinished = false;
    uint8_t msgType;
    std::vector<uint8_t> body;
    std::vector<uint8_t> serverFinishedHmac;
    while (!sawFinished) {
        if (!I.nextHandshakeMessage(t(), msgType, body, true)) return false;
        switch (msgType) {
            case 8: {
                Reader ee(body.data(), body.size());
                uint16_t total = body.size() >= 2 ? ee.u16() : 0;
                if (total + 2 <= (uint16_t)body.size()) {
                    Reader er(body.data() + 2, total);
                    while (er.ok() && er.left() >= 4) {
                        uint16_t et = er.u16();
                        uint16_t el = er.u16();
                        const uint8_t* ev = er.take(el);
                        if (!ev) break;
                        if (et == 16 && el >= 2)
                            I.negotiatedProto = parseAlpnList(ev, el);
                    }
                }
                break;
            }
            case 11:
                break;
            case 13:
                break;
            case 15:
                break;
            case 20:
                if (body.size() != 32) { I.setError("tls: bad server Finished length"); return false; }
                serverFinishedHmac.assign(body.begin(), body.end());
                sawFinished = true;
                break;
            default:
                break;
        }
    }

    {
        std::vector<uint8_t> tr = I.transcript;
        if (tr.size() >= 36) tr.resize(tr.size() - 36);
        uint8_t fk[32], hash[32];
        expandLabel(I.sHsSecret, "finished", nullptr, 0, fk, 32);
        crypto::sha256(tr.data(), tr.size(), hash);
        uint8_t vm[32];
        crypto::hmacSha256(fk, 32, hash, 32, vm);
        if (!crypto::ctEqual(vm, serverFinishedHmac.data(), 32)) {
            I.setError("tls: server Finished verification failed");
            return false;
        }
    }

    deriveSecret(I.handshakeSecret, "derived", {}, derived);
    uint8_t zero2[32] = {0};
    hkdfExtract32(derived, zero2, I.masterSecret);
    deriveSecret(I.masterSecret, "c ap traffic", I.transcript, I.cApSecret);
    deriveSecret(I.masterSecret, "s ap traffic", I.transcript, I.sApSecret);

    {
        uint8_t ccs[1] = {1};
        if (!I.sendRecord(20, ccs, 1, t())) return false;
        uint8_t fk[32], hash[32], vm[32];
        expandLabel(I.cHsSecret, "finished", nullptr, 0, fk, 32);
        crypto::sha256(I.transcript.data(), I.transcript.size(), hash);
        crypto::hmacSha256(fk, 32, hash, 32, vm);
        Buf fin;
        fin.u8(20); fin.u24(32); fin.bytes(vm, 32);
        if (!I.sendEncrypted13(22, fin.b.data(), fin.b.size(), t())) return false;
    }

    Impl::makeKeys13(I.cApSecret, I.suite, I.writeKeys);
    Impl::makeKeys13(I.sApSecret, I.suite, I.readKeys);
    I.established = true;
    return true;
}


bool Client::handshake12(int timeoutMs, int64_t start) {
    Impl& I = *impl_;
    auto t = [&]() { return I.remaining(timeoutMs, start); };

    uint8_t msgType;
    std::vector<uint8_t> body;
    std::vector<uint8_t> serverEcdhPub;
    bool sawServerHelloDone = false;

    while (!sawServerHelloDone) {
        if (!I.nextHandshakeMessage(t(), msgType, body, false)) return false;
        switch (msgType) {
            case 11:
                break;
            case 12: {
                Reader r(body.data(), body.size());
                uint8_t curveType = r.u8();
                uint16_t namedCurve = r.u16();
                uint8_t pubLen = r.u8();
                const uint8_t* pub = r.take(pubLen);
                if (curveType != 3 || namedCurve != 0x001d || pubLen != 32 || !pub) {
                    I.setError("tls: server ECDHE is not x25519 (unsupported)");
                    return false;
                }
                serverEcdhPub.assign(pub, pub + 32);
                break;
            }
            case 13:
                break;
            case 14:
                sawServerHelloDone = true;
                break;
            default:
                break;
        }
    }
    if (serverEcdhPub.empty()) { I.setError("tls: no ServerKeyExchange from server"); return false; }

    crypto::x25519(I.preMaster, I.privKey, serverEcdhPub.data());

    auto prf = [](const uint8_t* secret, size_t secretLen, const char* label,
                  const uint8_t* seedA, size_t seedALen, const uint8_t* seedB, size_t seedBLen,
                  uint8_t* out, size_t outLen) {
        std::string lbl(label);
        std::vector<uint8_t> seed(lbl.begin(), lbl.end());
        if (seedALen) seed.insert(seed.end(), seedA, seedA + seedALen);
        if (seedB && seedBLen) seed.insert(seed.end(), seedB, seedB + seedBLen);
        size_t done = 0;
        uint8_t Ai[32];
        crypto::hmacSha256(secret, secretLen, seed.data(), seed.size(), Ai);
        while (done < outLen) {
            uint8_t input[32 + 512];
            memcpy(input, Ai, 32);
            size_t n = 32;
            if (seed.size() <= 480) { memcpy(input + n, seed.data(), seed.size()); n += seed.size(); }
            uint8_t Ti[32];
            crypto::hmacSha256(secret, secretLen, input, n, Ti);
            crypto::hmacSha256(secret, secretLen, Ai, 32, Ai);
            size_t take = outLen - done > 32 ? 32 : outLen - done;
            memcpy(out + done, Ti, take);
            done += take;
        }
    };

    {
        Buf cke;
        cke.vec8(I.pubKey, 32);
        Buf msg;
        msg.u8(16);
        msg.u24(cke.b.size());
        msg.bytes(cke.b.data(), cke.b.size());
        I.transcript.insert(I.transcript.end(), msg.b.begin(), msg.b.end());
        if (!I.sendRecord(22, msg.b.data(), msg.b.size(), t())) return false;
    }

    if (I.ems) {
        uint8_t sessionHash[32];
        crypto::sha256(I.transcript.data(), I.transcript.size(), sessionHash);
        prf(I.preMaster, 32, "extended master secret", sessionHash, 32, nullptr, 0, I.master12, 48);
    } else {
        prf(I.preMaster, 32, "master secret", I.clientRandom, 32, I.serverRandom, 32, I.master12, 48);
    }

    bool chacha12 = (I.suite == ECDHE_RSA_CHACHA20 ||
                     I.suite == ECDHE_ECDSA_CHACHA20);
    size_t keyLen = chacha12 ? 32 : 16, ivLen = chacha12 ? 12 : 4;
    size_t blockLen = 2 * (keyLen + ivLen);
    prf(I.master12, 48, "key expansion", I.serverRandom, 32, I.clientRandom, 32, I.keyBlock, blockLen);

    const uint8_t* cKey = I.keyBlock;
    const uint8_t* sKey = I.keyBlock + keyLen;
    const uint8_t* cIv = I.keyBlock + 2 * keyLen;
    const uint8_t* sIv = I.keyBlock + 2 * keyLen + ivLen;

    auto setKeys = [&](DirectionalKeys& k, const uint8_t* key, const uint8_t* salt) {
        if (I.suite == ECDHE_RSA_AES128_GCM_SHA256 || I.suite == ECDHE_ECDSA_AES128_GCM_SHA256) {
            auto g = std::make_unique<GcmAead>();
            g->init(key, 16);
            k.aead = std::move(g);
        } else {
            auto c = std::make_unique<ChaChaAead>();
            c->init(key);
            k.aead = std::move(c);
        }
        memcpy(k.iv, salt, ivLen);
        k.seq = 0;
    };
    (void)cKey; (void)cIv;

    {
        uint8_t ccs[1] = {1};
        if (!I.sendRecord(20, ccs, 1, t())) return false;
    }
    setKeys(I.writeKeys, cKey, cIv);
    {
        uint8_t hash[32], vd[12];
        crypto::sha256(I.transcript.data(), I.transcript.size(), hash);
        prf(I.master12, 48, "client finished", hash, 32, nullptr, 0, vd, 12);
        Buf fin;
        fin.u8(20); fin.u24(12); fin.bytes(vd, 12);
        if (!I.sendEncrypted12(22, fin.b.data(), fin.b.size(), t())) return false;
        I.transcript.insert(I.transcript.end(), fin.b.begin(), fin.b.end());
    }

    setKeys(I.readKeys, sKey, sIv);
    bool sawServerFinished = false, sawServerCcs = false;
    while (!sawServerFinished) {
        uint8_t rtype;
        std::vector<uint8_t> rec;
        if (!I.readRecord(rtype, rec, t())) return false;
        if (rtype == 20) { sawServerCcs = true; continue; }
        if (rtype == 21) { I.setError("tls: alert during 1.2 handshake"); return false; }
        if (rtype != 22) { I.setError("tls: unexpected record after client Finished"); return false; }
        std::vector<uint8_t> content;
        if (sawServerCcs) {
            if (!I.decrypt12(22, rec, content)) return false;
        } else {
            content = rec;
        }
        I.hsFrag.insert(I.hsFrag.end(), content.begin(), content.end());
        while (I.hsFrag.size() >= 4) {
            size_t mlen = ((size_t)I.hsFrag[1] << 16) | ((size_t)I.hsFrag[2] << 8) | I.hsFrag[3];
            if (I.hsFrag.size() < 4 + mlen) break;
            uint8_t mtype = I.hsFrag[0];
            std::vector<uint8_t> mbody(I.hsFrag.begin() + 4, I.hsFrag.begin() + 4 + mlen);
            if (mtype == 20) {
                if (mbody.size() != 12) { I.setError("tls: bad 1.2 Finished length"); return false; }
                uint8_t hash[32], vd[12];
                size_t tLen = I.transcript.size();
                crypto::sha256(I.transcript.data(), tLen, hash);
                prf(I.master12, 48, "server finished", hash, 32, nullptr, 0, vd, 12);
                if (!crypto::ctEqual(vd, mbody.data(), 12)) {
                    I.setError("tls: 1.2 server Finished verification failed");
                    return false;
                }
                sawServerFinished = true;
            }
            I.transcript.insert(I.transcript.end(), I.hsFrag.begin(), I.hsFrag.begin() + 4 + mlen);
            I.hsFrag.erase(I.hsFrag.begin(), I.hsFrag.begin() + 4 + mlen);
            if (mtype == 4) continue;
        }
    }
    I.established = true;
    return true;
}


bool Client::writeAll(const uint8_t* data, size_t len, int timeoutMs) {
    if (!impl_->established) {
        err_ = "tls: connection not established";
        return false;
    }
    size_t off = 0;
    while (off < len) {
        size_t chunk = len - off > 14000 ? 14000 : len - off;
        if (impl_->v13) {
            if (!impl_->sendEncrypted13(23, data + off, chunk, timeoutMs)) { err_ = impl_->err; return false; }
        } else {
            if (!impl_->sendEncrypted12(23, data + off, chunk, timeoutMs)) { err_ = impl_->err; return false; }
        }
        off += chunk;
    }
    return true;
}

int Client::readSome(uint8_t* buf, size_t cap, int timeoutMs) {
    if (!impl_->established) {
        err_ = impl_->err.empty() ? "tls: connection not established" : impl_->err;
        return -1;
    }
    if (impl_->appBacklogOff < impl_->appBacklog.size()) {
        size_t n = impl_->appBacklog.size() - impl_->appBacklogOff;
        if (n > cap) n = cap;
        memcpy(buf, impl_->appBacklog.data() + impl_->appBacklogOff, n);
        impl_->appBacklogOff += n;
        if (impl_->appBacklogOff == impl_->appBacklog.size()) {
            impl_->appBacklog.clear();
            impl_->appBacklogOff = 0;
        }
        return (int)n;
    }
    for (;;) {
        uint8_t rtype;
        std::vector<uint8_t> rec;
        if (!impl_->readRecord(rtype, rec, timeoutMs)) {
            if (impl_->err == "tls: connection closed by peer") {
                err_.clear();
                return 0;
            }
            err_ = impl_->err;
            return -1;
        }
        if (rtype == 20) continue;
        if (rtype == 21) {
            if (rec.size() >= 2 && rec[0] == 1 && rec[1] == 0) return 0;
            err_ = "tls: alert from server";
            return -1;
        }
        if (impl_->v13 && rtype == 23) {
            uint8_t inner;
            std::vector<uint8_t> content;
            if (!impl_->decrypt13(rec, inner, content)) { err_ = impl_->err; return -1; }
            if (inner == 23) {
                if (content.empty()) continue;
                size_t n = content.size() > cap ? cap : content.size();
                memcpy(buf, content.data(), n);
                if (n < content.size())
                    impl_->queueAppData(content.data() + n, content.size() - n);
                return (int)n;
            }
            if (inner == 22) {
                impl_->hsFrag.insert(impl_->hsFrag.end(), content.begin(), content.end());
                while (impl_->hsFrag.size() >= 4) {
                    size_t mlen = ((size_t)impl_->hsFrag[1] << 16) | ((size_t)impl_->hsFrag[2] << 8) | impl_->hsFrag[3];
                    if (impl_->hsFrag.size() < 4 + mlen) break;
                    uint8_t mtype = impl_->hsFrag[0];
                    std::vector<uint8_t> mbody(impl_->hsFrag.begin() + 4, impl_->hsFrag.begin() + 4 + mlen);
                    impl_->hsFrag.erase(impl_->hsFrag.begin(), impl_->hsFrag.begin() + 4 + mlen);
                    if (mtype == 24) {
                        if (!mbody.empty() && mbody[0] == 0) {
                            uint8_t ns[32];
                            expandLabel(impl_->sApSecret, "traffic upd", nullptr, 0, ns, 32);
                            memcpy(impl_->sApSecret, ns, 32);
                            Impl::makeKeys13(impl_->sApSecret, impl_->suite, impl_->readKeys);
                        }
                    }
                }
                continue;
            }
            if (inner == 21) {
                if (content.size() >= 2 && content[0] == 1 && content[1] == 0) return 0;
                char buf[64];
                snprintf(buf, sizeof buf, "tls: encrypted alert from server (level %d, code %d)",
                         content.size() >= 1 ? content[0] : -1, content.size() >= 2 ? content[1] : -1);
                err_ = buf;
                return -1;
            }
            continue;
        }
        if (!impl_->v13 && rtype == 23) {
            std::vector<uint8_t> content;
            if (!impl_->decrypt12(23, rec, content)) { err_ = impl_->err; return -1; }
            if (content.empty()) continue;
            size_t n = content.size() > cap ? cap : content.size();
            memcpy(buf, content.data(), n);
            if (n < content.size())
                impl_->queueAppData(content.data() + n, content.size() - n);
            return (int)n;
        }
        continue;
    }
}

}

namespace tls {
std::string Client::debugClientHelloHex(const std::string& host) {
    Impl I;
    I.host = host;
    std::vector<uint8_t> ch = I.buildClientHello();
    return util::hexEncode(ch.data(), ch.size());
}
}