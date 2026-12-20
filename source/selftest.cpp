#include "selftest.h"

#include "engines.h"
#include "search.h"

#include "crypto.h"
#include "x25519.h"
#include "inflate.h"
#include "html.h"
#include "json.h"
#include "url.h"
#include "util.h"

#include <cstdio>
#include <cstring>

namespace selftest {

static int g_pass = 0, g_fail = 0;

static void check(bool ok, const char* name, const std::string& detail = "") {
    if (ok) {
        g_pass++;
        printf("  [PASS] %s\n", name);
    } else {
        g_fail++;
        printf("  [FAIL] %s%s%s\n", name, detail.empty() ? "" : " — ", detail.c_str());
    }
}

static std::string hex(const std::string& s) { return util::toLower(util::hexEncode(s.data(), s.size())); }

static void testSha() {
    printf("crypto: SHA-256 / HMAC / HKDF\n");
    uint8_t d[32];
    crypto::sha256("abc", 3, d);
    check(hex(std::string((char*)d, 32)) ==
          "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "sha256(abc)");

    crypto::Sha256 s;
    s.update("", 0);
    s.final(d);
    check(hex(std::string((char*)d, 32)) ==
          "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "sha256(empty)");

    std::string longInput(1000, 'a');
    crypto::sha256(longInput.data(), longInput.size(), d);
    check(hex(std::string((char*)d, 32)) ==
          util::toLower("41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3"), "sha256(1000xa)");

    uint8_t key[20];
    memset(key, 0x0b, sizeof key);
    crypto::hmacSha256(key, sizeof key, "Hi There", 8, d);
    check(hex(std::string((char*)d, 32)) ==
          "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7", "hmac-sha256 RFC4231#1");

    uint8_t ikm[22], salt[13], info[10], prk[32], okm[42];
    memset(ikm, 0x0b, sizeof ikm);
    for (int i = 0; i < 13; i++) salt[i] = (uint8_t)i;
    for (int i = 0; i < 10; i++) info[i] = (uint8_t)(0xf0 + i);
    crypto::hkdfExtract(salt, sizeof salt, ikm, sizeof ikm, prk);
    crypto::hkdfExpand(prk, 32, info, sizeof info, okm, 42);
    check(hex(std::string((char*)okm, 42)) ==
          "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
          "hkdf RFC5869#1");
}

static void testAes() {
    printf("crypto: AES-128 / GCM\n");
    uint8_t key[16], pt[16], ct[16];
    for (int i = 0; i < 16; i++) { key[i] = (uint8_t)i; pt[i] = (uint8_t)(i * 0x11); }
    crypto::Aes128 aes;
    aes.init(key);
    aes.encryptBlock(pt, ct);
    check(hex(std::string((char*)ct, 16)) == "69c4e0d86a7b0430d8cdb78070b4c55a", "aes-128 FIPS197");

    crypto::Gcm gcm;
    uint8_t iv[12], tag[16], out[64];
    for (int i = 0; i < 12; i++) iv[i] = (uint8_t)(0xA0 + i);
    gcm.init(key, 16);
    const char* msg = "apex gcm selftest payload";
    size_t mlen = strlen(msg);
    gcm.encrypt(iv, (const uint8_t*)msg, mlen, (const uint8_t*)"aad", 3, out, tag);
    uint8_t back[64];
    check(gcm.decrypt(iv, out, mlen, (const uint8_t*)"aad", 3, tag, back) &&
              memcmp(back, msg, mlen) == 0, "gcm roundtrip");
    out[0] ^= 1;
    check(!gcm.decrypt(iv, out, mlen, (const uint8_t*)"aad", 3, tag, back), "gcm tamper-reject");
    out[0] ^= 1;
    check(!gcm.decrypt(iv, out, mlen, (const uint8_t*)"aaX", 3, tag, back), "gcm aad-mismatch-reject");
}

static void testChacha() {
    printf("crypto: ChaCha20-Poly1305\n");
    uint8_t key[32], iv[12], tag[16], ct[128];
    const char* keyHex = "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f";
    auto kb = util::hexDecode(keyHex);
    memcpy(key, kb->data(), 32);
    const char* ivHex = "070000004041424344454647";
    auto ib = util::hexDecode(ivHex);
    memcpy(iv, ib->data(), 12);
    const char* msg = "Ladies and Gentlemen of the class of '99: If I could offer you "
                      "only one tip for the future, sunscreen would be it.";
    crypto::ChaCha20Poly1305 cc;
    cc.init(key);
    size_t mlen = strlen(msg);
    cc.encrypt((const uint8_t*)msg, mlen, nullptr, 0, iv, ct, tag);
    check(hex(std::string((char*)tag, 16)) == "6a23a4681fd59456aea1d29f82477216", "chacha20poly1305 RFC8439 tag");
    check(hex(std::string((char*)ct, 16)) == "d31a8d34648e60db7b86afbc53ef7ec2", "chacha20poly1305 RFC8439 ct");
    uint8_t back[128];
    check(cc.decrypt(ct, mlen, nullptr, 0, iv, tag, back) && memcmp(back, msg, mlen) == 0,
          "chacha20poly1305 roundtrip");
}

static void testX25519() {
    printf("crypto: X25519\n");
    auto run = [&](const char* sHex, const char* uHex, const char* outHex, const char* name) {
        auto s = util::hexDecode(sHex);
        auto u = util::hexDecode(uHex);
        uint8_t out[32];
        crypto::x25519(out, (const uint8_t*)s->data(), (const uint8_t*)u->data());
        check(hex(std::string((char*)out, 32)) == outHex, name);
    };
    run("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
        "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
        "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
        "x25519 RFC7748 vector 1");
    run("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
        "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
        "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957",
        "x25519 RFC7748 vector 2");
    auto a = util::hexDecode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    auto A = util::hexDecode("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    auto b = util::hexDecode("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    auto B = util::hexDecode("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    uint8_t pub[32];
    crypto::x25519PublicKey(pub, (const uint8_t*)a->data());
    check(hex(std::string((char*)pub, 32)) == util::toLower("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"),
          "x25519 DH public A");
    crypto::x25519PublicKey(pub, (const uint8_t*)b->data());
    check(hex(std::string((char*)pub, 32)) == util::toLower("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"),
          "x25519 DH public B");
    uint8_t k1[32], k2[32];
    crypto::x25519(k1, (const uint8_t*)a->data(), (const uint8_t*)B->data());
    crypto::x25519(k2, (const uint8_t*)b->data(), (const uint8_t*)A->data());
    check(memcmp(k1, k2, 32) == 0 &&
              hex(std::string((char*)k1, 32)) == "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742",
          "x25519 DH shared secret");
}

static void testInflate() {
    printf("inflate: gzip/deflate\n");
    auto gz = util::hexDecode(
        "1f8b08006da90e6b02ff732c48ad50084e4d2c4ace50c8cc4bcb492c4955284ecd492b492d2e512848acccc94f4cd153701c5535aa6a54d5a8aa5155435c15032313330b2b1b3b072717370f2f1fbf80a090b088a898b884a494b48cac9cbc82a292b28aaa9aba86a696b68eae9ebe81a191b189a999b985a595b58dad9dbd83a393b38bab9bbb87a797b78faf9f7f4060507048685878446454744c6c5c7c426252724a6a5a7a466656764e6e5e7e4161517149695979456555754d6d5d7d436353734b6b5b7b476757774f6f5fff848993264f993a6dfa8c99b366cf993b6ffe82858b162f59ba6cf98a95ab56af59bb6efd868d9b366fd9ba6dfb8e9dbb76efd9bb6fff8183870e1f397aecf88993a74e9f397beefc858b972e5fb97aedfa8d9bb76edfb97beffe83878f1e3f79faecf98b97af5ebf79fbeefd878f9f3e7ff9faedfb8f9fbf7efff9fbefbfab9f8b1e00edfbc0bef4060000");
    std::string out;
    bool ok = gz && inflate::decompress(*gz, out);
    check(ok && out.size() == 1780 &&
              out.find("Apex Search inflate selftest payload.") == 0 &&
              out.find("END.") == out.size() - 4 &&
              (unsigned char)out[1520] == 0 && (unsigned char)out[1520 + 255] == 255,
          "gzip decode (dynamic huffman, stored bytes 0..255)");
}

static void testUrl() {
    printf("url: parse/resolve/canonical\n");
    auto p = url::parse("https://Example.COM:443/a/b?q=1#frag");
    check(p && p->host == "example.com" && p->port.empty() && p->path == "/a/b" && p->query == "q=1",
          "parse basic");
    check(url::resolve("https://a.com/x/y.html", "//b.com/z") == "https://b.com/z", "resolve protocol-relative");
    check(url::resolve("https://a.com/x/y.html", "../z") == "https://a.com/z", "resolve relative ../");
    check(url::resolve("https://a.com/x/y.html", "/root") == "https://a.com/root", "resolve absolute path");
    check(url::resolve("https://a.com/x/y.html", "?q=2") == "https://a.com/x/y.html?q=2", "resolve query");
    check(url::canonicalKey("https://www.Example.com/a/?utm_source=x") == "https://example.com/a",
          "canonical key");
    auto v = url::getParam("https://duckduckgo.com/l/?uddg=https%3A%2F%2Frust-lang.org%2F&rut=abc", "uddg");
    check(v && *v == "https://rust-lang.org/", "getParam uddg");
    check(url::breadcrumb("https://www.rust-lang.org/learn/get-started") == "rust-lang.org › learn › get-started",
          "breadcrumb");
    check(util::percentEncode("a b/c&d=e", true) == "a%20b%2Fc%26d%3De", "percentEncode");
    check(util::percentDecode("a%20b%2Fc%26d%3De", false) == "a b/c&d=e", "percentDecode");
}

static void testHtml() {
    printf("html: DOM + entities\n");
    html::Document doc;
    doc.parse("<div class=\"result\"><h2><a class='t' href=\"https://x.com/a\">A&amp;B</a></h2>"
              "<p class='s'>snippet &lt;here&gt; &#65;&#x42;</p><img src=\"i.png\" alt=\"pic\"></div>"
              "<script>var x = '<div>' + \"</div>\";</script>");
    auto links = doc.root.select("a", "t");
    check(links.size() == 1 && links[0]->attr("href") && *links[0]->attr("href") == "https://x.com/a",
          "select a.t + attr");
    check(links[0]->textContent() == "A&B", "entity decode in text");
    auto ps = doc.root.select("p", "s");
    check(ps.size() == 1 && ps[0]->textContent() == "snippet <here> AB", "numeric entities");
    auto img = doc.root.selectFirst("img");
    check(img && img->attr("alt") && *img->attr("alt") == "pic", "void element img");
    check(html::decodeEntities("&nbsp;&mdash;&quot;&unknown;") == " —\"&unknown;", "named entities");
    auto scripts = doc.root.select("script");
    check(scripts.size() == 1 && scripts[0]->textContent().find("</div>") != std::string::npos,
          "raw script content");
}

static void testJson() {
    printf("json: parse/dump\n");
    auto v = json::parse("{\"results\":[{\"title\":\"a\\u00e9b\",\"n\":-12.5,\"ok\":true,\"x\":null}]}");
    const json::Value* results = v ? v->get("results") : nullptr;
    bool ok = results && results->isArray() && results->size() == 1;
    const json::Value* r = results ? results->at(0) : nullptr;
    check(ok && r && (*r)("title") && (*r)("title")->asString() == "aéb", "parse unicode escape");
    check(r && (*r)("n") && (*r)("n")->asNumber() == -12.5, "parse number");
    check(r && (*r)("ok") && (*r)("ok")->isBool() && (*r)("ok")->boolean, "parse bool");
    check(r && (*r)("x") && (*r)("x")->isNull(), "parse null");
    auto arr = json::makeArray();
    json::pushItem(arr, json::makeString("q\"uote\\"));
    json::pushItem(arr, json::makeNumber(5));
    auto obj = json::makeObject();
    json::addField(obj, "list", arr);
    json::addField(obj, "num", json::makeNumber(3.5));
    check(json::dump(*obj) == "{\"list\":[\"q\\\"uote\\\\\",5],\"num\":3.5}", "dump escapes");
    auto v2 = json::parse("  {\"a\":1} extra");
    check(v2 && (*v2)("a") && (*v2)("a")->asInt() == 1, "lenient trailing data");
}

static void testUtil() {
    printf("util: base64 / strings\n");
    check(util::base64Decode(util::base64Encode("Apex Search!"), false) == "Apex Search!", "base64 roundtrip");
    check(util::base64Decode("aHR0cHM6Ly9ydXN0LWxhbmcub3JnLw", true) == "https://rust-lang.org/",
          "base64url decode");
    check(util::utf8Truncate("héllo wörld", 5) == "héllo", "utf8 truncate");
    check(util::replaceAll("a-b-c", "-", "+") == "a+b+c", "replaceAll");
}

static void testEngines() {
    printf("engines: redirect unwrap + tiers\n");
    check(engines::unwrapRedirect(
              "https://duckduckgo.com/l/?uddg=https%3A%2F%2Frust-lang.org%2F&rut=x") ==
              "https://rust-lang.org/",
          "unwrap ddg uddg");
    check(engines::unwrapRedirect(
              "https://www.bing.com/ck/a?!&&p=x&u=a1aHR0cHM6Ly9ydXN0LWxhbmcub3JnLw&ntb=1") ==
              "https://rust-lang.org/",
          "unwrap bing u=a1<base64url>");
    check(engines::unwrapRedirect(
              "https://www.google.com/url?q=https%3A%2F%2Frust-lang.org%2F&sa=U") ==
              "https://rust-lang.org/",
          "unwrap google /url?q=");
    check(engines::unwrapRedirect("https://example.com/page") == "https://example.com/page",
          "unwrap passthrough");
    {
        check(engines::isBraveCloak(
                  "https://search.brave.com/go/v1/Ab9yjcbXOD5?q=hi&source=web"),
              "cloak detect /go/v1/");
        check(engines::isBraveCloak("https://search.brave.com/search?q=hi") == false,
              "serp is not a cloak");
        check(engines::isBraveCloak("https://www.merriam-webster.com/dictionary/hi") == false,
              "direct link is not a cloak");
        check(engines::isBraveCloak("https://example.com/go/somewhere") == false,
              "non-brave /go/ is not a cloak");
    }
    {
        html::Document doc;
        std::string page = "<main><p>The link you followed is sending you to "
                           "<strong class=\"host\">www.merriam-webster.com</strong>: "
                           "<a class=\"destination svelte-12edz7s\" "
                           "href=\"https://www.merriam-webster.com/dictionary/hi\">"
                           "https://www.merriam-webster.com/dictionary/hi</a></p>"
                           "<div class=\"actions\"><a href=\"/\" class=\"button\">Continue</a>"
                           "<a href=\"https://www.merriam-webster.com/dictionary/hi\" "
                           "rel=\"noopener\" class=\"button kind--filled\">Continue to this site"
                           "</a></div></main>";
        check(doc.parse(page), "cloak interstitial parses");
        bool found = false;
        for (auto* a : doc.root.select("a")) {
            const std::string* cls = a->attr("class");
            const std::string* href = a->attr("href");
            if (cls && cls->find("destination") != std::string::npos && href &&
                *href == "https://www.merriam-webster.com/dictionary/hi")
                found = true;
        }
        check(found, "cloak destination anchor found");
    }
    auto& tiers = search::tiers();
    bool layout = tiers.size() == 3 &&
                  tiers[0].size() == 3 && tiers[0][0] == "brave" &&
                  tiers[0][1] == "duckduckgo" && tiers[0][2] == "startpage" &&
                  tiers[1].size() == 3 && tiers[1][0] == "mojeek" &&
                  tiers[1][1] == "ecosia" && tiers[1][2] == "yahoo" &&
                  tiers[2].size() == 3 && tiers[2][0] == "google" &&
                  tiers[2][1] == "bing" && tiers[2][2] == "mojeek";
    check(layout, "tier table layout");
    auto& windows = search::tierWindows();
    check(windows.size() == 3 && windows[0] == 1 && windows[1] == 1 && windows[2] == 5,
          "tier windows 1/1/5 units");
    bool ids = true;
    auto& idsv = engines::engineIds();
    const char* want[] = {"duckduckgo", "brave", "startpage", "mojeek",
                          "ecosia", "yahoo", "google", "bing"};
    if (idsv.size() != 8) ids = false;
    else for (int i = 0; i < 8; i++) if (idsv[i] != want[i]) ids = false;
    check(ids, "engine registry");
}

int runAll() {
    printf("Apex Search selftest\n====================\n");
    testSha();
    testAes();
    testChacha();
    testX25519();
    testInflate();
    testUrl();
    testHtml();
    testJson();
    testUtil();
    testEngines();
    printf("====================\n%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

}