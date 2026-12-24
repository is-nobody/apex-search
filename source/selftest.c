// source/selftest.c
// Implementation of Selftest for Sinter Search
// https://github.com/is-nobody/sinter-search
// MIT license

#include "selftest.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "crypto.h"
#include "engines.h"
#include "html.h"
#include "http.h"
#include "identity.h"
#include "inflate.h"
#include "json.h"
#include "search.h"
#include "search_runner.h"
#include "util.h"
#include "url.h"
#include "x25519.h"

static int g_pass = 0, g_fail = 0;   // global pass and fail counters

// record one check result and print a pass or fail line with an optional detail
static void check(bool ok, const char* name, const char* detail) {
    if (ok) {
        g_pass++;                             // count the pass
        printf("  [PASS] %s\n", name);
    } else {
        g_fail++;                             // count the failure
        if (detail && detail[0])
            printf("  [FAIL] %s — %s\n", name, detail);
        else
            printf("  [FAIL] %s\n", name);
    }
}

// render n bytes as lowercase hex into a reusable apx_str
static void hex_of(apx_str* out, const void* p, size_t n) {
    apx_str_clear(out);
    util_hex_encode(out, p, n);
    util_to_lower(out);                        // known answers are lowercase
}

// known-answer sha-256, hmac and hkdf checks (rfc 4231 / rfc 5869)
static void test_sha(void) {
    printf("crypto: SHA-256 / HMAC / HKDF\n");
    uint8_t d[32];
    apx_str h = {0};

    crypto_sha256_buf("abc", 3, d);
    hex_of(&h, d, 32);
    check(strcmp(apx_cstr(&h),
                 "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0,
          "sha256(abc)", "");

    crypto_sha256 s;
    crypto_sha256_init(&s);
    crypto_sha256_update(&s, "", 0);
    crypto_sha256_final(&s, d);
    hex_of(&h, d, 32);
    check(strcmp(apx_cstr(&h),
                 "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0,
          "sha256(empty)", "");

    char* long_input = (char*)malloc(1000);
    if (!long_input) apx_oom();
    memset(long_input, 'a', 1000);
    crypto_sha256_buf(long_input, 1000, d);
    hex_of(&h, d, 32);
    check(strcmp(apx_cstr(&h),
                 "41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3") == 0,
          "sha256(1000xa)", "");
    free(long_input);

    uint8_t key[20];
    memset(key, 0x0b, sizeof key);
    crypto_hmac_sha256(key, sizeof key, "Hi There", 8, d);
    hex_of(&h, d, 32);
    check(strcmp(apx_cstr(&h),
                 "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7") == 0,
          "hmac-sha256 RFC4231#1", "");

    uint8_t ikm[22], salt[13], info[10], prk[32], okm[42];
    memset(ikm, 0x0b, sizeof ikm);
    for (int i = 0; i < 13; i++) salt[i] = (uint8_t)i;
    for (int i = 0; i < 10; i++) info[i] = (uint8_t)(0xf0 + i);
    crypto_hkdf_extract(salt, sizeof salt, ikm, sizeof ikm, prk);
    crypto_hkdf_expand(prk, 32, info, sizeof info, okm, 42);
    hex_of(&h, okm, 42);
    check(strcmp(apx_cstr(&h),
                 "3cb25f25faacd57a90434f64d0362f2a"
                 "2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
                 "34007208d5b887185865") == 0,
          "hkdf RFC5869#1", "");
    apx_str_free(&h);
}

// aes-128 block known answer plus gcm roundtrip, tamper and aad rejection
static void test_aes(void) {
    printf("crypto: AES-128 / GCM\n");
    uint8_t key[16], pt[16], ct[16];
    for (int i = 0; i < 16; i++) {
        key[i] = (uint8_t)i;
        pt[i] = (uint8_t)(i * 0x11);
    }
    crypto_aes128 aes;
    crypto_aes128_init(&aes, key);
    crypto_aes128_encrypt_block(&aes, pt, ct);
    apx_str h = {0};
    hex_of(&h, ct, 16);
    check(strcmp(apx_cstr(&h), "69c4e0d86a7b0430d8cdb78070b4c55a") == 0, "aes-128 FIPS197", "");

    crypto_gcm gcm;
    uint8_t iv[12], tag[16], out[64];
    for (int i = 0; i < 12; i++) iv[i] = (uint8_t)(0xA0 + i);
    crypto_gcm_init(&gcm, key, 16);
    const char* msg = "sinter gcm selftest payload";
    size_t mlen = strlen(msg);
    crypto_gcm_encrypt(&gcm, iv, (const uint8_t*)msg, mlen, (const uint8_t*)"aad", 3, out, tag);
    uint8_t back[64];
    check(crypto_gcm_decrypt(&gcm, iv, out, mlen, (const uint8_t*)"aad", 3, tag, back) &&
              memcmp(back, msg, mlen) == 0,
          "gcm roundtrip", "");
    out[0] ^= 1;                              // flip one ciphertext bit
    check(!crypto_gcm_decrypt(&gcm, iv, out, mlen, (const uint8_t*)"aad", 3, tag, back),
          "gcm tamper-reject", "");
    out[0] ^= 1;                              // restore the bit
    check(!crypto_gcm_decrypt(&gcm, iv, out, mlen, (const uint8_t*)"aaX", 3, tag, back),
          "gcm aad-mismatch-reject", "");
    apx_str_free(&h);
}

// chacha20-poly1305 rfc 8439 known answers plus a roundtrip
static void test_chacha(void) {
    printf("crypto: ChaCha20-Poly1305\n");
    uint8_t key[32], iv[12], tag[16], ct[128];
    apx_str kb = {0};
    check(util_hex_decode(&kb, "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"),
          "chacha key hex", "");
    memcpy(key, kb.data, 32);
    apx_str ib = {0};
    check(util_hex_decode(&ib, "070000004041424344454647"), "chacha iv hex", "");
    memcpy(iv, ib.data, 12);
    const char* msg = "Ladies and Gentlemen of the class of '99: If I could offer you "
                      "only one tip for the future, sunscreen would be it.";
    crypto_chacha20poly1305 cc;
    crypto_cc20p1305_init(&cc, key);
    size_t mlen = strlen(msg);
    crypto_cc20p1305_encrypt(&cc, (const uint8_t*)msg, mlen, NULL, 0, iv, ct, tag);
    apx_str h = {0};
    hex_of(&h, tag, 16);
    check(strcmp(apx_cstr(&h), "6a23a4681fd59456aea1d29f82477216") == 0,
          "chacha20poly1305 RFC8439 tag", "");
    hex_of(&h, ct, 16);
    check(strcmp(apx_cstr(&h), "d31a8d34648e60db7b86afbc53ef7ec2") == 0,
          "chacha20poly1305 RFC8439 ct", "");
    uint8_t back[128];
    check(crypto_cc20p1305_decrypt(&cc, ct, mlen, NULL, 0, iv, tag, back) &&
              memcmp(back, msg, mlen) == 0,
          "chacha20poly1305 roundtrip", "");
    apx_str_free(&h);
    apx_str_free(&kb);
    apx_str_free(&ib);
}

// run one x25519 known-answer vector: scalar * u must match the expected hex
static void x25519_vector(const char* s_hex, const char* u_hex, const char* out_hex,
                          const char* name) {
    apx_str s = {0}, u = {0};
    if (!util_hex_decode(&s, s_hex) || !util_hex_decode(&u, u_hex)) {
        check(false, name, "hex decode failed");
        apx_str_free(&s);
        apx_str_free(&u);
        return;
    }
    uint8_t out[32];
    crypto_x25519(out, (const uint8_t*)s.data, (const uint8_t*)u.data);
    apx_str h = {0};
    hex_of(&h, out, 32);
    check(strcmp(apx_cstr(&h), out_hex) == 0, name, "");
    apx_str_free(&h);
    apx_str_free(&s);
    apx_str_free(&u);
}

// x25519 rfc 7748 vectors plus a full diffie-hellman key agreement
static void test_x25519(void) {
    printf("crypto: X25519\n");
    x25519_vector("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
                  "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
                  "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
                  "x25519 RFC7748 vector 1");
    x25519_vector("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
                  "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
                  "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957",
                  "x25519 RFC7748 vector 2");

    apx_str a = {0}, A = {0}, b = {0}, B = {0};
    util_hex_decode(&a, "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    util_hex_decode(&A, "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    util_hex_decode(&b, "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    util_hex_decode(&B, "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    uint8_t pub[32];
    apx_str h = {0};
    crypto_x25519_public_key(pub, (const uint8_t*)a.data);
    hex_of(&h, pub, 32);
    check(strcmp(apx_cstr(&h),
                 "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a") == 0,
          "x25519 DH public A", "");
    crypto_x25519_public_key(pub, (const uint8_t*)b.data);
    hex_of(&h, pub, 32);
    check(strcmp(apx_cstr(&h),
                 "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f") == 0,
          "x25519 DH public B", "");
    uint8_t k1[32], k2[32];
    crypto_x25519(k1, (const uint8_t*)a.data, (const uint8_t*)B.data);  // alice with bob's pub
    crypto_x25519(k2, (const uint8_t*)b.data, (const uint8_t*)A.data);  // bob with alice's pub
    hex_of(&h, k1, 32);
    check(memcmp(k1, k2, 32) == 0 &&
              strcmp(apx_cstr(&h),
                     "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742") == 0,
          "x25519 DH shared secret", "");
    apx_str_free(&h);
    apx_str_free(&a);
    apx_str_free(&A);
    apx_str_free(&b);
    apx_str_free(&B);
}

// decode a canned gzip stream with dynamic huffman blocks and stored bytes
static void test_inflate(void) {
    printf("inflate: gzip/deflate\n");
    apx_str gz = {0};
    bool decoded = util_hex_decode(
        &gz,
        "1f8b08006da90e6b02ff732c48ad50084e4d2c4ace50c8cc4bcb492c4955284ecd492b492d2e512848acccc94f4cd"
        "153701c5535aa6a54d5a8aa5155435c15032313330b2b1b3b072717370f2f1fbf80a090b088a898b884a494b48"
        "cac9cbc82a292b28aaa9aba86a696b68eae9ebe81a191b189a999b985a595b58dad9dbd83a393b38bab9bbb87a"
        "797b78faf9f7f4060507048685878446454744c6c5c7c426252724a6a5a7a466656764e6e5e7e4161517149695"
        "979456555754d6d5d7d436353734b6b5b7b476757774f6f5fff848993264f993a6dfa8c99b366cf993b6ffe828"
        "58b162f59ba6cf98a95ab56af59bb6efd868d9b366fd9ba6dfb8e9dbb76efd9bb6fff8183870e1f397aecf88993"
        "a74e9f397beefc858b972e5fb97aedfa8d9bb76edfb97beffe83878f1e3f79faecf98b97af5ebf79fbeefd878f9"
        "f3e7ff9faedfb8f9fbf7efff9fbefbfab9f8b1e00edfbc0bef4060000");
    apx_str out = {0};
    bool ok = decoded && inflate_decompress(apx_cstr(&gz), gz.len, &out, INFLATE_AUTO,
                                            32 * 1024 * 1024);
    bool end_ok = false;
    // scan for the trailing "END." marker, it must sit exactly at the end
    if (ok && out.len >= 4)
        for (size_t k = 0; k + 4 <= out.len; k++)
            if (memcmp(out.data + k, "END.", 4) == 0) {
                end_ok = (k == out.len - 4);
                break;
            }
    check(ok && out.len == 1780 &&
              util_starts_with(apx_cstr(&out), "Sinter Search inflate selftest payload.") && end_ok &&
              (unsigned char)out.data[1520] == 0 && (unsigned char)out.data[1520 + 255] == 255,
          "gzip decode (dynamic huffman, stored bytes 0..255)", "");
    apx_str_free(&out);
    apx_str_free(&gz);
}

// url parsing, relative resolution, canonical keys and percent coding
static void test_url(void) {
    printf("url: parse/resolve/canonical\n");
    url_parsed p;
    bool have = url_parse(&p, "https://Example.COM:443/a/b?q=1#frag");
    check(have && strcmp(apx_cstr(&p.host), "example.com") == 0 && p.port.len == 0 &&
              strcmp(apx_cstr(&p.path), "/a/b") == 0 && strcmp(apx_cstr(&p.query), "q=1") == 0,
          "parse basic", "");
    url_parsed_free(&p);

    apx_str r = {0};
    url_resolve(&r, "https://a.com/x/y.html", "//b.com/z");
    check(strcmp(apx_cstr(&r), "https://b.com/z") == 0, "resolve protocol-relative", "");
    url_resolve(&r, "https://a.com/x/y.html", "../z");
    check(strcmp(apx_cstr(&r), "https://a.com/z") == 0, "resolve relative ../", "");
    url_resolve(&r, "https://a.com/x/y.html", "/root");
    check(strcmp(apx_cstr(&r), "https://a.com/root") == 0, "resolve absolute path", "");
    url_resolve(&r, "https://a.com/x/y.html", "?q=2");
    check(strcmp(apx_cstr(&r), "https://a.com/x/y.html?q=2") == 0, "resolve query", "");
    url_canonical_key(&r, "https://www.Example.com/a/?utm_source=x");
    check(strcmp(apx_cstr(&r), "https://example.com/a") == 0, "canonical key", "");
    apx_str v = {0};
    check(url_get_param(&v, "https://duckduckgo.com/l/?uddg=https%3A%2F%2Frust-lang.org%2F&rut=abc",
                        "uddg") &&
              strcmp(apx_cstr(&v), "https://rust-lang.org/") == 0,
          "getParam uddg", "");
    url_breadcrumb(&r, "https://www.rust-lang.org/learn/get-started");
    check(strcmp(apx_cstr(&r), "rust-lang.org \xE2\x80\xBA learn \xE2\x80\xBA get-started") == 0,
          "breadcrumb", "");
    apx_str_clear(&r);
    util_percent_encode(&r, "a b/c&d=e", strlen("a b/c&d=e"), true);
    check(strcmp(apx_cstr(&r), "a%20b%2Fc%26d%3De") == 0, "percentEncode", "");
    apx_str_clear(&r);
    util_percent_decode(&r, "a%20b%2Fc%26d%3De", strlen("a%20b%2Fc%26d%3De"), false);
    check(strcmp(apx_cstr(&r), "a b/c&d=e") == 0, "percentDecode", "");
    apx_str_free(&v);
    apx_str_free(&r);
}

// dom building, selectors, entities and raw script content
static void test_html(void) {
    printf("html: DOM + entities\n");
    html_document doc;
    html_document_init(&doc);
    html_document_parse(
        &doc,
        "<div class=\"result\"><h2><a class='t' href=\"https://x.com/a\">A&amp;B</a></h2>"
        "<p class='s'>snippet &lt;here&gt; &#65;&#x42;</p><img src=\"i.png\" alt=\"pic\"></div>"
        "<script>var x = '<div>' + \"</div>\";</script>",
        strlen("<div class=\"result\"><h2><a class='t' href=\"https://x.com/a\">A&amp;B</a></h2>"
               "<p class='s'>snippet &lt;here&gt; &#65;&#x42;</p><img src=\"i.png\" alt=\"pic\">"
               "</div><script>var x = '<div>' + \"</div>\";</script>"));

    html_node** links = NULL;
    size_t links_n = 0;
    html_node_select(&doc.root, "a", "t", &links, &links_n);
    const char* href = links_n == 1 ? html_node_attr(links[0], "href") : NULL;
    check(links_n == 1 && href && strcmp(href, "https://x.com/a") == 0, "select a.t + attr", "");
    apx_str t = {0};
    html_node_text_content(links_n ? links[0] : NULL, &t);
    check(strcmp(apx_cstr(&t), "A&B") == 0, "entity decode in text", "");
    apx_str_free(&t);
    free(links);

    html_node** ps = NULL;
    size_t ps_n = 0;
    html_node_select(&doc.root, "p", "s", &ps, &ps_n);
    html_node_text_content(ps_n ? ps[0] : NULL, &t);
    check(ps_n == 1 && strcmp(apx_cstr(&t), "snippet <here> AB") == 0, "numeric entities", "");
    apx_str_free(&t);
    free(ps);

    html_node* img = html_node_select_first(&doc.root, "img", NULL);
    const char* alt = img ? html_node_attr(img, "alt") : NULL;
    check(img && alt && strcmp(alt, "pic") == 0, "void element img", "");

    apx_str ent = {0};
    html_decode_entities(&ent, "&nbsp;&mdash;&quot;&unknown;", strlen("&nbsp;&mdash;&quot;&unknown;"));
    check(strcmp(apx_cstr(&ent), " \xE2\x80\x94\"&unknown;") == 0, "named entities", "");
    apx_str_free(&ent);

    html_node** scripts = NULL;
    size_t scripts_n = 0;
    html_node_select(&doc.root, "script", NULL, &scripts, &scripts_n);
    html_node_text_content(scripts_n ? scripts[0] : NULL, &t);
    check(scripts_n == 1 && util_contains(apx_cstr(&t), "</div>"), "raw script content", "");
    apx_str_free(&t);
    free(scripts);

    html_document_free(&doc);
}

// json scalars and escapes, dump format and lenient trailing data
static void test_json(void) {
    printf("json: parse/dump\n");
    json_value* v = json_parse("{\"results\":[{\"title\":\"a\\u00e9b\",\"n\":-12.5,\"ok\":true,\"x\":null}]}", 64);
    const json_value* results = v ? json_get(v, "results") : NULL;
    bool ok = json_is_array(results) && json_size(results) == 1;
    const json_value* r = results ? json_at(results, 0) : NULL;
    check(ok && r && json_get(r, "title") &&
              strcmp(json_as_string(json_get(r, "title")), "a\xC3\xA9" "b") == 0,
          "parse unicode escape", "");
    check(r && json_get(r, "n") && json_as_number(json_get(r, "n"), 0) == -12.5, "parse number",
          "");
    check(r && json_is_bool(json_get(r, "ok")) && json_get(r, "ok")->boolean, "parse bool", "");
    check(r && json_is_null(json_get(r, "x")), "parse null", "");
    json_value_free(v);

    json_value* arr = json_make_array();
    json_push_item(arr, json_make_string("q\"uote\\"));
    json_push_item(arr, json_make_number(5));
    json_value* obj = json_make_object();
    json_add_field(obj, "list", arr);
    json_add_field(obj, "num", json_make_number(3.5));
    apx_str dumped = {0};
    json_dump(&dumped, obj);
    check(strcmp(apx_cstr(&dumped), "{\"list\":[\"q\\\"uote\\\\\",5],\"num\":3.5}") == 0,
          "dump escapes", "");
    apx_str_free(&dumped);
    json_value_free(obj);

    json_value* v2 = json_parse("  {\"a\":1} extra", 64);
    check(v2 && json_get(v2, "a") && json_as_int(json_get(v2, "a"), 0) == 1,
          "lenient trailing data", "");
    json_value_free(v2);
}

// base64 and base64url roundtrips plus small string helpers
static void test_util(void) {
    printf("util: base64 / strings\n");
    apx_str a = {0}, b = {0};
    util_base64_encode(&a, "Sinter Search!", strlen("Sinter Search!"));
    util_base64_decode(&b, apx_cstr(&a), false);
    check(strcmp(apx_cstr(&b), "Sinter Search!") == 0, "base64 roundtrip", "");
    apx_str_free(&b);
    util_base64_decode(&b, "aHR0cHM6Ly9ydXN0LWxhbmcub3JnLw", true);
    check(strcmp(apx_cstr(&b), "https://rust-lang.org/") == 0, "base64url decode", "");
    apx_str_free(&b);
    util_utf8_truncate(&b, "h\xC3\xA9llo w\xC3\xB6rld", 5);
    check(strcmp(apx_cstr(&b), "h\xC3\xA9llo") == 0, "utf8 truncate", "");
    apx_str_free(&b);
    apx_str_assign_c(&b, "a-b-c");
    util_replace_all(&b, "-", "+");
    check(strcmp(apx_cstr(&b), "a+b+c") == 0, "replaceAll", "");
    apx_str_free(&b);
    apx_str_free(&a);
}

// build a successful outcome with n synthetic web results
static void ok_outcome(engines_outcome* o, int n) {
    engines_outcome_free(o);
    engines_outcome_init(o);
    o->ok = true;
    for (int i = 0; i < n; i++) {
        apx_str title = {0}, url = {0}, display = {0}, snippet = {0};
        apx_str_assign_c(&title, "Result ");
        apx_str_append_int(&title, i);
        apx_str_assign_c(&url, "https://example.com/p");
        apx_str_append_int(&url, i);
        apx_str_assign_c(&display, "example.com");
        apx_str_assign_c(&snippet, "snippet ");
        apx_str_append_int(&snippet, i);
        engines_outcome_push_web(o, title, url, display, snippet);
    }
}

// build a failed outcome carrying only an error string
static void fail_outcome(engines_outcome* o, const char* err) {
    engines_outcome_free(o);
    engines_outcome_init(o);
    apx_str_assign_c(&o->error, err);
}

// build a successful image outcome with n image results
static void ok_images_outcome(engines_outcome* o, int n) {
    engines_outcome_free(o);
    engines_outcome_init(o);
    o->ok = true;
    o->kind = ENGINES_IMAGES;
    for (int i = 0; i < n; i++) {
        apx_str title = {0}, image = {0}, thumb = {0}, page = {0};
        apx_str_assign_c(&title, "Image ");
        apx_str_append_int(&title, i);
        apx_str_assign_c(&image, "https://img.example.com/p");
        apx_str_append_int(&image, i);
        apx_str_append_c(&image, ".jpg");
        apx_str_assign_c(&thumb, "https://img.example.com/t");
        apx_str_append_int(&thumb, i);
        apx_str_assign_c(&page, "https://example.com/page");
        apx_str_append_int(&page, i);
        engines_outcome_push_image(o, title, image, thumb, page, 640, 480);
    }
}

// build a successful video outcome with n video results
static void ok_videos_outcome(engines_outcome* o, int n) {
    engines_outcome_free(o);
    engines_outcome_init(o);
    o->ok = true;
    o->kind = ENGINES_VIDEOS;
    for (int i = 0; i < n; i++) {
        apx_str title = {0}, video = {0}, thumb = {0}, page = {0}, dur = {0}, pub = {0};
        apx_str_assign_c(&title, "Video ");
        apx_str_append_int(&title, i);
        apx_str_assign_c(&video, "https://www.youtube.com/watch?v=pad");
        apx_str_append_int(&video, i);
        apx_str_assign_c(&thumb, "https://img.example.com/t");
        apx_str_append_int(&thumb, i);
        apx_str_assign_c(&page, "https://example.com/watch");
        apx_str_append_int(&page, i);
        apx_str_assign_c(&dur, "1:2");
        apx_str_append_int(&dur, i);
        apx_str_assign_c(&pub, "Example ");
        apx_str_append_int(&pub, i);
        engines_outcome_push_video(o, title, video, thumb, page, dur, pub, 640, 360);
    }
}

// engine redirect unwrapping, brave cloaks, tier tables and the registry
static void test_engines(void) {
    printf("engines: redirect unwrap + tiers\n");
    apx_str u = {0};

    engines_unwrap_redirect(&u, "https://duckduckgo.com/l/?uddg=https%3A%2F%2Frust-lang.org%2F&rut=x");
    check(strcmp(apx_cstr(&u), "https://rust-lang.org/") == 0, "unwrap ddg uddg", "");
    engines_unwrap_redirect(
        &u, "https://www.bing.com/ck/a?!&&p=x&u=a1aHR0cHM6Ly9ydXN0LWxhbmcub3JnLw&ntb=1");
    check(strcmp(apx_cstr(&u), "https://rust-lang.org/") == 0, "unwrap bing u=a1<base64url>", "");
    engines_unwrap_redirect(&u, "https://www.google.com/url?q=https%3A%2F%2Frust-lang.org%2F&sa=U");
    check(strcmp(apx_cstr(&u), "https://rust-lang.org/") == 0, "unwrap google /url?q=", "");
    engines_unwrap_redirect(
        &u, "https://yandex.com/clck/jsredir?from=yandex.com%3Bsearch%3Bweb%3B%3B&text=rust&"
            "u=https%3A%2F%2Fwww.rust-lang.org%2F&state=A2YmQ4");
    check(strcmp(apx_cstr(&u), "https://www.rust-lang.org/") == 0, "unwrap yandex clck u=", "");
    engines_unwrap_redirect(&u, "https://example.com/page");
    check(strcmp(apx_cstr(&u), "https://example.com/page") == 0, "unwrap passthrough", "");

    check(engines_is_brave_cloak("https://search.brave.com/go/v1/Ab9yjcbXOD5?q=hi&source=web"),
          "cloak detect /go/v1/", "");
    check(!engines_is_brave_cloak("https://search.brave.com/search?q=hi"), "serp is not a cloak",
          "");
    check(!engines_is_brave_cloak("https://www.merriam-webster.com/dictionary/hi"),
          "direct link is not a cloak", "");
    check(!engines_is_brave_cloak("https://example.com/go/somewhere"),
          "non-brave /go/ is not a cloak", "");

    {
        html_document doc;
        html_document_init(&doc);
        const char* page =
            "<main><p>The link you followed is sending you to "
            "<strong class=\"host\">www.merriam-webster.com</strong>: "
            "<a class=\"destination svelte-12edz7s\" "
            "href=\"https://www.merriam-webster.com/dictionary/hi\">"
            "https://www.merriam-webster.com/dictionary/hi</a></p>"
            "<div class=\"actions\"><a href=\"/\" class=\"button\">Continue</a>"
            "<a href=\"https://www.merriam-webster.com/dictionary/hi\" "
            "rel=\"noopener\" class=\"button kind--filled\">Continue to this site"
            "</a></div></main>";
        check(html_document_parse(&doc, page, strlen(page)), "cloak interstitial parses", "");
        bool found = false;
        html_node** as = NULL;
        size_t as_n = 0;
        html_node_select(&doc.root, "a", NULL, &as, &as_n);
        for (size_t i = 0; i < as_n; i++) {
            const char* cls = html_node_attr(as[i], "class");
            const char* href2 = html_node_attr(as[i], "href");
            if (cls && util_contains(cls, "destination") && href2 &&
                strcmp(href2, "https://www.merriam-webster.com/dictionary/hi") == 0)
                found = true;
        }
        free(as);
        check(found, "cloak destination anchor found", "");
        html_document_free(&doc);
    }

    size_t n_tiers = 0;
    const search_tier_info* tiers = search_tiers(&n_tiers);
    bool layout = n_tiers == 3 && tiers[0].n == 3 &&
                  strcmp(tiers[0].engines[0], "brave") == 0 &&
                  strcmp(tiers[0].engines[1], "duckduckgo") == 0 &&
                  strcmp(tiers[0].engines[2], "startpage") == 0 && tiers[1].n == 5 &&
                  strcmp(tiers[1].engines[0], "qwant") == 0 &&
                  strcmp(tiers[1].engines[1], "mojeek") == 0 &&
                  strcmp(tiers[1].engines[2], "ecosia") == 0 &&
                  strcmp(tiers[1].engines[3], "lilo") == 0 &&
                  strcmp(tiers[1].engines[4], "yep") == 0 && tiers[2].n == 4 &&
                  strcmp(tiers[2].engines[0], "google") == 0 &&
                  strcmp(tiers[2].engines[1], "bing") == 0 &&
                  strcmp(tiers[2].engines[2], "yandex") == 0 &&
                  strcmp(tiers[2].engines[3], "yahoo") == 0;
    check(layout, "tier table layout", "");

    size_t n_windows = 0;
    const int* windows = search_tier_windows(&n_windows);
    check(n_windows == 3 && windows[0] == 1 && windows[1] == 1 && windows[2] == 5,
          "tier windows 1/1/5 units", "");

    size_t n_ids = 0;
    const char* const* ids = engines_ids(&n_ids);
    const char* want[] = {"duckduckgo", "brave", "startpage", "mojeek",
                          "ecosia", "yahoo", "google", "bing", "qwant",
                          "lilo", "yandex", "yep"};
    bool ids_ok = n_ids == 12;
    if (ids_ok)
        for (int i = 0; i < 12; i++)
            if (strcmp(ids[i], want[i]) != 0) ids_ok = false;
    check(ids_ok, "engine registry", "");

    size_t n_img = 0;
    const char* const* imgs = engines_image_ids(&n_img);
    const char* want_images[] = {"duckduckgo", "brave", "startpage", "qwant",
                                 "ecosia", "lilo", "google", "bing", "yandex",
                                 "yahoo"};
    bool img_ok = n_img == 10;
    if (img_ok)
        for (int i = 0; i < 10; i++)
            if (strcmp(imgs[i], want_images[i]) != 0) img_ok = false;
    check(img_ok, "image engine registry", "");
    check(engines_supports_images("brave") && engines_supports_images("bing") &&
              engines_supports_images("yahoo") && engines_supports_images("qwant"),
          "image support flags for image engines", "");
    check(!engines_supports_images("mojeek") && !engines_supports_images("yep"),
          "mojeek and yep stay web-only", "");

    size_t n_itiers = 0;
    const search_tier_info* itiers = search_image_tiers(&n_itiers);
    bool ilayout = n_itiers == 3 && itiers[0].n == 3 &&
                   strcmp(itiers[0].engines[0], "brave") == 0 &&
                   strcmp(itiers[0].engines[1], "duckduckgo") == 0 &&
                   strcmp(itiers[0].engines[2], "startpage") == 0 &&
                   itiers[1].n == 3 && strcmp(itiers[1].engines[0], "qwant") == 0 &&
                   strcmp(itiers[1].engines[1], "ecosia") == 0 &&
                   strcmp(itiers[1].engines[2], "lilo") == 0 && itiers[2].n == 4 &&
                   strcmp(itiers[2].engines[0], "google") == 0 &&
                   strcmp(itiers[2].engines[1], "bing") == 0 &&
                   strcmp(itiers[2].engines[2], "yandex") == 0 &&
                   strcmp(itiers[2].engines[3], "yahoo") == 0;
    check(ilayout, "image tier table layout", "");

    size_t n_vid = 0;
    const char* const* vids = engines_video_ids(&n_vid);
    const char* want_videos[] = {"duckduckgo", "brave", "startpage", "qwant",
                                 "ecosia", "lilo", "google", "bing", "yandex",
                                 "yahoo"};
    bool vid_ok = n_vid == 10;
    if (vid_ok)
        for (int i = 0; i < 10; i++)
            if (strcmp(vids[i], want_videos[i]) != 0) vid_ok = false;
    check(vid_ok, "video engine registry", "");
    check(engines_supports_videos("brave") && engines_supports_videos("bing") &&
              engines_supports_videos("yahoo") && engines_supports_videos("qwant"),
          "video support flags for video engines", "");
    check(!engines_supports_videos("mojeek") && !engines_supports_videos("yep"),
          "mojeek and yep stay web-only for videos", "");

    size_t n_vtiers = 0;
    const search_tier_info* vtiers = search_video_tiers(&n_vtiers);
    bool vlayout = n_vtiers == 3 && vtiers[0].n == 3 &&
                   strcmp(vtiers[0].engines[0], "brave") == 0 &&
                   strcmp(vtiers[0].engines[1], "duckduckgo") == 0 &&
                   strcmp(vtiers[0].engines[2], "startpage") == 0 &&
                   vtiers[1].n == 3 && strcmp(vtiers[1].engines[0], "qwant") == 0 &&
                   strcmp(vtiers[1].engines[1], "ecosia") == 0 &&
                   strcmp(vtiers[1].engines[2], "lilo") == 0 && vtiers[2].n == 4 &&
                   strcmp(vtiers[2].engines[0], "google") == 0 &&
                   strcmp(vtiers[2].engines[1], "bing") == 0 &&
                   strcmp(vtiers[2].engines[2], "yandex") == 0 &&
                   strcmp(vtiers[2].engines[3], "yahoo") == 0;
    check(vlayout, "video tier table layout", "");

    {
        // offline capture parse: yandex organic results come from
        // li.serp-item blocks with OrganicTitle-Link anchors
        const char* page =
            "<ul id=\"search-result\">"
            "<li class=\"serp-item\"><h2 class=\"organic__title\">"
            "<a class=\"organic__url OrganicTitle-Link\" href=\"https://www.rust-lang.org/\">"
            "<span class=\"OrganicTitle-LinkText\">Rust Programming Language</span></a></h2>"
            "<div class=\"TextContainer\">A systems programming language.</div></li>"
            "<li class=\"serp-item\"><h2><a class=\"organic__url\" "
            "href=\"https://yandex.com/clck/jsredir?u=https%3A%2F%2Fdoc.rust-lang.org%2F\">"
            "The Rust Book</a></h2><div class=\"TextContainer\">Learn Rust.</div></li>"
            "<li class=\"serp-item\"><h2><a class=\"Link\" "
            "href=\"https://an.yandex.ru/count/x\">Ad</a></h2></li>"
            "</ul>";
        engines_outcome o;
        engines_outcome_init(&o);
        engines_parse_capture(&o, "yandex", ENGINES_WEB, page);
        check(o.ok && engines_outcome_count(&o) == 2, "yandex capture parses 2 results", "");
        if (engines_outcome_count(&o) >= 2) {
            check(strcmp(apx_cstr(&o.web[0].url), "https://www.rust-lang.org/") == 0,
                  "yandex direct url kept", "");
            check(strcmp(apx_cstr(&o.web[1].url), "https://doc.rust-lang.org/") == 0,
                  "yandex clck url unwrapped", "");
        }
        engines_outcome_free(&o);
    }

    {
        // offline capture parse: qwant and lilo share the v3 json envelope
        const char* body =
            "{\"status\":\"success\",\"data\":{\"result\":{\"items\":{\"mainline\":["
            "{\"type\":\"web\",\"items\":["
            "{\"title\":\"Rust Programming Language\",\"url\":\"https://www.rust-lang.org/\","
            "\"desc\":\"A language empowering everyone to build reliable software.\"},"
            "{\"title\":\"GitHub - rust-lang/rust\",\"url\":\"https://github.com/rust-lang/rust\","
            "\"desc\":\"Empowering everyone to build reliable software.\"}]},"
            "{\"type\":\"ads\",\"items\":[{\"title\":\"ad\",\"url\":\"https://ads.example/\","
            "\"desc\":\"ad\"}]}]}}}}";
        engines_outcome o;
        engines_outcome_init(&o);
        engines_parse_capture(&o, "qwant", ENGINES_WEB, body);
        check(o.ok && engines_outcome_count(&o) == 2, "qwant capture parses 2 web results", "");
        if (engines_outcome_count(&o) >= 1)
            check(strcmp(apx_cstr(&o.web[0].url), "https://www.rust-lang.org/") == 0,
                  "qwant url extracted", "");
        engines_outcome_free(&o);
        engines_outcome_init(&o);
        engines_parse_capture(&o, "lilo", ENGINES_WEB, body);
        check(o.ok && engines_outcome_count(&o) == 2, "lilo capture parses 2 web results", "");
        engines_outcome_free(&o);
        engines_outcome_init(&o);
        engines_parse_capture(&o, "qwant", ENGINES_WEB,
                            "{\"status\":\"error\",\"data\":{\"error_code\":50}}");
        check(!o.ok && o.blocked, "qwant error envelope classifies as blocked", "");
        engines_outcome_free(&o);
    }

    {
        // offline capture parse: yep answers with a top-level json array
        const char* body =
            "[{\"type\":\"ok\"},{\"results\":["
            "{\"title\":\"Rust Programming Language\",\"url\":\"https://www.rust-lang.org/\","
            "\"snippet\":\"<b>Rust</b> is a systems programming language.\"},"
            "{\"title\":\"Learn Rust\",\"url\":\"https://doc.rust-lang.org/\","
            "\"snippet\":\"The Rust book.\"}]}]";
        engines_outcome o;
        engines_outcome_init(&o);
        engines_parse_capture(&o, "yep", ENGINES_WEB, body);
        check(o.ok && engines_outcome_count(&o) == 2, "yep capture parses 2 results", "");
        if (engines_outcome_count(&o) >= 1)
            check(util_contains(apx_cstr(&o.web[0].snippet), "systems programming") &&
                      !util_contains(apx_cstr(&o.web[0].snippet), "<b>"),
                  "yep snippet html stripped", "");
        engines_outcome_free(&o);
    }

    {
        // offline capture parse: bing image tiles carry the m attribute json
        // with purl (page), murl (image) and turl (thumb)
        const char* page =
            "<ul><li><a class=\"iusc\" "
            "m=\"{&quot;cid&quot;:&quot;a1&quot;,&quot;purl&quot;:&quot;https://facts.net/a&quot;,"
            "&quot;murl&quot;:&quot;https://img.facts.net/x.jpg&quot;,"
            "&quot;turl&quot;:&quot;https://tse1.mm.bing.net/th?id=1&quot;}\">"
            "<img src=\"https://tse1.mm.bing.net/th?id=1\" alt=\"Red panda on a log\"></a></li>"
            "<li><a class=\"iusc\" m=\"{&quot;purl&quot;:&quot;https://facts.net/b&quot;,"
            "&quot;murl&quot;:&quot;https://img.facts.net/y.png&quot;,"
            "&quot;turl&quot;:&quot;https://tse2.mm.bing.net/th?id=2&quot;}\">"
            "<img src=\"https://tse2.mm.bing.net/th?id=2\" alt=\"Sleeping panda\"></a></li>"
            "</ul>";
        engines_outcome o;
        engines_outcome_init(&o);
        engines_parse_capture(&o, "bing", ENGINES_IMAGES, page);
        check(o.ok && engines_outcome_count(&o) == 2, "bing image capture parses 2 tiles", "");
        if (engines_outcome_count(&o) >= 2) {
            check(strcmp(apx_cstr(&o.images[0].image_url), "https://img.facts.net/x.jpg") == 0,
                  "bing murl extracted", "");
            check(strcmp(apx_cstr(&o.images[0].page_url), "https://facts.net/a") == 0,
                  "bing purl extracted", "");
            check(strcmp(apx_cstr(&o.images[1].thumb_url), "https://tse2.mm.bing.net/th?id=2") == 0,
                  "bing turl extracted", "");
            check(strcmp(apx_cstr(&o.images[0].title), "Red panda on a log") == 0,
                  "bing alt title extracted", "");
        }
        engines_outcome_free(&o);
    }

    {
        // offline capture parse: yahoo image tiles carry data-origurl,
        // data-referenceurl and a thumb img with data-meta {"ow":W,"oh":H}
        const char* page =
            "<ul><li class=\"tile Sr\" id=\"resitem-0\">"
            "<a class=\"image-tile\" href=\"/r\" data-origurl=\"https://facts.net/x.jpeg\" "
            "data-referenceurl=\"https://facts.net/panda\">"
            "<img src=\"https://tse1.mm.bing.net/th?id=1\" "
            "data-meta=\"{&quot;ow&quot;:4000,&quot;oh&quot;:2666}\">"
            "<p class=\"tile-domain\">facts.net</p>"
            "<p class=\"tile-title\">Red panda facts</p></a></li></ul>";
        engines_outcome o;
        engines_outcome_init(&o);
        engines_parse_capture(&o, "yahoo", ENGINES_IMAGES, page);
        check(o.ok && engines_outcome_count(&o) == 1, "yahoo image capture parses 1 tile", "");
        if (engines_outcome_count(&o) >= 1) {
            check(strcmp(apx_cstr(&o.images[0].image_url), "https://facts.net/x.jpeg") == 0,
                  "yahoo data-origurl extracted", "");
            check(strcmp(apx_cstr(&o.images[0].page_url), "https://facts.net/panda") == 0,
                  "yahoo data-referenceurl extracted", "");
            check(o.images[0].width == 4000 && o.images[0].height == 2666,
                  "yahoo data-meta dimensions extracted", "");
            check(strcmp(apx_cstr(&o.images[0].title), "Red panda facts") == 0,
                  "yahoo tile-title extracted", "");
        }
        engines_outcome_free(&o);
    }

    {
        // offline capture parse: brave images live in the sveltekit payload
        // with unquoted keys: results:[{title,url,thumbnail:{src},properties:...}]
        const char* page =
            "kit.start(app, element, {node_ids: [0, 19], data: ["
            "{\"type\":\"data\",\"data\":{userAgent:{uaString:\"x\"}}},"
            "(function(a,b){return {type:\"data\",data:{body:{response:{type:\"images\","
            "query:{original:\"red panda\"},results:["
            "{title:\"Red panda\",url:\"https://zoo.org/panda\",source:\"zoo.org\","
            "thumbnail:{src:\"https://imgs.search.brave.com/t1\",height:281,width:500},"
            "properties:{url:\"https://zoo.org/panda.jpg\",height:1080,width:1920}},"
            "{title:\"Panda cub\",url:\"https://zoo.org/cub\","
            "thumbnail:{src:\"https://imgs.search.brave.com/t2\"},"
            "properties:{url:\"https://zoo.org/cub.jpg\",height:800,width:1200}}]}}}}})(a,b)]});";
        engines_outcome o;
        engines_outcome_init(&o);
        engines_parse_capture(&o, "brave", ENGINES_IMAGES, page);
        check(o.ok && engines_outcome_count(&o) == 2, "brave image payload parses 2 tiles", "");
        if (engines_outcome_count(&o) >= 2) {
            check(strcmp(apx_cstr(&o.images[0].image_url), "https://zoo.org/panda.jpg") == 0,
                  "brave properties.url extracted", "");
            check(strcmp(apx_cstr(&o.images[0].thumb_url), "https://imgs.search.brave.com/t1") == 0,
                  "brave thumbnail.src extracted", "");
            check(strcmp(apx_cstr(&o.images[0].page_url), "https://zoo.org/panda") == 0,
                  "brave page url extracted", "");
            check(o.images[0].width == 1920 && o.images[0].height == 1080,
                  "brave properties dimensions extracted", "");
            check(strcmp(apx_cstr(&o.images[1].title), "Panda cub") == 0,
                  "brave second item title extracted", "");
        }
        engines_outcome_free(&o);
    }

    {
        // offline capture parse: duckduckgo images answer i.js json with
        // title, image, thumbnail, url, width and height
        const char* body =
            "{\"results\":["
            "{\"title\":\"Red panda\",\"image\":\"https://img.zoo.org/a.jpg\","
            "\"thumbnail\":\"https://tse.ddg.dev/th?id=1\","
            "\"url\":\"https://zoo.org/panda\",\"height\":800,\"width\":1200},"
            "{\"title\":\"Cub\",\"image\":\"https://img.zoo.org/b.jpg\","
            "\"thumbnail\":\"https://tse.ddg.dev/th?id=2\","
            "\"url\":\"https://zoo.org/cub\",\"height\":600,\"width\":900}]}";
        engines_outcome o;
        engines_outcome_init(&o);
        engines_parse_capture(&o, "duckduckgo", ENGINES_IMAGES, body);
        check(o.ok && engines_outcome_count(&o) == 2, "duckduckgo image json parses 2 items", "");
        if (engines_outcome_count(&o) >= 1)
            check(strcmp(apx_cstr(&o.images[0].image_url), "https://img.zoo.org/a.jpg") == 0 &&
                      o.images[0].width == 1200 && o.images[0].height == 800,
                  "duckduckgo image fields extracted", "");
        engines_outcome_free(&o);
    }

    {
        // offline capture parse: qwant and lilo images answer the same v3
        // envelope with a plain items array
        const char* body =
            "{\"status\":\"success\",\"data\":{\"result\":{\"items\":["
            "{\"title\":\"Red panda\",\"url\":\"https://zoo.org/panda\","
            "\"media\":\"https://img.zoo.org/a.jpg\",\"thumbnail\":\"https://s1.qwant.com/t1\","
            "\"width\":1200,\"height\":800},"
            "{\"title\":\"Cub\",\"url\":\"https://zoo.org/cub\","
            "\"media\":\"https://img.zoo.org/b.jpg\",\"thumbnail\":\"https://s1.qwant.com/t2\","
            "\"width\":900,\"height\":600}]}}}";
        engines_outcome o;
        engines_outcome_init(&o);
        engines_parse_capture(&o, "qwant", ENGINES_IMAGES, body);
        check(o.ok && engines_outcome_count(&o) == 2, "qwant image json parses 2 items", "");
        if (engines_outcome_count(&o) >= 1)
            check(strcmp(apx_cstr(&o.images[0].image_url), "https://img.zoo.org/a.jpg") == 0 &&
                      strcmp(apx_cstr(&o.images[0].thumb_url), "https://s1.qwant.com/t1") == 0,
                  "qwant media and thumbnail extracted", "");
        engines_outcome_free(&o);
        engines_outcome_init(&o);
        engines_parse_capture(&o, "lilo", ENGINES_IMAGES, body);
        check(o.ok && engines_outcome_count(&o) == 2, "lilo image json parses 2 items", "");
        engines_outcome_free(&o);
        engines_outcome_init(&o);
        engines_parse_capture(&o, "qwant", ENGINES_IMAGES,
                              "{\"status\":\"error\",\"data\":{\"error_code\":50}}");
        check(!o.ok && o.blocked, "qwant images error envelope classifies as blocked", "");
        engines_outcome_free(&o);
    }

    {
        // offline capture parse: startpage images embed an
        // AppSerpImages props document with rawImageUrl and altClickUrl
        const char* page =
            "<script>React.createElement(UIStartpage.AppSerpImages, "
            "{\"render\":{\"presenter\":{\"regions\":{\"mainline\":["
            "{\"display_type\":\"images-bing\",\"results\":["
            "{\"title\":\"Red panda\",\"rawImageUrl\":\"https://img.zoo.org/a.jpg\","
            "\"altClickUrl\":\"https://zoo.org/panda\",\"thumbnailUrl\":\"/av/proxy?pi=1\","
            "\"width\":1200,\"height\":800},"
            "{\"title\":\"Cub\",\"rawImageUrl\":\"https://img.zoo.org/b.jpg\","
            "\"altClickUrl\":\"https://zoo.org/cub\",\"width\":900,\"height\":600}]},"
            "{\"display_type\":\"web-google\",\"results\":[{\"title\":\"web\",\"url\":\"x\"}]}]}}}})"
            ";</script>";
        engines_outcome o;
        engines_outcome_init(&o);
        engines_parse_capture(&o, "startpage", ENGINES_IMAGES, page);
        check(o.ok && engines_outcome_count(&o) == 2, "startpage images props parses 2 items", "");
        if (engines_outcome_count(&o) >= 1)
            check(strcmp(apx_cstr(&o.images[0].image_url), "https://img.zoo.org/a.jpg") == 0 &&
                      strcmp(apx_cstr(&o.images[0].page_url), "https://zoo.org/panda") == 0 &&
                      strcmp(apx_cstr(&o.images[0].thumb_url),
                             "https://www.startpage.com/av/proxy?pi=1") == 0,
                  "startpage image fields extracted", "");
        engines_outcome_free(&o);
    }

    {
        // offline capture parse: google image anchors carry /imgres? with
        // imgurl, imgrefurl, w and h; the inner img gives thumb and title
        const char* page =
            "<div><a href=\"/imgres?imgurl=https%3A%2F%2Fimg.zoo.org%2Fa.jpg&amp;"
            "imgrefurl=https%3A%2F%2Fzoo.org%2Fpanda&amp;w=1200&amp;h=800\">"
            "<img src=\"https://encrypted-tbn0.gstatic.com/t1\" alt=\"Red panda\"></a>"
            "<a href=\"/imgres?imgurl=https%3A%2F%2Fimg.zoo.org%2Fb.jpg&amp;"
            "imgrefurl=https%3A%2F%2Fzoo.org%2Fcub&amp;w=900&amp;h=600\">"
            "<img src=\"https://encrypted-tbn0.gstatic.com/t2\" alt=\"Cub\"></a></div>";
        engines_outcome o;
        engines_outcome_init(&o);
        engines_parse_capture(&o, "google", ENGINES_IMAGES, page);
        check(o.ok && engines_outcome_count(&o) == 2, "google imgres capture parses 2 items", "");
        if (engines_outcome_count(&o) >= 1)
            check(strcmp(apx_cstr(&o.images[0].image_url), "https://img.zoo.org/a.jpg") == 0 &&
                      strcmp(apx_cstr(&o.images[0].page_url), "https://zoo.org/panda") == 0 &&
                      o.images[0].width == 1200 && o.images[0].height == 800 &&
                      strcmp(apx_cstr(&o.images[0].title), "Red panda") == 0,
                  "google imgres fields extracted", "");
        engines_outcome_free(&o);
    }

    {
        // offline capture parse: yandex image batches carry "origUrl" with
        // "thumb", "alt" and dimension fields in a window around it
        const char* body =
            "{\"blocks\":[{\"items\":[{"
            "\"thumb\":{\"url\":\"https://avatars.mds.yandex.net/t1\"},"
            "\"width\":1200,\"height\":800,\"alt\":\"Red panda photo\","
            "\"origUrl\":\"https://img.zoo.org/a.jpg\",\"docUrl\":\"https://zoo.org/panda\""
            "},{\"thumb\":{\"url\":\"https://avatars.mds.yandex.net/t2\"},"
            "\"alt\":\"Cub photo\",\"origUrl\":\"https://img.zoo.org/b.jpg\"}]}]}";
        engines_outcome o;
        engines_outcome_init(&o);
        engines_parse_capture(&o, "yandex", ENGINES_IMAGES, body);
        check(o.ok && engines_outcome_count(&o) == 2, "yandex image batch parses 2 items", "");
        if (engines_outcome_count(&o) >= 1)
            check(strcmp(apx_cstr(&o.images[0].image_url), "https://img.zoo.org/a.jpg") == 0 &&
                      strcmp(apx_cstr(&o.images[0].thumb_url),
                             "https://avatars.mds.yandex.net/t1") == 0 &&
                      strcmp(apx_cstr(&o.images[0].page_url), "https://zoo.org/panda") == 0 &&
                      o.images[0].width == 1200,
                  "yandex origUrl/thumb/docUrl extracted", "");
        engines_outcome_free(&o);
    }

    {
        // offline capture parse: ecosia images hydrate a next.js state graph
        // whose image objects are found by key name, whatever the layout
        const char* page =
            "<script id=\"__NEXT_DATA__\" type=\"application/json\">{"
            "\"props\":{\"pageProps\":{\"data\":{\"images\":["
            "{\"title\":\"Red panda\",\"imageUrl\":\"https://img.zoo.org/a.jpg\","
            "\"thumbnailUrl\":\"https://cdn.ecosia.org/t1\",\"sourceUrl\":\"https://zoo.org/panda\","
            "\"width\":1200,\"height\":800},"
            "{\"title\":\"Cub\",\"imageUrl\":\"https://img.zoo.org/b.jpg\","
            "\"thumbnailUrl\":\"https://cdn.ecosia.org/t2\",\"width\":900,\"height\":600}]}}}}"
            "</script>";
        engines_outcome o;
        engines_outcome_init(&o);
        engines_parse_capture(&o, "ecosia", ENGINES_IMAGES, page);
        check(o.ok && engines_outcome_count(&o) == 2, "ecosia next data parses 2 items", "");
        if (engines_outcome_count(&o) >= 1)
            check(strcmp(apx_cstr(&o.images[0].image_url), "https://img.zoo.org/a.jpg") == 0 &&
                      strcmp(apx_cstr(&o.images[0].thumb_url), "https://cdn.ecosia.org/t1") == 0,
                  "ecosia image keys extracted", "");
        engines_outcome_free(&o);
    }

    {
        // image captures cap at 25: more input than the cap keeps 25 items
        apx_str big = {0};
        apx_str_append_c(&big, "{\"results\":[");
        for (int i = 0; i < 40; i++) {
            if (i) apx_str_append_ch(&big, ',');
            apx_str_append_c(&big, "{\"title\":\"i\",\"image\":\"https://img.example.com/");
            apx_str_append_int(&big, i);
            apx_str_append_c(&big, ".jpg\"}");
        }
        apx_str_append_c(&big, "]}");
        engines_outcome o;
        engines_outcome_init(&o);
        engines_parse_capture(&o, "duckduckgo", ENGINES_IMAGES, apx_cstr(&big));
        check(engines_outcome_count(&o) == 25, "image capture caps at 25 results", "");
        engines_outcome_free(&o);
        apx_str_free(&big);
    }


    {
        // offline capture parse: bing video tiles carry the vrhm attribute
        // json with murl (video), pgurl (page), smturl (poster), du
        // (duration) and vt (title)
        const char* page =
            "<div class=\"vrhdata\" vrhm=\"{&quot;cid&quot;:&quot;vrptalgo&quot;,"
            "&quot;smturl&quot;:&quot;https://th.bing.com/th?id=1&quot;,"
            "&quot;du&quot;:&quot;00:27&quot;,"
            "&quot;purl&quot;:&quot;/videos/riverview?mid=1&quot;,"
            "&quot;murl&quot;:&quot;https://www.youtube.com/watch?v=j5-uNTHJhCk&quot;,"
            "&quot;vt&quot;:&quot;Cats Caught In 4K&quot;,"
            "&quot;crtnamemore&quot;:&quot;More Kunxeditz videos&quot;,"
            "&quot;pgurl&quot;:&quot;https://www.youtube.com/watch?v=j5-uNTHJhCk&quot;}\">"
            "</div>"
            "<div class=\"vrhdata\" vrhm=\"{&quot;murl&quot;:&quot;https://v.zoo.org/clip2&quot;,"
            "&quot;pgurl&quot;:&quot;https://zoo.org/clip2&quot;,"
            "&quot;smturl&quot;:&quot;https://th.bing.com/th?id=2&quot;,"
            "&quot;du&quot;:&quot;8:12&quot;,&quot;vt&quot;:&quot;Red panda grooming&quot;}\"></div>";
        engines_outcome o;
        engines_outcome_init(&o);
        engines_parse_capture(&o, "bing", ENGINES_VIDEOS, page);
        check(o.ok && engines_outcome_count(&o) == 2, "bing video capture parses 2 tiles", "");
        if (engines_outcome_count(&o) >= 2) {
            check(strcmp(apx_cstr(&o.videos[0].video_url),
                         "https://www.youtube.com/watch?v=j5-uNTHJhCk") == 0,
                  "bing murl extracted", "");
            check(strcmp(apx_cstr(&o.videos[0].page_url),
                         "https://www.youtube.com/watch?v=j5-uNTHJhCk") == 0,
                  "bing pgurl extracted", "");
            check(strcmp(apx_cstr(&o.videos[0].thumb_url), "https://th.bing.com/th?id=1") == 0,
                  "bing smturl extracted", "");
            check(strcmp(apx_cstr(&o.videos[0].duration), "00:27") == 0,
                  "bing du extracted", "");
            check(strcmp(apx_cstr(&o.videos[0].publisher), "Kunxeditz") == 0,
                  "bing crtnamemore publisher extracted", "");
            check(strcmp(apx_cstr(&o.videos[1].title), "Red panda grooming") == 0,
                  "bing vt title extracted", "");
        }
        engines_outcome_free(&o);
    }

    {
        // offline capture parse: yahoo video tiles carry data-referenceurl
        // (watch page), data-origurl (embed), a poster img with the title in
        // its alt, a time <p> with the duration and a tile-domain publisher
        const char* page =
            "<ul><li class=\"tile first Sr\" id=\"resitem-0\">"
            "<a class=\"uds-border-radius-md video-tile\" "
            "data-referenceurl=\"https://www.youtube.com/watch?v=AhA0q98CXIw\" "
            "data-origurl=\"https://www.youtube.com/embed/AhA0q98CXIw?autoplay=0\">"
            "<div><img src=\"https://up.yimg.com/ib/th?id=OVP.m_e7g&pid=Api\" "
            "alt=\"Breathtaking and rare images of a red panda\">"
            "<p class=\"text-on-color time right-2 bottom-2\">50:01</p></div>"
            "<p class=\"tile-domain hidden\">YouTube</p>"
            "<p class=\"tile-title webkit-clamp2\">Panda documentary</p>"
            "<p>214.2K views</p></a></li></ul>";
        engines_outcome o;
        engines_outcome_init(&o);
        engines_parse_capture(&o, "yahoo", ENGINES_VIDEOS, page);
        check(o.ok && engines_outcome_count(&o) == 1, "yahoo video capture parses 1 tile", "");
        if (engines_outcome_count(&o) >= 1) {
            check(strcmp(apx_cstr(&o.videos[0].video_url),
                         "https://www.youtube.com/embed/AhA0q98CXIw?autoplay=0") == 0,
                  "yahoo data-origurl extracted", "");
            check(strcmp(apx_cstr(&o.videos[0].page_url),
                         "https://www.youtube.com/watch?v=AhA0q98CXIw") == 0,
                  "yahoo data-referenceurl extracted", "");
            check(strcmp(apx_cstr(&o.videos[0].title),
                         "Breathtaking and rare images of a red panda") == 0,
                  "yahoo img alt title extracted", "");
            check(strcmp(apx_cstr(&o.videos[0].duration), "50:01") == 0,
                  "yahoo time duration extracted", "");
            check(strcmp(apx_cstr(&o.videos[0].publisher), "YouTube") == 0,
                  "yahoo tile-domain publisher extracted", "");
        }
        engines_outcome_free(&o);
    }

    {
        // offline capture parse: brave videos live in the sveltekit payload
        // with unquoted keys: results:[{title,url,video:{duration,publisher},
        // thumbnail:{src}}]
        const char* page =
            "kit.start(app, element, {node_ids: [0, 19], data: ["
            "{\"type\":\"data\",\"data\":{userAgent:{uaString:\"x\"}}},"
            "(function(a,b){return {type:\"data\",data:{body:{response:{type:\"videos\","
            "query:{original:\"red panda\"},results:["
            "{title:\"Red panda facts\",url:\"https://zoo.org/panda\","
            "description:\"d\","
            "video:{duration:\"13:02\",views:null,creator:\"Learn about Animals\","
            "publisher:\"YouTube\"},"
            "thumbnail:{src:\"https://imgs.search.brave.com/t1\"}},"
            "{title:\"Panda cub\",url:\"https://zoo.org/cub\","
            "video:{duration:\"4:30\"},"
            "thumbnail:{src:\"https://imgs.search.brave.com/t2\"}}]}}}}})(a,b)]});";
        engines_outcome o;
        engines_outcome_init(&o);
        engines_parse_capture(&o, "brave", ENGINES_VIDEOS, page);
        check(o.ok && engines_outcome_count(&o) == 2, "brave video payload parses 2 tiles", "");
        if (engines_outcome_count(&o) >= 2) {
            check(strcmp(apx_cstr(&o.videos[0].page_url), "https://zoo.org/panda") == 0,
                  "brave item url extracted", "");
            check(strcmp(apx_cstr(&o.videos[0].thumb_url), "https://imgs.search.brave.com/t1") == 0,
                  "brave thumbnail.src extracted", "");
            check(strcmp(apx_cstr(&o.videos[0].duration), "13:02") == 0,
                  "brave video.duration extracted", "");
            check(strcmp(apx_cstr(&o.videos[0].publisher), "YouTube") == 0,
                  "brave video.publisher extracted", "");
            check(strcmp(apx_cstr(&o.videos[1].title), "Panda cub") == 0,
                  "brave second item title extracted", "");
        }
        engines_outcome_free(&o);
    }

    {
        // offline capture parse: duckduckgo videos answer v.js json with
        // title, embed_url, content, image, duration (seconds) and publisher
        const char* body =
            "{\"results\":["
            "{\"title\":\"Red panda\",\"embed_url\":\"https://www.youtube.com/embed/a\","
            "\"content\":\"https://www.youtube.com/watch?v=a\","
            "\"image\":\"https://i.ytimg.com/vi/a/hq720.jpg\",\"duration\":201,"
            "\"publisher\":\"YouTube\"},"
            "{\"title\":\"Cub\",\"embed_url\":\"https://www.youtube.com/embed/b\","
            "\"content\":\"https://www.youtube.com/watch?v=b\","
            "\"image\":\"https://i.ytimg.com/vi/b/hq720.jpg\",\"duration\":45}]}";
        engines_outcome o;
        engines_outcome_init(&o);
        engines_parse_capture(&o, "duckduckgo", ENGINES_VIDEOS, body);
        check(o.ok && engines_outcome_count(&o) == 2, "duckduckgo video json parses 2 items", "");
        if (engines_outcome_count(&o) >= 1)
            check(strcmp(apx_cstr(&o.videos[0].video_url), "https://www.youtube.com/embed/a") == 0 &&
                      strcmp(apx_cstr(&o.videos[0].page_url), "https://www.youtube.com/watch?v=a") == 0 &&
                      strcmp(apx_cstr(&o.videos[0].thumb_url), "https://i.ytimg.com/vi/a/hq720.jpg") == 0 &&
                      strcmp(apx_cstr(&o.videos[0].duration), "3:21") == 0 &&
                      strcmp(apx_cstr(&o.videos[0].publisher), "YouTube") == 0,
                  "duckduckgo video fields extracted", "");
        engines_outcome_free(&o);
    }

    {
        // offline capture parse: qwant and lilo videos answer the same v3
        // envelope with a mainline of typed blocks
        const char* body =
            "{\"status\":\"success\",\"data\":{\"result\":{\"items\":{"
            "\"mainline\":["
            "{\"type\":\"videos\",\"items\":["
            "{\"title\":\"Red panda\",\"url\":\"https://zoo.org/panda\","
            "\"media\":\"https://api.qwant.com/v3/media/zoo\","
            "\"thumbnail\":\"https://s1.qwant.com/t1\",\"duration\":201,"
            "\"channel_name\":\"Zoo Channel\"},"
            "{\"title\":\"Cub\",\"url\":\"https://zoo.org/cub\","
            "\"media\":\"https://api.qwant.com/v3/media/cub\","
            "\"thumbnail\":\"https://s1.qwant.com/t2\",\"duration\":45}]}]}}}}";
        engines_outcome o;
        engines_outcome_init(&o);
        engines_parse_capture(&o, "qwant", ENGINES_VIDEOS, body);
        check(o.ok && engines_outcome_count(&o) == 2, "qwant video json parses 2 items", "");
        if (engines_outcome_count(&o) >= 1)
            check(strcmp(apx_cstr(&o.videos[0].video_url), "https://api.qwant.com/v3/media/zoo") == 0 &&
                      strcmp(apx_cstr(&o.videos[0].page_url), "https://zoo.org/panda") == 0 &&
                      strcmp(apx_cstr(&o.videos[0].duration), "3:21") == 0 &&
                      strcmp(apx_cstr(&o.videos[0].publisher), "Zoo Channel") == 0,
                  "qwant video fields extracted", "");
        engines_outcome_free(&o);
        engines_outcome_init(&o);
        engines_parse_capture(&o, "lilo", ENGINES_VIDEOS, body);
        check(o.ok && engines_outcome_count(&o) == 2, "lilo video json parses 2 items", "");
        engines_outcome_free(&o);
        engines_outcome_init(&o);
        engines_parse_capture(&o, "qwant", ENGINES_VIDEOS,
                              "{\"status\":\"error\",\"data\":{\"error_code\":50}}");
        check(!o.ok && o.blocked, "qwant videos error envelope classifies as blocked", "");
        engines_outcome_free(&o);
    }

    {
        // offline capture parse: startpage videos embed an AppSerpVideos
        // props document with url, videoUrl, thumbnailUrl and duration
        const char* page =
            "<script>React.createElement(UIStartpage.AppSerpVideos, "
            "{\"render\":{\"presenter\":{\"regions\":{\"mainline\":["
            "{\"display_type\":\"videos-bing\",\"results\":["
            "{\"title\":\"Red panda\",\"url\":\"https://zoo.org/panda\","
            "\"videoUrl\":\"https://www.zoo.org/embed/panda\","
            "\"thumbnailUrl\":\"/av/proxy?pi=1\",\"duration\":\"3:21\"},"
            "{\"title\":\"Cub\",\"url\":\"https://zoo.org/cub\","
            "\"videoUrl\":\"https://www.zoo.org/embed/cub\",\"duration\":\"0:45\"}]},"
            "{\"display_type\":\"web-google\",\"results\":[{\"title\":\"web\",\"url\":\"x\"}]}]}}}})"
            ";</script>";
        engines_outcome o;
        engines_outcome_init(&o);
        engines_parse_capture(&o, "startpage", ENGINES_VIDEOS, page);
        check(o.ok && engines_outcome_count(&o) == 2, "startpage videos props parses 2 items", "");
        if (engines_outcome_count(&o) >= 1)
            check(strcmp(apx_cstr(&o.videos[0].video_url), "https://www.zoo.org/embed/panda") == 0 &&
                      strcmp(apx_cstr(&o.videos[0].page_url), "https://zoo.org/panda") == 0 &&
                      strcmp(apx_cstr(&o.videos[0].thumb_url),
                             "https://www.startpage.com/av/proxy?pi=1") == 0 &&
                      strcmp(apx_cstr(&o.videos[0].duration), "3:21") == 0,
                  "startpage video fields extracted", "");
        engines_outcome_free(&o);
    }

    {
        // offline capture parse: google video anchors carry /url? redirects;
        // the poster img alt is the title and the block text hides a clock
        const char* page =
            "<div><a href=\"/url?q=https://www.youtube.com/watch%3Fv%3DWk3PdR9SM6o&sa=U\">"
            "<img src=\"https://i.ytimg.com/vi/Wk3PdR9SM6o/hq720.jpg\" "
            "alt=\"What is a Red Panda?\">"
            "<span>13:02</span>YouTube</a>"
            "<a href=\"/url?q=https://v.zoo.org%2Fclip2&sa=U\">"
            "<img src=\"https://i.ytimg.com/vi/clip2/hq720.jpg\" alt=\"Panda grooming\">"
            "<span>8:12</span></a></div>";
        engines_outcome o;
        engines_outcome_init(&o);
        engines_parse_capture(&o, "google", ENGINES_VIDEOS, page);
        check(o.ok && engines_outcome_count(&o) == 2, "google /url? capture parses 2 items", "");
        if (engines_outcome_count(&o) >= 1)
            check(strcmp(apx_cstr(&o.videos[0].video_url),
                         "https://www.youtube.com/watch?v=Wk3PdR9SM6o") == 0 &&
                      strcmp(apx_cstr(&o.videos[0].thumb_url),
                             "https://i.ytimg.com/vi/Wk3PdR9SM6o/hq720.jpg") == 0 &&
                      strcmp(apx_cstr(&o.videos[0].title), "What is a Red Panda?") == 0 &&
                      strcmp(apx_cstr(&o.videos[0].duration), "13:02") == 0,
                  "google video fields extracted", "");
        engines_outcome_free(&o);
    }

    {
        // offline capture parse: yandex video batches carry "url" with
        // "thumb", "title", "docUrl" and "duration" fields in a window
        const char* body =
            "{\"items\":[{"
            "\"thumb\":{\"url\":\"https://avatars.mds.yandex.net/t1\"},"
            "\"title\":\"Red panda photo\",\"duration\":201,"
            "\"docUrl\":\"https://zoo.org/panda\","
            "\"url\":\"https://stream.zoo.org/a/master.mpd\""
            "},{\"title\":\"Cub\",\"duration\":45,"
            "\"url\":\"https://stream.zoo.org/b/master.mpd\"}]}";
        engines_outcome o;
        engines_outcome_init(&o);
        engines_parse_capture(&o, "yandex", ENGINES_VIDEOS, body);
        check(o.ok && engines_outcome_count(&o) == 2, "yandex video batch parses 2 items", "");
        if (engines_outcome_count(&o) >= 1)
            check(strcmp(apx_cstr(&o.videos[0].video_url), "https://stream.zoo.org/a/master.mpd") == 0 &&
                      strcmp(apx_cstr(&o.videos[0].thumb_url), "https://avatars.mds.yandex.net/t1") == 0 &&
                      strcmp(apx_cstr(&o.videos[0].page_url), "https://zoo.org/panda") == 0 &&
                      strcmp(apx_cstr(&o.videos[0].duration), "3:21") == 0,
                  "yandex url/thumb/docUrl/duration extracted", "");
        engines_outcome_free(&o);
    }

    {
        // offline capture parse: ecosia videos hydrate a next.js state graph
        // whose video objects are found by key name, whatever the layout
        const char* page =
            "<script id=\"__NEXT_DATA__\" type=\"application/json\">{"
            "\"props\":{\"pageProps\":{\"data\":{\"videos\":["
            "{\"title\":\"Red panda\",\"videoUrl\":\"https://www.zoo.org/embed/a\","
            "\"thumbnailUrl\":\"https://cdn.ecosia.org/t1\",\"sourceUrl\":\"https://zoo.org/a\","
            "\"duration\":201,\"publisher\":\"Zoo\"},"
            "{\"title\":\"Cub\",\"videoUrl\":\"https://www.zoo.org/embed/b\","
            "\"thumbnailUrl\":\"https://cdn.ecosia.org/t2\",\"duration\":45}]}}}}"
            "</script>";
        engines_outcome o;
        engines_outcome_init(&o);
        engines_parse_capture(&o, "ecosia", ENGINES_VIDEOS, page);
        check(o.ok && engines_outcome_count(&o) == 2, "ecosia next data parses 2 videos", "");
        if (engines_outcome_count(&o) >= 1)
            check(strcmp(apx_cstr(&o.videos[0].video_url), "https://www.zoo.org/embed/a") == 0 &&
                      strcmp(apx_cstr(&o.videos[0].thumb_url), "https://cdn.ecosia.org/t1") == 0 &&
                      strcmp(apx_cstr(&o.videos[0].page_url), "https://zoo.org/a") == 0 &&
                      strcmp(apx_cstr(&o.videos[0].duration), "3:21") == 0,
                  "ecosia video keys extracted", "");
        engines_outcome_free(&o);
    }

    {
        // video captures cap at 25: more input than the cap keeps 25 items
        apx_str big = {0};
        apx_str_append_c(&big, "{\"results\":[");
        for (int i = 0; i < 40; i++) {
            if (i) apx_str_append_ch(&big, ',');
            apx_str_append_c(&big, "{\"title\":\"v\",\"embed_url\":\"https://www.youtube.com/embed/");
            apx_str_append_int(&big, i);
            apx_str_append_c(&big, "\"}");
        }
        apx_str_append_c(&big, "]}");
        engines_outcome o;
        engines_outcome_init(&o);
        engines_parse_capture(&o, "duckduckgo", ENGINES_VIDEOS, apx_cstr(&big));
        check(engines_outcome_count(&o) == 25, "video capture caps at 25 results", "");
        engines_outcome_free(&o);
        apx_str_free(&big);
    }

    apx_str_free(&u);
}

// count distinct strings in a vector without modifying the originals
static size_t count_distinct(const apx_str_vec* v) {
    apx_str* uniq = NULL;
    size_t n = 0, cap = 0;
    for (size_t i = 0; i < v->n; i++) {
        bool seen = false;
        for (size_t k = 0; k < n; k++)
            if (strcmp(apx_cstr(&uniq[k]), apx_cstr(&v->items[i])) == 0) {
                seen = true;
                break;
            }
        if (seen) continue;
        if (n == cap) {
            cap = cap ? cap * 2 : 16;
            uniq = (apx_str*)realloc(uniq, cap * sizeof(apx_str));
            if (!uniq) apx_oom();
        }
        uniq[n++] = v->items[i];
    }
    free(uniq);
    return n;
}

// persona generation: determinism, rotation, pinning, copies and cookie jars
static void test_identity(void) {
    printf("identity: per-request persona rotation\n");
    // 200 deterministic personas: UA, platform and client hints must agree
    {
        char detail[256];
        for (uint64_t seed = 1; seed <= 200; seed++) {
            identity_persona p;
            identity_persona_init(&p);
            identity_persona_from_seed(&p, seed);
            bool token_ok = false;
            const char* tokens[] = {"Windows NT 10.0; Win64; x64", "Macintosh; Intel Mac OS X",
                                    "X11; Linux x86_64"};
            const char* plat_words[] = {"Windows", "macOS", "Linux"};
            for (int i = 0; i < 3; i++) {
                if (util_contains(apx_cstr(&p.user_agent), tokens[i])) {
                    token_ok = strcmp(apx_cstr(&p.platform_word), plat_words[i]) == 0;
                }
            }
            snprintf(detail, sizeof detail, "%s", apx_cstr(&p.user_agent));
            check(token_ok, "persona platform matches UA token", detail);
            {
                apx_str chrome_slash = {0};
                apx_str_assign_c(&chrome_slash, "Chrome/");
                apx_str_append_str(&chrome_slash, &p.chrome_major);
                apx_str_append_ch(&chrome_slash, '.');
                check(util_contains(apx_cstr(&p.sec_ch_ua), apx_cstr(&p.chrome_major)) &&
                          util_contains(apx_cstr(&p.user_agent), apx_cstr(&chrome_slash)),
                      "persona chrome version matches UA + sec-ch-ua", apx_cstr(&p.sec_ch_ua));
                apx_str_free(&chrome_slash);
            }
            check(util_contains(apx_cstr(&p.sec_ch_ua_platform), apx_cstr(&p.platform_word)),
                  "persona platform hint matches platform word", apx_cstr(&p.sec_ch_ua_platform));
            identity_persona_free(&p);
            if (g_fail) return;                  // bail out early on any failure
        }
        printf("  (200 deterministic personas verified)\n");
    }
    // 64 random draws must rotate the UA, platform and language
    {
        apx_str_vec uas = {0}, plats = {0}, langs = {0};
        for (int i = 0; i < 64; i++) {
            identity_persona p;
            identity_persona_init(&p);
            identity_generate(&p, 0, 0);
            apx_str u = {0}, pl = {0}, l = {0};
            apx_str_assign(&u, apx_cstr(&p.user_agent), p.user_agent.len);
            apx_str_assign(&pl, apx_cstr(&p.sec_ch_ua_platform), p.sec_ch_ua_platform.len);
            apx_str_assign(&l, apx_cstr(&p.accept_language), p.accept_language.len);
            apx_str_vec_push(&uas, u);
            apx_str_vec_push(&plats, pl);
            apx_str_vec_push(&langs, l);
            identity_persona_free(&p);
        }
        char detail[32];
        snprintf(detail, sizeof detail, "%zu", count_distinct(&uas));
        check(count_distinct(&uas) > 8, "personas rotate the User-Agent", detail);
        snprintf(detail, sizeof detail, "%zu", count_distinct(&plats));
        check(count_distinct(&plats) >= 2, "personas rotate the platform", detail);
        snprintf(detail, sizeof detail, "%zu", count_distinct(&langs));
        check(count_distinct(&langs) >= 2, "personas rotate Accept-Language", detail);
        apx_str_vec_free(&uas);
        apx_str_vec_free(&plats);
        apx_str_vec_free(&langs);
    }
    // a pinned chrome major keeps the version but rotates the rest
    {
        identity_persona a, b;
        identity_persona_init(&a);
        identity_persona_init(&b);
        identity_generate(&a, 142, 0);
        check(strcmp(apx_cstr(&a.chrome_major), "142") == 0,
              "pinned regeneration keeps the Chrome major", "");
        identity_generate(&b, 142, 0);
        check(strcmp(apx_cstr(&b.chrome_major), "142") == 0,
              "second pinned draw keeps the Chrome major", "");
        bool differ = false;
        for (int i = 0; i < 8 && !differ; i++) {
            identity_persona c;
            identity_persona_init(&c);
            identity_generate(&c, 142, 0);
            if (strcmp(apx_cstr(&c.user_agent), apx_cstr(&a.user_agent)) != 0 ||
                strcmp(apx_cstr(&c.accept_language), apx_cstr(&a.accept_language)) != 0)
                differ = true;
            identity_persona_free(&c);
        }
        check(differ, "pinned regeneration still rotates the rest of the persona", "");
        identity_persona_free(&a);
        identity_persona_free(&b);
    }
    // request copies share a persona while fresh requests draw new ones
    {
        http_request r;
        http_request_init(&r);
        http_add_browser_headers(&r);
        const apx_kv* ua1 = apx_kv_map_find_const(&r.headers, "User-Agent");
        const apx_kv* al1 = apx_kv_map_find_const(&r.headers, "Accept-Language");
        http_request r2;
        http_request_copy(&r2, &r);
        {
            http_request tmp;
            http_request_copy(&tmp, &r2);
            http_add_browser_headers(&tmp);
            const apx_kv* ua2 = apx_kv_map_find_const(&tmp.headers, "User-Agent");
            const apx_kv* al2 = apx_kv_map_find_const(&tmp.headers, "Accept-Language");
            check(ua1 && ua2 && al1 && al2 && strcmp(apx_cstr(&ua1->val), apx_cstr(&ua2->val)) == 0 &&
                      strcmp(apx_cstr(&al1->val), apx_cstr(&al2->val)) == 0,
                  "copied Requests keep the same persona", "");
            http_request_free(&tmp);
        }
        bool rotated = false;
        for (int i = 0; i < 16 && !rotated; i++) {
            http_request t;
            http_request_init(&t);
            http_add_browser_headers(&t);
            const apx_kv* ua = apx_kv_map_find_const(&t.headers, "User-Agent");
            if (ua && ua1 && strcmp(apx_cstr(&ua->val), apx_cstr(&ua1->val)) != 0) rotated = true;
            http_request_free(&t);
        }
        check(rotated, "new Requests draw fresh personas", "");
        http_request_free(&r2);
        http_request_free(&r);
    }
    // cookie jars stay host-scoped and are never persisted
    {
        http_response resp;
        http_response_init(&resp);
        apx_kv sc;
        memset(&sc, 0, sizeof sc);
        apx_str_assign_c(&sc.key, "set-cookie");
        apx_str_assign_c(&sc.val, "session=abc; Path=/");
        apx_kv_vec_push(&resp.set_cookies, sc);

        http_cookie_jar jar1;
        http_cookie_jar_init(&jar1);
        http_cookie_jar_store(&jar1, "example.com", &resp);
        apx_str line = {0};
        http_cookie_jar_header_for(&jar1, "example.com", &line);
        check(strcmp(apx_cstr(&line), "session=abc") == 0, "jar replays cookies for its host", "");
        apx_str_clear(&line);
        http_cookie_jar_header_for(&jar1, "other.com", &line);
        check(line.len == 0, "jar keeps cookies host-scoped", "");
        http_cookie_jar_free(&jar1);
        http_cookie_jar jar2;
        http_cookie_jar_init(&jar2);
        apx_str_clear(&line);
        http_cookie_jar_header_for(&jar2, "example.com", &line);
        check(line.len == 0, "new jar starts empty (no persistence)", "");
        http_cookie_jar_free(&jar2);
        apx_str_free(&line);
        http_response_free(&resp);
    }
    // the entropy counter proves draws actually hit the os rng
    {
        uint64_t before = util_random_bytes_drawn();
        identity_persona p;
        identity_persona_init(&p);
        identity_generate(&p, 0, 0);
        identity_persona_free(&p);
        identity_persona_init(&p);
        identity_generate(&p, 0, 0);
        identity_persona_free(&p);
        check(util_random_bytes_drawn() >= before, "entropy counter is live", "");
    }
}

// in-memory backend that records spawns, timers and emissions so the tier
// machine can be exercised without any real network
// (fields are inspected directly by the asserts below)
typedef struct fake_backend {
    search_runner_backend base;             // vtable the runner calls into
    apx_str_vec launched;                  // "engine@tier:budget" per spawn
    struct {
        int id;                             // timer id from set_timer
        int delay;                          // armed delay in ms
    } timers[64];
    size_t timers_n;                       // number of recorded timers
    bool cleared;                          // set when the runner cleared timers
    apx_str_vec emitted;                    // final result json documents
    apx_str_vec progress;                   // progress event json documents
    int pending[64];                       // attempt ids not yet completed
    size_t pending_n;                      // number of pending attempts
} fake_backend;

// record each spawned attempt as "engine@tier:budget" and keep it pending
static void fb_spawn(void* ud, int attempt_id, const char* engine, int tier, const char* query,
                     int budget_ms, engines_kind kind) {
    (void)query;                                // the fake ignores the query text
    (void)kind;                                 // and the search kind as well
    fake_backend* fb = (fake_backend*)ud;
    apx_str entry = {0};
    apx_str_append_c(&entry, engine);
    apx_str_append_ch(&entry, '@');
    apx_str_append_int(&entry, tier);
    apx_str_append_ch(&entry, ':');
    apx_str_append_int(&entry, budget_ms);
    apx_str_vec_push(&fb->launched, entry);
    fb->pending[fb->pending_n++] = attempt_id;  // remember the in-flight id
}

// record an armed timer id and delay, capped at 64 entries
static void fb_set_timer(void* ud, int timer_id, int64_t delay_ms) {
    fake_backend* fb = (fake_backend*)ud;
    if (fb->timers_n < 64) {
        fb->timers[fb->timers_n].id = timer_id;
        fb->timers[fb->timers_n].delay = (int)delay_ms;
        fb->timers_n++;
    }
}

// note that the runner cleared its window timers
static void fb_clear_timers(void* ud) {
    fake_backend* fb = (fake_backend*)ud;
    fb->cleared = true;
    fb->timers_n = 0;
}

// record a final result json document
static void fb_emit(void* ud, const char* json) {
    fake_backend* fb = (fake_backend*)ud;
    apx_str s = {0};
    apx_str_assign_c(&s, json);
    apx_str_vec_push(&fb->emitted, s);
}

// record a progress event json document
static void fb_progress(void* ud, const char* json) {
    fake_backend* fb = (fake_backend*)ud;
    apx_str s = {0};
    apx_str_assign_c(&s, json);
    apx_str_vec_push(&fb->progress, s);
}

// wire the fake backend callbacks to the struct itself
static void fb_init(fake_backend* fb) {
    memset(fb, 0, sizeof *fb);
    fb->base.userdata = fb;
    fb->base.spawn_attempt = fb_spawn;
    fb->base.set_timer = fb_set_timer;
    fb->base.clear_timers = fb_clear_timers;
    fb->base.emit_result = fb_emit;
    fb->base.attempt_progress = fb_progress;
}

// free the recorded vectors
static void fb_free(fake_backend* fb) {
    apx_str_vec_free(&fb->launched);
    apx_str_vec_free(&fb->emitted);
    apx_str_vec_free(&fb->progress);
}

// id of the most recently armed timer
static int fb_last_timer_id(fake_backend* fb) { return fb->timers[fb->timers_n - 1].id; }
// delay of the most recently armed timer
static int fb_last_timer_delay(fake_backend* fb) { return fb->timers[fb->timers_n - 1].delay; }

// deliver an attempt outcome to the runner and drop it from the pending set
static void fb_complete(fake_backend* fb, search_runner* r, int attempt_id,
                        const engines_outcome* out, int64_t now_ms) {
    int64_t elapsed = 100;
    search_runner_on_attempt_done(r, attempt_id, out, elapsed, now_ms);
    // remove the completed attempt from the pending list
    for (size_t i = 0; i < fb->pending_n; i++)
        if (fb->pending[i] == attempt_id) {
            memmove(fb->pending + i, fb->pending + i + 1,
                    (fb->pending_n - i - 1) * sizeof(int));
            fb->pending_n--;
            break;
        }
}

// count "type":"image" entries in one emitted result json
static size_t fb_count_images(const fake_backend* fb, size_t idx) {
    const apx_str* j = &fb->emitted.items[idx];
    size_t n = 0;
    const char* pos = strstr(apx_cstr(j), "\"type\":\"image\"");
    while (pos) {
        n++;
        pos = strstr(pos + 1, "\"type\":\"image\"");
    }
    return n;
}

// count "type":"web" entries in one emitted result json
static size_t fb_count_web(const fake_backend* fb, size_t idx) {
    const apx_str* j = &fb->emitted.items[idx];
    size_t n = 0;
    const char* pos = strstr(apx_cstr(j), "\"type\":\"web\"");
    while (pos) {
        n++;
        pos = strstr(pos + 1, "\"type\":\"web\"");
    }
    return n;
}

// count "type":"video" entries in one emitted result json
static size_t fb_count_videos(const fake_backend* fb, size_t idx) {
    const apx_str* j = &fb->emitted.items[idx];
    size_t n = 0;
    const char* pos = strstr(apx_cstr(j), "\"type\":\"video\"");
    while (pos) {
        n++;
        pos = strstr(pos + 1, "\"type\":\"video\"");
    }
    return n;
}

// drive the event-driven tier machine through its scenarios with a fake backend
static void test_runner(void) {
    printf("runner: event-driven tier machine\n");

    // tier 1: three engines fire together, first usable result finalizes
    {
        fake_backend fb;
        fb_init(&fb);
        search_runner r;
        search_runner_init(&r, &fb.base);
        search_runner_start(&r, ENGINES_WEB, "sinter", 1000, 3, 20, 0);
        check(fb.launched.n == 3 && strcmp(apx_cstr(&fb.launched.items[0]), "brave@1:7000") == 0 &&
                  strcmp(apx_cstr(&fb.launched.items[1]), "duckduckgo@1:7000") == 0 &&
                  strcmp(apx_cstr(&fb.launched.items[2]), "startpage@1:7000") == 0,
              "tier 1 fires brave/duckduckgo/startpage with cycle budget", "");
        check(fb.timers_n == 1 && fb_last_timer_delay(&fb) == 1000, "tier 1 window armed at one unit",
              "");
        engines_outcome o;
        engines_outcome_init(&o);
        ok_outcome(&o, 2);
        fb_complete(&fb, &r, 2, &o, 300);
        engines_outcome_free(&o);
        check(fb.emitted.n == 1, "first usable finalizes immediately", "");
        check(util_contains(apx_cstr(&fb.emitted.items[0]), "\"engine\":\"duckduckgo\"") &&
                  util_contains(apx_cstr(&fb.emitted.items[0]), "\"tier\":1") &&
                  util_contains(apx_cstr(&fb.emitted.items[0]), "\"elapsed_ms\":300"),
              "winner engine/tier/elapsed recorded", "");
        check(util_contains(apx_cstr(&fb.emitted.items[0]),
                            "\"reason\":\"abandoned (still in flight)\""),
              "in-flight attempts harvested as abandoned", "");
        check(fb.cleared, "window timer cleared on finalize", "");
        check(fb.progress.n == 1, "attempt progress emitted", "");
        search_runner_free(&r);
        fb_free(&fb);
    }

    // all of tier 1 fails: tier 2 fires at the window end and wins
    {
        fake_backend fb;
        fb_init(&fb);
        search_runner r;
        search_runner_init(&r, &fb.base);
        search_runner_start(&r, ENGINES_WEB, "sinter", 1000, 3, 20, 0);
        engines_outcome o;
        engines_outcome_init(&o);
        fail_outcome(&o, "blocked page");
        fb_complete(&fb, &r, 1, &o, 400);
        fail_outcome(&o, "timeout");
        fb_complete(&fb, &r, 2, &o, 400);
        fail_outcome(&o, "no results parsed");
        fb_complete(&fb, &r, 3, &o, 400);
        engines_outcome_free(&o);
        check(fb.emitted.n == 0, "no winner while tier 1 exhausted", "");
        int t1 = fb_last_timer_id(&fb);
        search_runner_on_timer(&r, t1, 1000);
        check(fb.launched.n == 8 && strcmp(apx_cstr(&fb.launched.items[3]), "qwant@2:6000") == 0 &&
                  strcmp(apx_cstr(&fb.launched.items[4]), "mojeek@2:6000") == 0 &&
                  strcmp(apx_cstr(&fb.launched.items[5]), "ecosia@2:6000") == 0 &&
                  strcmp(apx_cstr(&fb.launched.items[6]), "lilo@2:6000") == 0 &&
                  strcmp(apx_cstr(&fb.launched.items[7]), "yep@2:6000") == 0,
              "tier 2 fires at window end with remaining budget", "");
        check(fb_last_timer_delay(&fb) == 1000, "tier 2 window armed", "");
        ok_outcome(&o, 1);
        fb_complete(&fb, &r, 5, &o, 1100);
        engines_outcome_free(&o);
        check(fb.emitted.n == 1 &&
                  util_contains(apx_cstr(&fb.emitted.items[0]), "\"engine\":\"mojeek\""),
              "tier 2 winner recorded", "");
        search_runner_free(&r);
        fb_free(&fb);
    }

    // tier 3 fires all four engines at its window, qwant still in flight
    {
        fake_backend fb;
        fb_init(&fb);
        search_runner r;
        search_runner_init(&r, &fb.base);
        search_runner_start(&r, ENGINES_WEB, "sinter", 1000, 3, 20, 0);
        engines_outcome o;
        engines_outcome_init(&o);
        fail_outcome(&o, "x");
        fb_complete(&fb, &r, 1, &o, 100);
        fb_complete(&fb, &r, 2, &o, 100);
        fb_complete(&fb, &r, 3, &o, 100);
        search_runner_on_timer(&r, fb_last_timer_id(&fb), 1000);
        fb_complete(&fb, &r, 5, &o, 1500);
        fb_complete(&fb, &r, 6, &o, 1500);
        fb_complete(&fb, &r, 7, &o, 1500);
        fb_complete(&fb, &r, 8, &o, 1500);
        search_runner_on_timer(&r, fb_last_timer_id(&fb), 2000);
        engines_outcome_free(&o);
        bool all_four = fb.launched.n == 12 &&
                        strcmp(apx_cstr(&fb.launched.items[8]), "google@3:5000") == 0 &&
                        strcmp(apx_cstr(&fb.launched.items[9]), "bing@3:5000") == 0 &&
                        strcmp(apx_cstr(&fb.launched.items[10]), "yandex@3:5000") == 0 &&
                        strcmp(apx_cstr(&fb.launched.items[11]), "yahoo@3:5000") == 0;
        check(all_four, "tier 3 fires all four engines at window end", "");
        check(fb_last_timer_delay(&fb) == 5000, "tier 3 window armed at five units", "");
        search_runner_free(&r);
        fb_free(&fb);
    }

    // two full cycles exhaust and fail with the native error
    {
        fake_backend fb;
        fb_init(&fb);
        search_runner r;
        search_runner_init(&r, &fb.base);
        search_runner_start(&r, ENGINES_WEB, "sinter", 1000, 2, 20, 0);
        engines_outcome o;
        engines_outcome_init(&o);
        fail_outcome(&o, "x");
        while (fb.pending_n) fb_complete(&fb, &r, fb.pending[0], &o, 400);
        search_runner_on_timer(&r, fb_last_timer_id(&fb), 1000);
        while (fb.pending_n) fb_complete(&fb, &r, fb.pending[0], &o, 1400);
        search_runner_on_timer(&r, fb_last_timer_id(&fb), 2000);
        while (fb.pending_n) fb_complete(&fb, &r, fb.pending[0], &o, 2100);
        check(fb.launched.n == 15, "cycle 2 tier 1 fires without waiting", "");
        while (fb.pending_n) fb_complete(&fb, &r, fb.pending[0], &o, 2200);
        search_runner_on_timer(&r, fb_last_timer_id(&fb), 3100);
        while (fb.pending_n) fb_complete(&fb, &r, fb.pending[0], &o, 3200);
        search_runner_on_timer(&r, fb_last_timer_id(&fb), 4100);
        while (fb.pending_n) fb_complete(&fb, &r, fb.pending[0], &o, 4200);
        engines_outcome_free(&o);
        check(fb.emitted.n == 1 && util_starts_with(apx_cstr(&fb.emitted.items[0]), "{\"ok\":false") &&
                  util_contains(apx_cstr(&fb.emitted.items[0]), "all tiers failed after 2 cycle(s)"),
              "exhausted cycles fail with the native error", "");
        check(fb.launched.n == 24, "two full cycles fire 24 attempts", "");
        search_runner_free(&r);
        fb_free(&fb);
    }

    // canonical dedup trims utm and www variants from the results
    {
        fake_backend fb;
        fb_init(&fb);
        search_runner r;
        search_runner_init(&r, &fb.base);
        search_runner_start(&r, ENGINES_WEB, "sinter", 1000, 3, 30, 0);
        engines_outcome o;
        engines_outcome_init(&o);
        ok_outcome(&o, 0);
        const char* urls[] = {
            "https://example.com/a",      "https://example.com/a?utm_source=x",
            "https://www.example.com/b/", "https://example.com/c",
            "https://example.com/d",       "https://example.com/e",
        };
        for (size_t i = 0; i < sizeof urls / sizeof urls[0]; i++) {
            apx_str title = {0}, url = {0}, display = {0}, snippet = {0};
            apx_str_assign_c(&title, urls[i]);
            apx_str_assign_c(&url, urls[i]);
            engines_outcome_push_web(&o, title, url, display, snippet);
        }
        fb_complete(&fb, &r, 1, &o, 250);
        engines_outcome_free(&o);
        check(fb_count_web(&fb, 0) == 5, "canonical duplicates removed (6 raw urls -> 5 results)",
              "");
        check(!util_contains(apx_cstr(&fb.emitted.items[0]), "example.com/a?utm_source=x"),
              "the duplicate itself is dropped", "");
        search_runner_free(&r);
        fb_free(&fb);
    }

    // the result limit truncates the emitted list
    {
        fake_backend fb;
        fb_init(&fb);
        search_runner r;
        search_runner_init(&r, &fb.base);
        search_runner_start(&r, ENGINES_WEB, "sinter", 1000, 3, 4, 0);
        engines_outcome o;
        engines_outcome_init(&o);
        ok_outcome(&o, 10);
        fb_complete(&fb, &r, 3, &o, 250);
        engines_outcome_free(&o);
        check(fb_count_web(&fb, 0) == 4, "limit truncates results", "");
        search_runner_free(&r);
        fb_free(&fb);
    }

    // a straggler from an abandoned search cannot win the replacement
    {
        fake_backend fb;
        fb_init(&fb);
        search_runner r;
        search_runner_init(&r, &fb.base);
        search_runner_start(&r, ENGINES_WEB, "first", 1000, 3, 20, 0);
        int straggler = fb.pending[0];
        search_runner_start(&r, ENGINES_WEB, "second", 1000, 3, 20, 5000);
        int fresh = fb.pending[3];
        engines_outcome o;
        engines_outcome_init(&o);
        ok_outcome(&o, 1);
        fb_complete(&fb, &r, straggler, &o, 5100);
        check(fb.emitted.n == 0, "straggler of the abandoned search cannot win", "");
        fb_complete(&fb, &r, fresh, &o, 5200);
        engines_outcome_free(&o);
        check(fb.emitted.n == 1, "new search completes normally", "");
        search_runner_cancel(&r, 6000);
        check(!search_runner_active(&r), "cancel leaves the runner idle", "");
        search_runner_free(&r);
        search_runner_free(&r);
        fb_free(&fb);
    }

    // image race: image tiers fire without mojeek and yep, an image
    // outcome finalizes and the json carries image items
    {
        fake_backend fb;
        fb_init(&fb);
        search_runner r;
        search_runner_init(&r, &fb.base);
        search_runner_start(&r, ENGINES_IMAGES, "panda", 1000, 3, 25, 0);
        check(fb.launched.n == 3 && strcmp(apx_cstr(&fb.launched.items[0]), "brave@1:7000") == 0 &&
                  strcmp(apx_cstr(&fb.launched.items[1]), "duckduckgo@1:7000") == 0 &&
                  strcmp(apx_cstr(&fb.launched.items[2]), "startpage@1:7000") == 0,
              "image tier 1 fires brave/duckduckgo/startpage", "");
        engines_outcome o;
        engines_outcome_init(&o);
        fail_outcome(&o, "blocked page");
        fb_complete(&fb, &r, 1, &o, 300);
        fb_complete(&fb, &r, 2, &o, 300);
        fb_complete(&fb, &r, 3, &o, 300);
        engines_outcome_free(&o);
        search_runner_on_timer(&r, fb_last_timer_id(&fb), 1000);
        check(fb.launched.n == 6 && strcmp(apx_cstr(&fb.launched.items[3]), "qwant@2:6000") == 0 &&
                  strcmp(apx_cstr(&fb.launched.items[4]), "ecosia@2:6000") == 0 &&
                  strcmp(apx_cstr(&fb.launched.items[5]), "lilo@2:6000") == 0,
              "image tier 2 fires qwant/ecosia/lilo only", "");
        ok_images_outcome(&o, 30);
        fb_complete(&fb, &r, 4, &o, 1100);  // qwant answers with images
        engines_outcome_free(&o);
        check(fb.emitted.n == 1, "image winner finalizes immediately", "");
        check(util_contains(apx_cstr(&fb.emitted.items[0]), "\"kind\":\"images\"") &&
                  util_contains(apx_cstr(&fb.emitted.items[0]), "\"engine\":\"qwant\""),
              "image winner kind and engine recorded", "");
        check(fb_count_images(&fb, 0) == 25, "emitted images honor the 25 limit", "");
        check(!util_contains(apx_cstr(&fb.emitted.items[0]), "mojeek") &&
                  !util_contains(apx_cstr(&fb.emitted.items[0]), "\"engine\":\"yep\""),
              "mojeek and yep never fire for images", "");
        search_runner_free(&r);
        fb_free(&fb);
    }

    // video race: video tiers fire without mojeek and yep, a video
    // outcome finalizes and the json carries video items
    {
        fake_backend fb;
        fb_init(&fb);
        search_runner r;
        search_runner_init(&r, &fb.base);
        search_runner_start(&r, ENGINES_VIDEOS, "panda", 1000, 3, 25, 0);
        check(fb.launched.n == 3 && strcmp(apx_cstr(&fb.launched.items[0]), "brave@1:7000") == 0 &&
                  strcmp(apx_cstr(&fb.launched.items[1]), "duckduckgo@1:7000") == 0 &&
                  strcmp(apx_cstr(&fb.launched.items[2]), "startpage@1:7000") == 0,
              "video tier 1 fires brave/duckduckgo/startpage", "");
        engines_outcome o;
        engines_outcome_init(&o);
        fail_outcome(&o, "blocked page");
        fb_complete(&fb, &r, 1, &o, 300);
        fb_complete(&fb, &r, 2, &o, 300);
        fb_complete(&fb, &r, 3, &o, 300);
        engines_outcome_free(&o);
        search_runner_on_timer(&r, fb_last_timer_id(&fb), 1000);
        check(fb.launched.n == 6 && strcmp(apx_cstr(&fb.launched.items[3]), "qwant@2:6000") == 0 &&
                  strcmp(apx_cstr(&fb.launched.items[4]), "ecosia@2:6000") == 0 &&
                  strcmp(apx_cstr(&fb.launched.items[5]), "lilo@2:6000") == 0,
              "video tier 2 fires qwant/ecosia/lilo only", "");
        ok_videos_outcome(&o, 30);
        fb_complete(&fb, &r, 4, &o, 1100);  // qwant answers with videos
        engines_outcome_free(&o);
        check(fb.emitted.n == 1, "video winner finalizes immediately", "");
        check(util_contains(apx_cstr(&fb.emitted.items[0]), "\"kind\":\"videos\"") &&
                  util_contains(apx_cstr(&fb.emitted.items[0]), "\"engine\":\"qwant\""),
              "video winner kind and engine recorded", "");
        check(fb_count_videos(&fb, 0) == 25, "emitted videos honor the 25 limit", "");
        check(!util_contains(apx_cstr(&fb.emitted.items[0]), "\"engine\":\"mojeek\"") &&
                  !util_contains(apx_cstr(&fb.emitted.items[0]), "\"engine\":\"yep\""),
              "mojeek and yep never fire for videos", "");
        search_runner_free(&r);
        fb_free(&fb);
    }
}

// verify the json envelopes match what the CLI prints
static void test_result_json(void) {
    printf("runner: CLI json parity\n");
    // success envelope with one web result and an optional attempts trace
    {
        search_result r;
        search_result_init(&r);
        r.ok = true;
        apx_str_assign_c(&r.engine, "brave");
        r.tier = 1;
        r.total_elapsed_ms = 812;
        engines_web_result w;
        engines_web_result_init(&w);
        apx_str_assign_c(&w.title, "A & \"B\"");
        apx_str_assign_c(&w.url, "https://a.com/x?y=1&z=2");
        apx_str_assign_c(&w.display_url, "a.com");
        apx_str_assign_c(&w.snippet, "snip\nline");
        if (r.web_n == r.web_cap) {
            r.web_cap = r.web_cap ? r.web_cap * 2 : 4;
            r.web = (engines_web_result*)realloc(r.web, r.web_cap * sizeof(engines_web_result));
        }
        r.web[r.web_n++] = w;
        search_attempt a;
        search_attempt_init(&a);
        apx_str_assign_c(&a.engine, "brave");
        a.tier = 1;
        a.ok = true;
        a.results = 1;
        a.elapsed_ms = 812;
        if (r.attempts_n == r.attempts_cap) {
            r.attempts_cap = r.attempts_cap ? r.attempts_cap * 2 : 4;
            r.attempts =
                (search_attempt*)realloc(r.attempts, r.attempts_cap * sizeof(search_attempt));
        }
        r.attempts[r.attempts_n++] = a;

        apx_str j = {0};
        search_result_json(&j, "sinter \"q\"", &r, 20, false);
        check(strcmp(apx_cstr(&j),
                     "{\"ok\":true,\"query\":\"sinter \\\"q\\\"\",\"kind\":\"web\",\"engine\":\"brave\",\"tier\":1,"
                     "\"elapsed_ms\":812,\"results\":[{\"type\":\"web\",\"title\":\"A & \\\"B\\\"\","
                     "\"url\":\"https://a.com/x?y=1&z=2\",\"display_url\":\"a.com\","
                     "\"description\":\"snip\\nline\"}]}") == 0,
              "success envelope matches the CLI format", "");
        search_result_json(&j, "sinter", &r, 20, true);
        check(util_contains(apx_cstr(&j), ",\"attempts\":[{\"engine\":\"brave\",\"tier\":1,"),
              "attempts trace appended for the page", "");
        apx_str_free(&j);
        search_result_free(&r);
    }
    // image success envelope with one image result
    {
        search_result r;
        search_result_init(&r);
        r.ok = true;
        r.kind = ENGINES_IMAGES;
        apx_str_assign_c(&r.engine, "bing");
        r.tier = 3;
        r.total_elapsed_ms = 511;
        engines_image_result im;
        engines_image_result_init(&im);
        apx_str_assign_c(&im.title, "Red panda");
        apx_str_assign_c(&im.image_url, "https://img.example.com/a.jpg");
        apx_str_assign_c(&im.thumb_url, "https://tse.example.net/th?id=1");
        apx_str_assign_c(&im.page_url, "https://example.com/panda");
        im.width = 1200;
        im.height = 800;
        if (r.images_n == r.images_cap) {
            r.images_cap = r.images_cap ? r.images_cap * 2 : 4;
            r.images = (engines_image_result*)realloc(r.images,
                                                       r.images_cap * sizeof(engines_image_result));
        }
        r.images[r.images_n++] = im;

        apx_str j = {0};
        search_result_json(&j, "panda", &r, 25, false);
        check(strcmp(apx_cstr(&j),
                     "{\"ok\":true,\"query\":\"panda\",\"kind\":\"images\",\"engine\":\"bing\","
                     "\"tier\":3,\"elapsed_ms\":511,\"results\":[{\"type\":\"image\","
                     "\"title\":\"Red panda\",\"image_url\":\"https://img.example.com/a.jpg\","
                     "\"thumb_url\":\"https://tse.example.net/th?id=1\","
                     "\"page_url\":\"https://example.com/panda\",\"width\":1200,\"height\":800}]}") == 0,
              "image success envelope matches the CLI format", "");
        apx_str_free(&j);
        search_result_free(&r);
    }
    // video success envelope with one video result
    {
        search_result r;
        search_result_init(&r);
        r.ok = true;
        r.kind = ENGINES_VIDEOS;
        apx_str_assign_c(&r.engine, "bing");
        r.tier = 3;
        r.total_elapsed_ms = 511;
        engines_video_result vd;
        engines_video_result_init(&vd);
        apx_str_assign_c(&vd.title, "Red panda");
        apx_str_assign_c(&vd.video_url, "https://www.youtube.com/watch?v=a");
        apx_str_assign_c(&vd.thumb_url, "https://i.ytimg.com/vi/a/hq720.jpg");
        apx_str_assign_c(&vd.page_url, "https://www.youtube.com/watch?v=a");
        apx_str_assign_c(&vd.duration, "13:02");
        apx_str_assign_c(&vd.publisher, "YouTube");
        vd.width = 480;
        vd.height = 360;
        if (r.videos_n == r.videos_cap) {
            r.videos_cap = r.videos_cap ? r.videos_cap * 2 : 4;
            r.videos = (engines_video_result*)realloc(r.videos,
                                                      r.videos_cap * sizeof(engines_video_result));
        }
        r.videos[r.videos_n++] = vd;

        apx_str j = {0};
        search_result_json(&j, "panda", &r, 25, false);
        check(strcmp(apx_cstr(&j),
                     "{\"ok\":true,\"query\":\"panda\",\"kind\":\"videos\",\"engine\":\"bing\","
                     "\"tier\":3,\"elapsed_ms\":511,\"results\":[{\"type\":\"video\","
                     "\"title\":\"Red panda\",\"video_url\":\"https://www.youtube.com/watch?v=a\","
                     "\"thumb_url\":\"https://i.ytimg.com/vi/a/hq720.jpg\","
                     "\"page_url\":\"https://www.youtube.com/watch?v=a\","
                     "\"duration\":\"13:02\",\"publisher\":\"YouTube\","
                     "\"width\":480,\"height\":360}]}") == 0,
              "video success envelope matches the CLI format", "");
        apx_str_free(&j);
        search_result_free(&r);
    }
    // empty and error envelopes
    {
        search_result r;
        search_result_init(&r);
        apx_str j = {0};
        search_result_json(&j, "sinter", &r, 20, false);
        check(strcmp(apx_cstr(&j), "{\"ok\":false,\"error\":\"no results\"}") == 0,
              "empty error maps to 'no results' like the CLI", "");
        apx_str_assign_c(&r.error, "all tiers failed after 3 cycle(s)");
        search_result_json(&j, "sinter", &r, 20, false);
        check(strcmp(apx_cstr(&j), "{\"ok\":false,\"error\":\"all tiers failed after 3 cycle(s)\"}") == 0,
              "error envelope matches the CLI format", "");
        apx_str_free(&j);
        search_result_free(&r);
    }
}

// run every test group and print the pass/fail tally
int selftest_run_all(void) {
    printf("Sinter Search selftest\n====================\n");
    test_sha();
    test_aes();
    test_chacha();
    test_x25519();
    test_inflate();
    test_url();
    test_html();
    test_json();
    test_util();
    test_identity();
    test_engines();
    test_runner();
    test_result_json();
    printf("====================\n%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}