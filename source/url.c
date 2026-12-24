// source/url.c
// Implementation of URL for Sinter Search
// https://github.com/is-nobody/sinter-search
// MIT license

#include "url.h"

#include <ctype.h>
#include <string.h>

// memchr variant scanning backwards for the last occurrence of c
static void* x_memrchr(const void* s, int c, size_t n) {
    const unsigned char* p = (const unsigned char*)s + n;  // start past the end
    while (n--) {
        p--;                                      // step backwards
        if (*p == (unsigned char)c) return (void*)p;  // last occurrence
    }
    return NULL;                                   // not found
}

// compares an apx_str against a c string for exact equality
static bool apx_str_eq(const apx_str* s, const char* z) {
    return s->data && strcmp(s->data, z) == 0;     // data may be null when empty
}

// deep-copies each component of a parsed url
static void url_parsed_copy(url_parsed* dst, const url_parsed* src) {
    apx_str_assign(&dst->scheme, src->scheme.data ? src->scheme.data : "", src->scheme.len);
    apx_str_assign(&dst->host, src->host.data ? src->host.data : "", src->host.len);
    apx_str_assign(&dst->port, src->port.data ? src->port.data : "", src->port.len);
    apx_str_assign(&dst->path, src->path.data ? src->path.data : "", src->path.len);
    apx_str_assign(&dst->query, src->query.data ? src->query.data : "", src->query.len);
    apx_str_assign(&dst->fragment, src->fragment.data ? src->fragment.data : "",
                   src->fragment.len);
}

// zeroes a parsed url before use
void url_parsed_init(url_parsed* p) {
    memset(p, 0, sizeof *p);                       // all components empty
}

// frees all six component strings
void url_parsed_free(url_parsed* p) {
    apx_str_free(&p->scheme);
    apx_str_free(&p->host);
    apx_str_free(&p->port);
    apx_str_free(&p->path);
    apx_str_free(&p->query);
    apx_str_free(&p->fragment);
}

// rebuilds a url string from its components, adding back the delimiters
void url_parsed_str(const url_parsed* p, apx_str* out) {
    apx_str_clear(out);                            // start empty
    apx_str_append_str(out, &p->scheme);
    apx_str_append_c(out, "://");
    apx_str_append_str(out, &p->host);
    if (p->port.len) {                             // port only when present
        apx_str_append_c(out, ":");
        apx_str_append_str(out, &p->port);
    }
    if (p->path.len == 0) apx_str_append_c(out, "/");  // empty path becomes root
    else apx_str_append_str(out, &p->path);
    if (p->query.len) {                            // query only when present
        apx_str_append_c(out, "?");
        apx_str_append_str(out, &p->query);
    }
    if (p->fragment.len) {                         // fragment only when present
        apx_str_append_c(out, "#");
        apx_str_append_str(out, &p->fragment);
    }
}

// parses a url into scheme/host/port/path/query/fragment; parsing works in
// place on a trimmed copy: the fragment is cut first, then "scheme://" is
// stripped, userinfo before the last '@' is dropped and the last ':' outside
// ipv6 brackets becomes the port. returns false when no usable host remains
bool url_parse(url_parsed* out, const char* s0) {
    url_parsed_init(out);                          // zero all components

    apx_str s = {0};                               // working copy, trimmed
    apx_str_assign_c(&s, s0);
    util_trim(&s);
    if (s.len == 0) {                             // empty after trim
        apx_str_free(&s);
        return false;
    }

    char* h = (char*)memchr(s.data, '#', s.len);   // fragment starts at '#'
    if (h) {
        size_t off = (size_t)(h - s.data);
        apx_str_assign(&out->fragment, h + 1, s.len - off - 1);
        s.len = off;                               // cut the fragment off
        s.data[off] = '\0';
    }

    char* colon = (char*)memchr(s.data, ':', s.len);  // scheme separator
    if (colon && colon != s.data) {
        size_t cpos = (size_t)(colon - s.data);
        bool schemeOk = true;
        for (size_t i = 0; i < cpos; i++) {        // validate scheme characters
            char c = s.data[i];
            if (!(isalnum((unsigned char)c) || c == '+' || c == '-' || c == '.')) {
                schemeOk = false;
                break;
            }
        }
        // scheme must be followed by "//" to be http-style
        if (schemeOk && cpos + 3 <= s.len && s.data[cpos + 1] == '/' && s.data[cpos + 2] == '/') {
            apx_str_assign(&out->scheme, s.data, cpos);
            util_to_lower(&out->scheme);          // schemes are case-insensitive
            memmove(s.data, s.data + cpos + 3, s.len - cpos - 3);  // strip the prefix
            s.len -= cpos + 3;
            s.data[s.len] = '\0';
        } else if (schemeOk && out->scheme.len == 0 && cpos + 1 == s.len) {  // "scheme:" only
            url_parsed_free(out);                  // no authority, reject
            apx_str_free(&s);
            return false;
        }
    }
    if (out->scheme.len == 0) {                    // no scheme found
        if (util_starts_with(s.data, "//")) {      // protocol-relative form
            memmove(s.data, s.data + 2, s.len - 2);
            s.len -= 2;
            s.data[s.len] = '\0';
        } else {
            url_parsed_free(out);                  // not an absolute url
            apx_str_free(&s);
            return false;
        }
    }

    char* slash = (char*)memchr(s.data, '/', s.len);  // authority ends at first '/'
    apx_str authority = {0};
    apx_str rest = {0};
    if (slash) {
        size_t off = (size_t)(slash - s.data);
        apx_str_assign(&authority, s.data, off);   // part before the slash
        apx_str_assign(&rest, slash, s.len - off);  // path and beyond
    } else {
        apx_str_assign(&authority, s.data, s.len);  // whole thing is authority
    }

    char* at = (char*)x_memrchr(authority.data, '@', authority.len);
    if (at) {                                      // drop userinfo, keep host
        size_t off = (size_t)(at - authority.data);
        memmove(authority.data, at + 1, authority.len - off - 1);
        authority.len -= off + 1;
        authority.data[authority.len] = '\0';
    }
    char* pc = (char*)x_memrchr(authority.data, ':', authority.len);
    // a colon outside ipv6 brackets may start the port
    if (pc && !memchr(pc, ']', authority.len - (size_t)(pc - authority.data))) {
        size_t ppos = (size_t)(pc - authority.data);
        size_t tail = authority.len - ppos - 1;     // digits after the colon
        bool digits = tail != 0;                   // empty tail is not a port
        for (size_t i = ppos + 1; i < authority.len; i++) {
            if (!isdigit((unsigned char)authority.data[i])) digits = false;
        }
        if (digits) {                              // only pure digits count
            apx_str_assign(&out->port, pc + 1, tail);
            authority.len = ppos;                  // cut the port off
            authority.data[ppos] = '\0';
        }
    }
    if (authority.len == 0) {                      // empty host is invalid
        url_parsed_free(out);
        apx_str_free(&s);
        apx_str_free(&authority);
        apx_str_free(&rest);
        return false;
    }
    util_to_lower_out(&out->host, authority.data);  // hosts are case-insensitive
    if ((apx_str_eq(&out->scheme, "http") && apx_str_eq(&out->port, "80")) ||    // default ports
        (apx_str_eq(&out->scheme, "https") && apx_str_eq(&out->port, "443"))) {
        apx_str_clear(&out->port);                 // drop the default port
    }

    char* q = (char*)memchr(rest.data, '?', rest.len);  // query starts at '?'
    if (q) {
        size_t off = (size_t)(q - rest.data);
        apx_str_assign(&out->query, q + 1, rest.len - off - 1);
        rest.len = off;                             // cut the query off
        rest.data[off] = '\0';
    }
    if (rest.len == 0) apx_str_assign_c(&out->path, "/");  // empty path becomes root
    else apx_str_assign(&out->path, rest.data, rest.len);

    apx_str_free(&s);                              // free scratch strings
    apx_str_free(&authority);
    apx_str_free(&rest);
    return true;
}

// resolves ref against base following url joining rules: absolute refs pass
// through, protocol-relative refs inherit the base scheme, '#'/ '?' refs reuse
// the base, root-relative refs replace the path, and plain refs merge with the
// base directory part and collapse '.'/'..' segments
void url_resolve(apx_str* out, const char* base, const char* ref0) {
    apx_str ref = {0};                             // working copy of the reference
    apx_str_assign_c(&ref, ref0);
    util_trim(&ref);

    apx_str_clear(out);
    if (ref.len == 0) {                            // empty ref resolves to base
        apx_str_append_c(out, base);
        apx_str_free(&ref);
        return;
    }
    if (strstr(ref.data, "://")) {                  // ref is absolute
        url_parsed p;
        if (url_parse(&p, ref.data)) {
            url_parsed_str(&p, out);
            url_parsed_free(&p);
            apx_str_free(&ref);
            return;
        }
    }
    url_parsed b;
    if (!url_parse(&b, base)) {                    // unusable base
        apx_str_append_str(out, &ref);              // emit the ref as-is
        url_parsed_free(&b);
        apx_str_free(&ref);
        return;
    }
    if (util_starts_with(ref.data, "//")) {        // protocol-relative ref
        apx_str combined = {0};                    // base scheme + ref
        apx_str_append_str(&combined, &b.scheme);
        apx_str_append_c(&combined, ":");
        apx_str_append_str(&combined, &ref);
        url_parsed p;
        bool ok = url_parse(&p, combined.data);
        if (ok) {
            url_parsed_str(&p, out);
            url_parsed_free(&p);
        } else {
            apx_str_assign(out, ref.data, ref.len);  // fall back to the raw ref
        }
        apx_str_free(&combined);
        url_parsed_free(&b);
        apx_str_free(&ref);
        return;
    }
    if (ref.len && ref.data[0] == '#') {           // pure fragment: base + fragment
        apx_str_append_c(out, base);
        apx_str_append_str(out, &ref);
        url_parsed_free(&b);
        apx_str_free(&ref);
        return;
    }
    if (ref.len && ref.data[0] == '?') {           // query-only ref
        url_parsed p;
        url_parsed_init(&p);
        url_parsed_copy(&p, &b);                   // reuse base parts
        apx_str_assign(&p.query, ref.data + 1, ref.len - 1);  // new query
        apx_str_clear(&p.fragment);
        url_parsed_str(&p, out);
        url_parsed_free(&p);
        url_parsed_free(&b);
        apx_str_free(&ref);
        return;
    }

    url_parsed p;
    url_parsed_init(&p);
    url_parsed_copy(&p, &b);                      // start from the base
    apx_str_clear(&p.fragment);
    if (ref.len && ref.data[0] == '/') {           // root-relative ref
        apx_str_assign(&p.path, ref.data, ref.len);
        char* q = (char*)memchr(p.path.data, '?', p.path.len);  // pull query out of path
        if (q) {
            size_t off = (size_t)(q - p.path.data);
            apx_str_assign(&p.query, q + 1, p.path.len - off - 1);
            p.path.len = off;
            p.path.data[off] = '\0';
        }
        url_parsed_str(&p, out);
        url_parsed_free(&p);
        url_parsed_free(&b);
        apx_str_free(&ref);
        return;
    }

    apx_str dir = {0};                             // base directory up to last '/'
    apx_str_assign(&dir, b.path.data ? b.path.data : "", b.path.len);
    char* lastSlash = (char*)x_memrchr(dir.data, '/', dir.len);
    if (!lastSlash) {
        apx_str_assign_c(&dir, "/");               // no slash: use root dir
    } else {
        dir.len = (size_t)(lastSlash - dir.data) + 1;  // keep through the slash
        dir.data[dir.len] = '\0';
    }

    apx_str merged = {0};                          // dir + ref
    apx_str_append_str(&merged, &dir);
    apx_str_append_str(&merged, &ref);

    apx_str_vec segs = {0};                        // split into segments
    util_split(&segs, merged.data, '/');
    apx_str_vec outSegs = {0};                     // segments after removal
    for (size_t i = 0; i < segs.n; i++) {
        const char* seg = segs.items[i].data;
        if (strcmp(seg, ".") == 0) {              // current dir: drop it
            if (i == segs.n - 1) apx_str_vec_push(&outSegs, (apx_str){0});  // keep a dir
        } else if (strcmp(seg, "..") == 0) {       // parent dir: pop one segment
            if (outSegs.n) {
                apx_str_free(&outSegs.items[outSegs.n - 1]);
                outSegs.n--;
            }
            if (i == segs.n - 1) apx_str_vec_push(&outSegs, (apx_str){0});  // keep a dir
        } else {
            apx_str copy = {0};
            apx_str_assign_c(&copy, seg);
            apx_str_vec_push(&outSegs, copy);       // keep the segment
        }
    }

    apx_str path = {0};                            // rejoin with slashes
    for (size_t i = 0; i < outSegs.n; i++) {
        if (i) apx_str_append_c(&path, "/");
        apx_str_append_str(&path, &outSegs.items[i]);
    }
    if (path.len == 0) apx_str_assign_c(&p.path, "/");  // collapsed to root
    else if (path.data[0] == '/') apx_str_assign(&p.path, path.data, path.len);
    else {                                          // ensure a leading slash
        apx_str_assign_c(&p.path, "/");
        apx_str_append_str(&p.path, &path);
    }

    char* q = (char*)memchr(p.path.data, '?', p.path.len);  // ref may carry a query
    if (q) {
        size_t off = (size_t)(q - p.path.data);
        apx_str_assign(&p.query, q + 1, p.path.len - off - 1);
        p.path.len = off;
        p.path.data[off] = '\0';
    }
    url_parsed_str(&p, out);

    apx_str_free(&path);                            // free all scratch
    apx_str_vec_free(&outSegs);
    apx_str_vec_free(&segs);
    apx_str_free(&merged);
    apx_str_free(&dir);
    url_parsed_free(&p);
    url_parsed_free(&b);
    apx_str_free(&ref);
}

// splits a query string into percent-decoded key/value pairs
void url_query_params(apx_kv_vec* out, const char* query) {
    apx_str_vec parts = {0};
    util_split(&parts, query, '&');                // '&' separated pairs
    for (size_t i = 0; i < parts.n; i++) {
        apx_str* part = &parts.items[i];
        if (part->len == 0) continue;              // skip empty parts
        apx_kv kv;
        memset(&kv, 0, sizeof kv);
        char* eq = (char*)memchr(part->data, '=', part->len);  // split at '='
        if (!eq) {                                 // valueless key
            util_percent_decode(&kv.key, part->data, part->len, true);
        } else {
            size_t off = (size_t)(eq - part->data);
            util_percent_decode(&kv.key, part->data, off, true);  // decode key
            util_percent_decode(&kv.val, eq + 1, part->len - off - 1, true);  // decode value
        }
        apx_kv_vec_push(out, kv);
    }
    apx_str_vec_free(&parts);
}

// extracts a single query parameter value by name, false when absent
bool url_get_param(apx_str* out, const char* url_or_query, const char* name) {
    apx_str q = {0};                               // query part only
    const char* qm = strchr(url_or_query, '?');
    apx_str_assign_c(&q, qm ? qm + 1 : url_or_query);  // after '?' or whole string
    char* hm = strchr(q.data, '#');
    if (hm) {                                      // cut the fragment off
        q.len = (size_t)(hm - q.data);
        q.data[q.len] = '\0';
    }
    apx_kv_vec params = {0};
    url_query_params(&params, q.data);
    bool found = false;
    for (size_t i = 0; i < params.n; i++) {
        if (strcmp(params.items[i].key.data, name) == 0) {  // name matches
            apx_str_assign(out, params.items[i].val.data ? params.items[i].val.data : "",
                           params.items[i].val.len);
            found = true;
            break;                                 // first occurrence wins
        }
    }
    apx_kv_vec_free(&params);
    apx_str_free(&q);
    return found;
}

// builds a canonical cache key for a url: drops "www.", trailing slashes,
// tracking parameters (utm_*, gclid, fbclid, ...) and the fragment
void url_canonical_key(apx_str* out, const char* u) {
    apx_str_clear(out);
    url_parsed p;
    if (!url_parse(&p, u)) {                       // not a parsable url
        util_to_lower_out(out, u);                 // fallback: lowercase the raw text
        return;
    }
    apx_str host = {0};                            // host without www.
    apx_str_assign(&host, p.host.data ? p.host.data : "", p.host.len);
    if (util_starts_with(host.data, "www.")) {    // strip the www. prefix
        memmove(host.data, host.data + 4, host.len - 4);
        host.len -= 4;
        host.data[host.len] = '\0';
    }
    apx_str path = {0};                            // path without trailing slashes
    apx_str_assign(&path, p.path.data ? p.path.data : "", p.path.len);
    while (path.len > 1 && path.data[path.len - 1] == '/') path.len--;  // drop trailing slashes
    if (path.data) path.data[path.len] = '\0';

    apx_str keptQuery = {0};                       // rebuild query without trackers
    apx_kv_vec params = {0};
    url_query_params(&params, p.query.data ? p.query.data : "");
    for (size_t i = 0; i < params.n; i++) {
        const apx_str* k = &params.items[i].key;
        if (util_starts_with(k->data, "utm_") || strcmp(k->data, "gclid") == 0 ||  // trackers
            strcmp(k->data, "fbclid") == 0 || strcmp(k->data, "msclkid") == 0 ||
            strcmp(k->data, "ref") == 0 || strcmp(k->data, "ref_src") == 0 ||
            strcmp(k->data, "yclid") == 0)
            continue;                              // skip tracking parameters
        if (keptQuery.len) apx_str_append_c(&keptQuery, "&");  // join with '&'
        util_percent_encode(&keptQuery, k->data, k->len, true);  // re-encode key and value
        apx_str_append_c(&keptQuery, "=");
        util_percent_encode(&keptQuery, params.items[i].val.data, params.items[i].val.len, true);
    }

    apx_str_append_str(out, &p.scheme);           // scheme://host[:port]path
    apx_str_append_c(out, "://");
    apx_str_append_str(out, &host);
    if (p.port.len) {                              // port only when present
        apx_str_append_c(out, ":");
        apx_str_append_str(out, &p.port);
    }
    apx_str_append_str(out, &path);
    if (keptQuery.len) {                           // query only when non-empty
        apx_str_append_c(out, "?");
        apx_str_append_str(out, &keptQuery);
    }

    apx_kv_vec_free(&params);                      // free all scratch
    apx_str_free(&keptQuery);
    apx_str_free(&path);
    apx_str_free(&host);
    url_parsed_free(&p);
}

// extracts the hostname without any leading "www."
void url_host(apx_str* out, const char* u) {
    apx_str_clear(out);
    url_parsed p;
    if (!url_parse(&p, u)) return;                 // no host to extract
    apx_str_assign(out, p.host.data ? p.host.data : "", p.host.len);
    if (util_starts_with(out->data, "www.")) {    // strip the prefix
        memmove(out->data, out->data + 4, out->len - 4);
        out->len -= 4;
        out->data[out->len] = '\0';
    }
    url_parsed_free(&p);
}

// builds a short "host › seg › seg" display string for a url
void url_breadcrumb(apx_str* out, const char* u) {
    apx_str_clear(out);
    url_parsed p;
    if (!url_parse(&p, u)) {                       // not a url, show raw text
        apx_str_append_c(out, u);
        return;
    }
    apx_str h = {0};                               // host without www.
    apx_str_assign(&h, p.host.data ? p.host.data : "", p.host.len);
    if (util_starts_with(h.data, "www.")) {        // strip the prefix
        memmove(h.data, h.data + 4, h.len - 4);
        h.len -= 4;
        h.data[h.len] = '\0';
    }
    apx_str path = {0};                            // path without trailing slashes
    apx_str_assign(&path, p.path.data ? p.path.data : "", p.path.len);
    while (util_ends_with(path.data, "/")) {       // drop trailing slashes
        if (path.len > 1) {
            path.len--;
            path.data[path.len] = '\0';
        } else
            break;                                 // keep a lone root slash
    }
    apx_str_vec segs = {0};                        // non-empty path segments
    {
        apx_str_vec raw = {0};
        util_split(&raw, path.data, '/');
        for (size_t i = 0; i < raw.n; i++) {
            if (raw.items[i].len == 0) continue;   // skip empty segments
            apx_str s = {0};
            apx_str_assign(&s, apx_cstr(&raw.items[i]), raw.items[i].len);
            apx_str_vec_push(&segs, s);
        }
        apx_str_vec_free(&raw);
    }
    apx_str_append_str(out, &h);                   // host comes first
    size_t shown = 0;
    for (size_t i = 0; i < segs.n && shown < 2; i++, shown++) {  // at most two segments
        apx_str s = {0};
        util_percent_decode(&s, segs.items[i].data, segs.items[i].len, false);
        if (s.len > 28) {                          // truncate long segments
            s.len = 27;
            s.data[s.len] = '\0';
            apx_str_append_c(&s, "\xE2\x80\xA6");  // append utf-8 ellipsis
        }
        apx_str_append_c(out, " \xE2\x80\xBA ");  // '›' separator
        apx_str_append_str(out, &s);
        apx_str_free(&s);
    }
    apx_str_vec_free(&segs);                       // free all scratch
    apx_str_free(&path);
    apx_str_free(&h);
    url_parsed_free(&p);
}