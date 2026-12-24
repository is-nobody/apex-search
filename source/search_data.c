// source/search_data.c
// Implementation of Search Data for Sinter Search
// https://github.com/is-nobody/sinter-search
// MIT license

#include "search.h"

#include <stdlib.h>
#include <string.h>

#include "json.h"
#include "url.h"

// tier 1: privacy-friendly engines that usually answer fastest
static const char* const kTier0[] = {"brave", "duckduckgo", "startpage"};
// tier 2: the second fallback ring, independent indexes
static const char* const kTier1[] = {"qwant", "mojeek", "ecosia", "lilo", "yep"};
// tier 3: the big engines, given the longest window
static const char* const kTier2[] = {"google", "bing", "yandex", "yahoo"};

// fallback order: tier 1 fired first, tier 3 last
static const search_tier_info kTiers[] = {
    {kTier0, sizeof kTier0 / sizeof kTier0[0]},  // tier 1 engines
    {kTier1, sizeof kTier1 / sizeof kTier1[0]},  // tier 2 engines
    {kTier2, sizeof kTier2 / sizeof kTier2[0]},  // tier 3 engines
};
#define K_TIER_COUNT (sizeof kTiers / sizeof kTiers[0])  // number of tiers

// image tier 1: same fast ring, all three ship image flows
static const char* const kImageTier0[] = {"brave", "duckduckgo", "startpage"};
// image tier 2: qwant-family engines and ecosia; mojeek (thin image coverage)
// and yep (no image endpoint) never fire for images
static const char* const kImageTier1[] = {"qwant", "ecosia", "lilo"};
// image tier 3: the big engines, all with image endpoints
static const char* const kImageTier2[] = {"google", "bing", "yandex", "yahoo"};

// image fallback order mirrors the web tiers one to one
static const search_tier_info kImageTiers[] = {
    {kImageTier0, sizeof kImageTier0 / sizeof kImageTier0[0]},  // tier 1 engines
    {kImageTier1, sizeof kImageTier1 / sizeof kImageTier1[0]},  // tier 2 engines
    {kImageTier2, sizeof kImageTier2 / sizeof kImageTier2[0]},  // tier 3 engines
};
#define K_IMAGE_TIER_COUNT (sizeof kImageTiers / sizeof kImageTiers[0])  // tier count

// video tier 1: same fast ring, all three ship video flows
static const char* const kVideoTier0[] = {"brave", "duckduckgo", "startpage"};
// video tier 2: qwant-family engines and ecosia; mojeek (thin video coverage)
// and yep (no video endpoint) never fire for videos
static const char* const kVideoTier1[] = {"qwant", "ecosia", "lilo"};
// video tier 3: the big engines, all with video endpoints
static const char* const kVideoTier2[] = {"google", "bing", "yandex", "yahoo"};

// video fallback order mirrors the web tiers one to one
static const search_tier_info kVideoTiers[] = {
    {kVideoTier0, sizeof kVideoTier0 / sizeof kVideoTier0[0]},  // tier 1 engines
    {kVideoTier1, sizeof kVideoTier1 / sizeof kVideoTier1[0]},  // tier 2 engines
    {kVideoTier2, sizeof kVideoTier2 / sizeof kVideoTier2[0]},  // tier 3 engines
};
#define K_VIDEO_TIER_COUNT (sizeof kVideoTiers / sizeof kVideoTiers[0])  // tier count

// tier window units: tiers 1-2 get 1 unit, tier 3 gets 5
static const int kWindows[] = {1, 1, 5};
#define K_WINDOW_COUNT (sizeof kWindows / sizeof kWindows[0])  // number of windows

// return the static tier table and write the tier count
const search_tier_info* search_tiers(size_t* n_tiers) {
    *n_tiers = K_TIER_COUNT;
    return kTiers;
}

// return the static image tier table and write the tier count
const search_tier_info* search_image_tiers(size_t* n_tiers) {
    *n_tiers = K_IMAGE_TIER_COUNT;
    return kImageTiers;
}

// return the static video tier table and write the tier count
const search_tier_info* search_video_tiers(size_t* n_tiers) {
    *n_tiers = K_VIDEO_TIER_COUNT;
    return kVideoTiers;
}

// return the static per-tier window units and their count
const int* search_tier_windows(size_t* n) {
    *n = K_WINDOW_COUNT;
    return kWindows;
}

// zero an attempt record without freeing anything
void search_attempt_init(search_attempt* a) {
    memset(a, 0, sizeof *a);
}

// free the strings owned by an attempt record
void search_attempt_free(search_attempt* a) {
    apx_str_free(&a->engine);       // engine id
    apx_str_free(&a->reason);       // failure reason
    apx_str_free(&a->engine_info);  // engine details
}

// deep-copy an attempt record into a fresh destination
void search_attempt_copy(search_attempt* dst, const search_attempt* src) {
    search_attempt_init(dst);
    apx_str_assign(&dst->engine, apx_cstr(&src->engine), src->engine.len);
    dst->tier = src->tier;
    dst->ok = src->ok;
    apx_str_assign(&dst->reason, apx_cstr(&src->reason), src->reason.len);
    apx_str_assign(&dst->engine_info, apx_cstr(&src->engine_info), src->engine_info.len);
    dst->results = src->results;
    dst->elapsed_ms = src->elapsed_ms;  // every field is copied by value
}

// zero a result record without freeing anything
void search_result_init(search_result* r) {
    memset(r, 0, sizeof *r);
}

// free all storage owned by a result
void search_result_free(search_result* r) {
    apx_str_free(&r->engine);                                               // winning engine id
    apx_str_free(&r->error);                                                // error text
    for (size_t i = 0; i < r->web_n; i++) engines_web_result_free(&r->web[i]);  // each result
    free(r->web);
    for (size_t i = 0; i < r->images_n; i++) engines_image_result_free(&r->images[i]);  // each image
    free(r->images);
    for (size_t i = 0; i < r->videos_n; i++) engines_video_result_free(&r->videos[i]);  // each video
    free(r->videos);
    for (size_t i = 0; i < r->attempts_n; i++) search_attempt_free(&r->attempts[i]); // attempts
    free(r->attempts);
    r->web = NULL;  // result array is gone
    r->web_n = r->web_cap = 0;
    r->images = NULL;  // image array is gone
    r->images_n = r->images_cap = 0;
    r->videos = NULL;  // video array is gone
    r->videos_n = r->videos_cap = 0;
    r->attempts = NULL;  // attempt array is gone
    r->attempts_n = r->attempts_cap = 0;
}

// number of results the result kind carries
size_t search_result_count(const search_result* r) {
    if (r->kind == ENGINES_IMAGES) return r->images_n;    // image count
    if (r->kind == ENGINES_VIDEOS) return r->videos_n;    // video count
    return r->web_n;                                       // web count
}

// remove duplicate urls in place: canonicalize each url and keep the
// first occurrence; the input array is freed and replaced by the compacted one
void search_dedupe_web(engines_web_result** v, size_t* n) {
    engines_web_result* out = NULL;  // kept results
    size_t out_n = 0, out_cap = 0;
    apx_str* seen = NULL;  // canonical keys of kept results
    size_t seen_n = 0, seen_cap = 0;

    for (size_t i = 0; i < *n; i++) {
        apx_str key = {0};
        url_canonical_key(&key, apx_cstr(&(*v)[i].url));  // canonical form
        bool dup = false;
        if (key.len == 0) {
            dup = true;  // uncanonicalizable url, drop it
        } else {
            for (size_t k = 0; k < seen_n; k++) {  // scan kept keys
                if (strcmp(apx_cstr(&seen[k]), apx_cstr(&key)) == 0) {
                    dup = true;  // same canonical url seen before
                    break;
                }
            }
        }
        if (dup) {
            apx_str_free(&key);                 // not storing this key
            engines_web_result_free(&(*v)[i]);  // free the dropped result
            continue;
        }
        if (seen_n == seen_cap) {
            seen_cap = seen_cap ? seen_cap * 2 : 16;  // grow the key array
            seen = (apx_str*)realloc(seen, seen_cap * sizeof(apx_str));
            if (!seen) apx_oom();
        }
        seen[seen_n++] = key;  // remember the canonical key
        if (out_n == out_cap) {
            out_cap = out_cap ? out_cap * 2 : 16;  // grow the result array
            out = (engines_web_result*)realloc(out, out_cap * sizeof(engines_web_result));
            if (!out) apx_oom();
        }
        out[out_n++] = (*v)[i];  // keep the original result
    }
    for (size_t i = 0; i < seen_n; i++) apx_str_free(&seen[i]);  // release keys
    free(seen);
    free(*v);  // the old array is replaced
    *v = out;
    *n = out_n;  // count after dedupe
}

// remove duplicate image urls in place, keeping the first occurrence; the
// thumb or page url never identifies an image, the media url does
void search_dedupe_images(engines_image_result** v, size_t* n) {
    engines_image_result* out = NULL;  // kept results
    size_t out_n = 0, out_cap = 0;
    apx_str* seen = NULL;  // canonical keys of kept results
    size_t seen_n = 0, seen_cap = 0;

    for (size_t i = 0; i < *n; i++) {
        apx_str key = {0};
        url_canonical_key(&key, apx_cstr(&(*v)[i].image_url));  // canonical form
        bool dup = false;
        if (key.len == 0) {
            dup = true;  // uncanonicalizable url, drop it
        } else {
            for (size_t k = 0; k < seen_n; k++) {  // scan kept keys
                if (strcmp(apx_cstr(&seen[k]), apx_cstr(&key)) == 0) {
                    dup = true;  // same canonical image seen before
                    break;
                }
            }
        }
        if (dup) {
            apx_str_free(&key);                    // not storing this key
            engines_image_result_free(&(*v)[i]);  // free the dropped image
            continue;
        }
        if (seen_n == seen_cap) {
            seen_cap = seen_cap ? seen_cap * 2 : 16;  // grow the key array
            seen = (apx_str*)realloc(seen, seen_cap * sizeof(apx_str));
            if (!seen) apx_oom();
        }
        seen[seen_n++] = key;  // remember the canonical key
        if (out_n == out_cap) {
            out_cap = out_cap ? out_cap * 2 : 16;  // grow the image array
            out = (engines_image_result*)realloc(out, out_cap * sizeof(engines_image_result));
            if (!out) apx_oom();
        }
        out[out_n++] = (*v)[i];  // keep the original image
    }
    for (size_t i = 0; i < seen_n; i++) apx_str_free(&seen[i]);  // release keys
    free(seen);
    free(*v);  // the old array is replaced
    *v = out;
    *n = out_n;  // count after dedupe
}

// remove duplicate video urls in place, keeping the first occurrence; the
// thumb or page url never identifies a video, the target url does
void search_dedupe_videos(engines_video_result** v, size_t* n) {
    engines_video_result* out = NULL;  // kept results
    size_t out_n = 0, out_cap = 0;
    apx_str* seen = NULL;  // canonical keys of kept results
    size_t seen_n = 0, seen_cap = 0;

    for (size_t i = 0; i < *n; i++) {
        apx_str key = {0};
        url_canonical_key(&key, apx_cstr(&(*v)[i].video_url));  // canonical form
        bool dup = false;
        if (key.len == 0) {
            dup = true;  // uncanonicalizable url, drop it
        } else {
            for (size_t k = 0; k < seen_n; k++) {  // scan kept keys
                if (strcmp(apx_cstr(&seen[k]), apx_cstr(&key)) == 0) {
                    dup = true;  // same canonical video seen before
                    break;
                }
            }
        }
        if (dup) {
            apx_str_free(&key);                    // not storing this key
            engines_video_result_free(&(*v)[i]);  // free the dropped video
            continue;
        }
        if (seen_n == seen_cap) {
            seen_cap = seen_cap ? seen_cap * 2 : 16;  // grow the key array
            seen = (apx_str*)realloc(seen, seen_cap * sizeof(apx_str));
            if (!seen) apx_oom();
        }
        seen[seen_n++] = key;  // remember the canonical key
        if (out_n == out_cap) {
            out_cap = out_cap ? out_cap * 2 : 16;  // grow the video array
            out = (engines_video_result*)realloc(out, out_cap * sizeof(engines_video_result));
            if (!out) apx_oom();
        }
        out[out_n++] = (*v)[i];  // keep the original video
    }
    for (size_t i = 0; i < seen_n; i++) apx_str_free(&seen[i]);  // release keys
    free(seen);
    free(*v);  // the old array is replaced
    *v = out;
    *n = out_n;  // count after dedupe
}

// serialize the attempt trace as a json array
static void attempts_json(apx_str* out, const search_result* r) {
    apx_str_append_ch(out, '[');
    for (size_t i = 0; i < r->attempts_n; i++) {
        if (i) apx_str_append_ch(out, ',');  // comma between items
        search_attempt_json(out, &r->attempts[i]);
    }
    apx_str_append_ch(out, ']');
}

// serialize one attempt as a flat json object
void search_attempt_json(apx_str* out, const search_attempt* a) {
    apx_str_append_c(out, "{\"engine\":\"");
    json_escape(out, apx_cstr(&a->engine));  // escaped engine id
    apx_str_append_c(out, "\",\"tier\":");
    apx_str_append_int(out, a->tier);  // 1-based tier number
    apx_str_append_c(out, ",\"ok\":");
    apx_str_append_c(out, a->ok ? "true" : "false");
    apx_str_append_c(out, ",\"results\":");
    apx_str_append_int(out, (long long)a->results);  // parsed result count
    apx_str_append_c(out, ",\"elapsed_ms\":");
    apx_str_append_int(out, (long long)a->elapsed_ms);  // duration in ms
    apx_str_append_c(out, ",\"reason\":\"");
    json_escape(out, apx_cstr(&a->reason));  // failure reason
    apx_str_append_c(out, "\",\"info\":\"");
    json_escape(out, apx_cstr(&a->engine_info));  // engine details
    apx_str_append_c(out, "\"}");
}

// serialize a whole search result to json, honoring limit and with_attempts
void search_result_json(apx_str* out, const char* query, const search_result* r, int limit,
                        bool with_attempts) {
    apx_str_clear(out);
    if (!r->ok) {  // failure envelope with the error text
        apx_str_append_c(out, "{\"ok\":false,\"error\":\"");
        json_escape(out, r->error.len ? apx_cstr(&r->error) : "no results");
        apx_str_append_c(out, "\"");
        if (with_attempts) {  // attach the attempt trace
            apx_str_append_c(out, ",\"attempts\":");
            attempts_json(out, r);
        }
        apx_str_append_c(out, "}");
        return;
    }
    apx_str_append_c(out, "{\"ok\":true,\"query\":\"");  // success envelope
    json_escape(out, query);
    apx_str_append_c(out, "\",\"kind\":\"");
    if (r->kind == ENGINES_IMAGES) apx_str_append_c(out, "images");       // image kind
    else if (r->kind == ENGINES_VIDEOS) apx_str_append_c(out, "videos");  // video kind
    else apx_str_append_c(out, "web");                                    // web kind
    apx_str_append_c(out, "\",\"engine\":\"");
    json_escape(out, apx_cstr(&r->engine));  // winning engine
    apx_str_append_c(out, "\",\"tier\":");
    apx_str_append_int(out, r->tier);  // tier the winner ran in
    apx_str_append_c(out, ",\"elapsed_ms\":");
    apx_str_append_int(out, (long long)r->total_elapsed_ms);  // wall time
    apx_str_append_c(out, ",\"results\":[");
    int n = 0;
    if (r->kind == ENGINES_IMAGES) {  // image items carry their own shape
        for (size_t i = 0; i < r->images_n; i++) {
            if (n++ >= limit) break;                 // honor the result limit
            if (n > 1) apx_str_append_ch(out, ',');  // comma between items
            apx_str_append_c(out, "{\"type\":\"image\",\"title\":\"");
            json_escape(out, apx_cstr(&r->images[i].title));  // image title
            apx_str_append_c(out, "\",\"image_url\":\"");
            json_escape(out, apx_cstr(&r->images[i].image_url));  // full image
            apx_str_append_c(out, "\",\"thumb_url\":\"");
            json_escape(out, apx_cstr(&r->images[i].thumb_url));  // thumbnail
            apx_str_append_c(out, "\",\"page_url\":\"");
            json_escape(out, apx_cstr(&r->images[i].page_url));  // source page
            apx_str_append_c(out, "\",\"width\":");
            apx_str_append_int(out, r->images[i].width);  // pixel width
            apx_str_append_c(out, ",\"height\":");
            apx_str_append_int(out, r->images[i].height);  // pixel height
            apx_str_append_c(out, "}");
        }
    } else if (r->kind == ENGINES_VIDEOS) {  // video items carry their own shape
        for (size_t i = 0; i < r->videos_n; i++) {
            if (n++ >= limit) break;                 // honor the result limit
            if (n > 1) apx_str_append_ch(out, ',');  // comma between items
            apx_str_append_c(out, "{\"type\":\"video\",\"title\":\"");
            json_escape(out, apx_cstr(&r->videos[i].title));  // video title
            apx_str_append_c(out, "\",\"video_url\":\"");
            json_escape(out, apx_cstr(&r->videos[i].video_url));  // video target
            apx_str_append_c(out, "\",\"thumb_url\":\"");
            json_escape(out, apx_cstr(&r->videos[i].thumb_url));  // poster
            apx_str_append_c(out, "\",\"page_url\":\"");
            json_escape(out, apx_cstr(&r->videos[i].page_url));  // watch page
            apx_str_append_c(out, "\",\"duration\":\"");
            json_escape(out, apx_cstr(&r->videos[i].duration));  // clock text
            apx_str_append_c(out, "\",\"publisher\":\"");
            json_escape(out, apx_cstr(&r->videos[i].publisher));  // channel
            apx_str_append_c(out, "\",\"width\":");
            apx_str_append_int(out, r->videos[i].width);  // pixel width
            apx_str_append_c(out, ",\"height\":");
            apx_str_append_int(out, r->videos[i].height);  // pixel height
            apx_str_append_c(out, "}");
        }
    } else {
        for (size_t i = 0; i < r->web_n; i++) {
            if (n++ >= limit) break;                 // honor the result limit
            if (n > 1) apx_str_append_ch(out, ',');  // comma between items
            apx_str_append_c(out, "{\"type\":\"web\",\"title\":\"");
            json_escape(out, apx_cstr(&r->web[i].title));  // result title
            apx_str_append_c(out, "\",\"url\":\"");
            json_escape(out, apx_cstr(&r->web[i].url));  // result url
            apx_str_append_c(out, "\",\"display_url\":\"");
            json_escape(out, apx_cstr(&r->web[i].display_url));  // display url
            apx_str_append_c(out, "\",\"description\":\"");
            json_escape(out, apx_cstr(&r->web[i].snippet));  // snippet
            apx_str_append_c(out, "\"}");
        }
    }
    apx_str_append_c(out, "]");
    if (with_attempts) {  // attach the attempt trace
        apx_str_append_c(out, ",\"attempts\":");
        attempts_json(out, r);
    }
    apx_str_append_c(out, "}");
}
