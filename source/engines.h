// source/engines.h
// Implementation of Engines for Sinter Search
// https://github.com/is-nobody/sinter-search
// MIT license
#ifndef SINTER_ENGINES_H
#define SINTER_ENGINES_H

#include <stdbool.h>
#include <stddef.h>

#include "util.h"

// kinds of search an engine flow can run; web is the zero default so
// stack-zeroed outcomes keep meaning "plain web search"
typedef enum engines_kind {
    ENGINES_WEB = 0,    // organic web results
    ENGINES_IMAGES,     // image results with thumbnails
    ENGINES_VIDEOS      // video results with thumbnails and durations
} engines_kind;

// one organic web result extracted from a search engine page
typedef struct engines_web_result {
    apx_str title;                                 // result title
    apx_str url;                                   // target url after unwrapping
    apx_str display_url;                           // pretty url shown to the user
    apx_str snippet;                               // text snippet under the title
} engines_web_result;

// one image result extracted from an image search page
typedef struct engines_image_result {
    apx_str title;        // result title or alt text
    apx_str image_url;    // full-size image url
    apx_str thumb_url;    // thumbnail url for grid display
    apx_str page_url;     // page hosting the image
    int width;            // image width in px, 0 when unknown
    int height;           // image height in px, 0 when unknown
} engines_image_result;

// one video result extracted from a video search page
typedef struct engines_video_result {
    apx_str title;        // result title
    apx_str video_url;    // target url of the video itself
    apx_str thumb_url;    // thumbnail url for grid display
    apx_str page_url;     // page hosting the video
    apx_str duration;     // playing time, "h:mm:ss" style, empty when unknown
    apx_str publisher;    // site or channel that published the video
    int width;            // thumb width in px, 0 when unknown
    int height;           // thumb height in px, 0 when unknown
} engines_video_result;

// outcome of one engine search: status flags, diagnostics and collected results
typedef struct engines_outcome {
    bool ok;                                       // results were parsed
    bool blocked;                                  // bot wall was detected
    bool timeout;                                  // request timed out
    engines_kind kind;                             // which search kind produced this
    apx_str error;                                 // error message on failure
    apx_str engine_info;                          // status/size/elapsed diagnostics
    engines_web_result* web;                       // array of web results
    size_t web_n, web_cap;                         // used count and capacity
    engines_image_result* images;                  // array of image results
    size_t images_n, images_cap;                   // used count and capacity
    engines_video_result* videos;                  // array of video results
    size_t videos_n, videos_cap;                   // used count and capacity
} engines_outcome;

// resets a web result to an empty state
void engines_web_result_init(engines_web_result* r);
// frees all strings owned by a web result
void engines_web_result_free(engines_web_result* r);
// resets an image result to an empty state
void engines_image_result_init(engines_image_result* r);
// frees all strings owned by an image result
void engines_image_result_free(engines_image_result* r);
// resets a video result to an empty state
void engines_video_result_init(engines_video_result* r);
// frees all strings owned by a video result
void engines_video_result_free(engines_video_result* r);
// resets an outcome to an empty state
void engines_outcome_init(engines_outcome* o);
// frees an outcome and all three of its result arrays
void engines_outcome_free(engines_outcome* o);
// deep-copies an outcome, duplicating every web, image and video result
void engines_outcome_copy(engines_outcome* dst, const engines_outcome* src);
// returns the number of results the outcome kind carries
size_t engines_outcome_count(const engines_outcome* o);
// appends a web result, growing the array geometrically
void engines_outcome_push_web(engines_outcome* o, apx_str title, apx_str url, apx_str display_url,
                              apx_str snippet);
// appends an image result, growing the array geometrically
void engines_outcome_push_image(engines_outcome* o, apx_str title, apx_str image_url,
                                apx_str thumb_url, apx_str page_url, int width, int height);
// appends a video result, growing the array geometrically
void engines_outcome_push_video(engines_outcome* o, apx_str title, apx_str video_url,
                                apx_str thumb_url, apx_str page_url, apx_str duration,
                                apx_str publisher, int width, int height);

// returns the id list of all engines and sets *n to its length
const char* const* engines_ids(size_t* n);
// returns the id list of engines that ship an image flow, sets *n to its length
const char* const* engines_image_ids(size_t* n);
// true when the engine id has an image flow implemented
bool engines_supports_images(const char* engine_id);
// returns the id list of engines that ship a video flow, sets *n to its length
const char* const* engines_video_ids(size_t* n);
// true when the engine id has a video flow implemented
bool engines_supports_videos(const char* engine_id);

// runs one engine end to end, filling out with results or an error
void engines_search(engines_outcome* out, const char* engine_id, engines_kind kind,
                    const char* query, int timeout_ms);

// parses a captured html body offline for engine testing, no network use
void engines_parse_capture(engines_outcome* out, const char* engine_id, engines_kind kind,
                           const char* body);

// decodes known engine redirect wrappers into the destination url
void engines_unwrap_redirect(apx_str* out, const char* u);

// true when the url is a brave /go redirect wrapper
bool engines_is_brave_cloak(const char* u);

#endif
