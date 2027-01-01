/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#include "context_brain.h"
#include "context_brain_ml.h"

#include <ctype.h>
#include <stddef.h>
#include <string.h>

static void cv_cb_lower_copy(const char *src, char *dst, size_t dst_cap) {
    size_t i = 0;
    if (!dst || dst_cap == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    while (src[i] && i + 1 < dst_cap) {
        dst[i] = (char)tolower((unsigned char)src[i]);
        i++;
    }
    dst[i] = '\0';
}

static int cv_cb_contains_any(const char *haystack, const char *const *needles, size_t count) {
    size_t i;
    if (!haystack || !haystack[0]) return 0;
    for (i = 0; i < count; i++) {
        if (strstr(haystack, needles[i]) != NULL) return 1;
    }
    return 0;
}

static int cv_cb_is_ambiguous_kw(const char *kw_lower) {
    static const char *const kAmbiguous[] = {
        "adult", "adults", "anatomy", "ass", "bare", "bed", "bikini",
        "boob", "boobs", "breast", "breasts", "breastfeed", "breastfeeding",
        "butt", "cervix", "chest", "cleavage", "condom", "erotic", "escort",
        "expose", "exposed", "fetish", "genital", "genitals", "groin", "hiv",
        "intimate", "intimacy", "kink", "latex", "lingerie", "master", "massage",
        "mature", "naked", "nipple", "nipples", "nsfw", "nude", "nudes", "nudity",
        "oral", "panties", "penis", "pregnant", "pregnancy", "prostate", "puberty",
        "r18", "reproductive", "sensual", "sex", "sexual", "sexuality", "sexy",
        "skin", "slave", "std", "sti", "strip", "stripped", "testicle", "thigh",
        "thighs", "topless", "underwear", "undress", "uterus", "vagina", "vulva"
    };
    size_t i;
    if (!kw_lower || !kw_lower[0]) return 0;
    for (i = 0; i < sizeof(kAmbiguous) / sizeof(kAmbiguous[0]); i++) {
        if (strcmp(kw_lower, kAmbiguous[i]) == 0) return 1;
    }
    return 0;
}

static int cv_cb_is_search_url(const char *url_lower) {
    static const char *const kSearchTokens[] = {
        "?q=", "&q=", "?query=", "&query=", "?p=", "&p=",
        "?search_query=", "&search_query=", "?wd=", "&wd="
    };
    return cv_cb_contains_any(url_lower, kSearchTokens, sizeof(kSearchTokens) / sizeof(kSearchTokens[0]));
}

static int cv_cb_has_unsafe_signal(const char *url_lower, const char *title_lower) {
    static const char *const kUnsafePaths[] = {
        "/nsfw", "/over18", "/r18", "/r-18", "/18+", "/xxx", "/porn",
        "/hentai", "/gonewild", "/onlyfans", "/leaks", "/nudes", "/camgirl"
    };
    static const char *const kUnsafeWords[] = {
        "18+", "21+", "onlyfans", "fansly", "chaturbate", "stripchat",
        "camgirl", "free porn", "leaked nudes", "mega link", "join vip",
        "vip channel", "sex tape", "hentai", "rule 34", "rule34",
        "gonewild", "porno", "sextape"
    };
    if (cv_cb_contains_any(url_lower, kUnsafePaths, sizeof(kUnsafePaths) / sizeof(kUnsafePaths[0]))) {
        return 1;
    }
    if (cv_cb_contains_any(title_lower, kUnsafeWords, sizeof(kUnsafeWords) / sizeof(kUnsafeWords[0]))) {
        return 1;
    }
    return 0;
}

static int cv_cb_is_dev_or_work_app(const char *app_lower) {
    static const char *const kDevApps[] = {
        "antigravity", "code", "vscode", "cursor", "xcode",
        "terminal", "iterm", "warp", "jetbrains", "intellij",
        "pycharm", "webstorm", "goland", "clion", "rider",
        "obsidian", "notion", "windsurf", "zed", "devenv",
        "powershell", "cmd.exe", "windowsterminal"
    };
    return cv_cb_contains_any(app_lower, kDevApps, sizeof(kDevApps) / sizeof(kDevApps[0]));
}

static int cv_cb_is_safe_host_or_title(const char *url_lower, const char *title_lower) {
    static const char *const kSafeDomains[] = {
        "wikipedia.org", "wikimedia.org", "britannica.com", "nih.gov",
        "ncbi.nlm.nih.gov", "mayoclinic.org", "clevelandclinic.org",
        "webmd.com", "nhs.uk", "who.int", "cdc.gov", "medlineplus.gov",
        "healthline.com", "github.com", "gitlab.com", "stackoverflow.com",
        "developer.mozilla.org", "developer.apple.com", "learn.microsoft.com",
        ".edu/", ".gov/", ".edu"
    };
    static const char *const kSafeTitles[] = {
        "wikipedia", "diagnosis", "treatment", "clinical", "cancer",
        "mammogram", "oncology", "anatomy", "biology", "medical",
        "healthcare", "doctor", "hospital", "university", "curriculum",
        "documentation", "repository", "pull request", "commit",
        "algorithm", "compiler", "unit test", "blocklist", "safesearch",
        "content filter", "contextbrain", "art history", "museum",
        "master branch", "slave node"
    };
    if (cv_cb_contains_any(url_lower, kSafeDomains, sizeof(kSafeDomains) / sizeof(kSafeDomains[0]))) {
        return 1;
    }
    if (cv_cb_contains_any(title_lower, kSafeTitles, sizeof(kSafeTitles) / sizeof(kSafeTitles[0]))) {
        return 1;
    }
    return 0;
}

int cv_context_brain_should_allow(
    const char *app_or_owner,
    const char *window_title,
    const char *url_or_empty,
    const char *matched_keyword
) {
    char kw_lower[128];
    char app_lower[256];
    char title_lower[1024];
    char url_lower[1024];

    cv_cb_lower_copy(matched_keyword, kw_lower, sizeof(kw_lower));
    if (!cv_cb_is_ambiguous_kw(kw_lower)) {
        return 0;
    }

    cv_cb_lower_copy(app_or_owner, app_lower, sizeof(app_lower));
    cv_cb_lower_copy(window_title, title_lower, sizeof(title_lower));
    cv_cb_lower_copy(url_or_empty, url_lower, sizeof(url_lower));

    if (cv_cb_is_search_url(url_lower)) {
        return 0;
    }
    if (cv_cb_has_unsafe_signal(url_lower, title_lower)) {
        return 0;
    }
    if (cv_cb_is_dev_or_work_app(app_lower)) {
        return 1;
    }
    if (cv_cb_is_safe_host_or_title(url_lower, title_lower)) {
        return 1;
    }
    return 0;
}

int cv_context_brain_evaluate_proactive(
    const char *app_or_owner,
    const char *window_title,
    const char *url_or_empty
) {
    char app_lower[256];
    char title_lower[1024];
    char url_lower[1024];

    cv_cb_lower_copy(app_or_owner, app_lower, sizeof(app_lower));
    cv_cb_lower_copy(window_title, title_lower, sizeof(title_lower));
    cv_cb_lower_copy(url_or_empty, url_lower, sizeof(url_lower));

    if (cv_cb_is_dev_or_work_app(app_lower) && !cv_cb_has_unsafe_signal(url_lower, title_lower)) {
        return 0;
    }
    if (cv_cb_is_safe_host_or_title(url_lower, title_lower) && !cv_cb_has_unsafe_signal(url_lower, title_lower)) {
        return 0;
    }
    if (cv_cb_has_unsafe_signal(url_lower, title_lower)) {
        return 1;
    }
    int feat_count = 0;
    double prob = cv_ml_score(url_or_empty ? url_or_empty : "", window_title ? window_title : "", "", &feat_count);
    if (feat_count >= 6 && prob >= CV_ML_THRESHOLD_BLOCK) {
        return 1;
    }
    return 0;
}
