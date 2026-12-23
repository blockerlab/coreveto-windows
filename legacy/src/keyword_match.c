/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#include "keyword_match.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void list_init(cv_keyword_list_t *l) { l->items = NULL; l->count = 0; l->cap = 0; }
static void list_free(cv_keyword_list_t *l) {
    for (size_t i = 0; i < l->count; i++) free(l->items[i]);
    free(l->items);
    list_init(l);
}
static void list_clear(cv_keyword_list_t *l) {
    for (size_t i = 0; i < l->count; i++) free(l->items[i]);
    l->count = 0;
}
static int list_add(cv_keyword_list_t *l, const char *s) {
    if (!s || !s[0]) return 0;
    for (size_t i = 0; i < l->count; i++) {
        if (strcmp(l->items[i], s) == 0) return 0;
    }
    if (l->count == l->cap) {
        size_t ncap = l->cap ? l->cap * 2 : 32;
        char **ni = (char **)realloc(l->items, ncap * sizeof(char *));
        if (!ni) return 0;
        l->items = ni;
        l->cap = ncap;
    }
    size_t len = strlen(s);
    char *dup = (char *)malloc(len + 1);
    if (!dup) return 0;
    memcpy(dup, s, len + 1);
    l->items[l->count++] = dup;
    return 1;
}

void cv_kw_init(cv_keyword_matcher_t *m) {
    list_init(&m->keywords);
    list_init(&m->substrings);
    list_init(&m->ignored);
}

void cv_kw_free(cv_keyword_matcher_t *m) {
    list_free(&m->keywords);
    list_free(&m->substrings);
    list_free(&m->ignored);
}

void cv_kw_clear(cv_keyword_matcher_t *m) {
    list_clear(&m->keywords);
    list_clear(&m->substrings);
    list_clear(&m->ignored);
}

static int is_alnum_ascii(char c) {
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
}

void cv_kw_normalize(const char *input, char *out, size_t out_cap) {
    size_t o = 0;
    const unsigned char *p = (const unsigned char *)input;
    if (!out || out_cap == 0) return;
    if (!input) { out[0] = '\0'; return; }
    while (*p && o + 1 < out_cap) {
        /* Skip UTF-8 zero-width space/joiners (E2 80 8B..8D) and BOM (EF BB BF) */
        if (p[0] == 0xE2 && p[1] == 0x80 && (p[2] >= 0x8B && p[2] <= 0x8D)) { p += 3; continue; }
        if (p[0] == 0xEF && p[1] == 0xBB && p[2] == 0xBF) { p += 3; continue; }
        unsigned char c = *p++;
        if (c >= 'A' && c <= 'Z') c = (unsigned char)(c + 32);
        out[o++] = (char)c;
    }
    out[o] = '\0';
}

int cv_kw_add_keyword(cv_keyword_matcher_t *m, const char *kw) {
    char norm[160];
    if (!kw || !*kw) return 0;
    cv_kw_normalize(kw, norm, sizeof(norm));
    size_t len = strlen(norm);
    while (len > 0 && (norm[len - 1] == ' ' || norm[len - 1] == '\t' || norm[len - 1] == '\r' || norm[len - 1] == '\n'))
        norm[--len] = '\0';
    if (len < 3) return 0;
    return list_add(&m->keywords, norm);
}

int cv_kw_add_substring(cv_keyword_matcher_t *m, const char *sub) {
    char norm[160];
    if (!sub || !*sub) return 0;
    cv_kw_normalize(sub, norm, sizeof(norm));
    size_t len = strlen(norm);
    while (len > 0 && (norm[len - 1] == ' ' || norm[len - 1] == '\t' || norm[len - 1] == '\r' || norm[len - 1] == '\n'))
        norm[--len] = '\0';
    if (len < 4) return 0;
    return list_add(&m->substrings, norm);
}

int cv_kw_add_ignored(cv_keyword_matcher_t *m, const char *ign) {
    char norm[160];
    if (!ign || !*ign) return 0;
    cv_kw_normalize(ign, norm, sizeof(norm));
    return list_add(&m->ignored, norm);
}

size_t cv_kw_load_lines(cv_keyword_matcher_t *m, const char *text, size_t len, int is_substring) {
    size_t added = 0, pos = 0;
    char line[256];
    while (pos < len) {
        size_t l = 0;
        while (pos < len && text[pos] != '\n') {
            if (text[pos] != '\r' && l + 1 < sizeof(line)) line[l++] = text[pos];
            pos++;
        }
        if (pos < len && text[pos] == '\n') pos++;
        line[l] = '\0';
        const char *s = line;
        while (*s == ' ' || *s == '\t') s++;
        if (!*s || *s == '#') continue;
        added += (size_t)(is_substring ? cv_kw_add_substring(m, s) : cv_kw_add_keyword(m, s));
    }
    return added;
}

static int is_ignored(const cv_keyword_matcher_t *m, const char *term) {
    for (size_t i = 0; i < m->ignored.count; i++) {
        if (strcmp(m->ignored.items[i], term) == 0) return 1;
    }
    return 0;
}

int cv_kw_match(const cv_keyword_matcher_t *m, const char *text, char *matched_buf, size_t matched_cap) {
    char norm[1024];
    if (!m || !text || !text[0]) return 0;
    cv_kw_normalize(text, norm, sizeof(norm));
    size_t nlen = strlen(norm);

    for (size_t i = 0; i < m->substrings.count; i++) {
        const char *sub = m->substrings.items[i];
        if (is_ignored(m, sub)) continue;
        if (strstr(norm, sub)) {
            if (matched_buf && matched_cap) snprintf(matched_buf, matched_cap, "%s", sub);
            return 1;
        }
    }

    for (size_t i = 0; i < m->keywords.count; i++) {
        const char *kw = m->keywords.items[i];
        size_t klen = strlen(kw);
        if (is_ignored(m, kw)) continue;
        const char *hit = norm;
        while ((hit = strstr(hit, kw)) != NULL) {
            int left_ok = (hit == norm) || !is_alnum_ascii(hit[-1]);
            int right_ok = ((size_t)(hit - norm) + klen >= nlen) || !is_alnum_ascii(hit[klen]);
            if (left_ok && right_ok) {
                if (matched_buf && matched_cap) snprintf(matched_buf, matched_cap, "%s", kw);
                return 1;
            }
            hit += 1;
        }
    }
    return 0;
}
