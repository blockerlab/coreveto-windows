/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef COREVETO_KEYWORD_MATCH_H
#define COREVETO_KEYWORD_MATCH_H

#include <stddef.h>

typedef struct cv_keyword_list {
    char **items;
    size_t count;
    size_t cap;
} cv_keyword_list_t;

typedef struct cv_keyword_matcher {
    cv_keyword_list_t keywords;
    cv_keyword_list_t substrings;
    cv_keyword_list_t ignored;
} cv_keyword_matcher_t;

void cv_kw_init(cv_keyword_matcher_t *m);
void cv_kw_free(cv_keyword_matcher_t *m);
void cv_kw_clear(cv_keyword_matcher_t *m);

/* Strips zero-width UTF-8 characters (U+200B..U+200D, U+FEFF), folds ASCII case. */
void cv_kw_normalize(const char *input, char *out, size_t out_cap);

int cv_kw_add_keyword(cv_keyword_matcher_t *m, const char *kw);
int cv_kw_add_substring(cv_keyword_matcher_t *m, const char *sub);
int cv_kw_add_ignored(cv_keyword_matcher_t *m, const char *ign);
size_t cv_kw_load_lines(cv_keyword_matcher_t *m, const char *text, size_t len, int is_substring);

/* Returns 1 and writes matched term into matched_buf if blocked; 0 otherwise. */
int cv_kw_match(const cv_keyword_matcher_t *m, const char *text, char *matched_buf, size_t matched_cap);

#endif /* COREVETO_KEYWORD_MATCH_H */
