/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef COREVETO_BLOCKLIST_H
#define COREVETO_BLOCKLIST_H

#include <stddef.h>
#include <stdint.h>

typedef struct cv_strset {
    char **keys;
    size_t cap;
    size_t count;
} cv_strset_t;

typedef struct cv_blocklist {
    cv_strset_t blocked_domains;
    cv_strset_t allowed_domains;
    cv_strset_t doh_bypass_domains;
    int block_doh_bypass_domains;
} cv_blocklist_t;

void cv_strset_init(cv_strset_t *s);
void cv_strset_free(cv_strset_t *s);
void cv_strset_clear(cv_strset_t *s);
int cv_strset_add(cv_strset_t *s, const char *str);
int cv_strset_contains(const cv_strset_t *s, const char *str);

void cv_blocklist_init(cv_blocklist_t *bl);
void cv_blocklist_free(cv_blocklist_t *bl);
void cv_blocklist_clear_rules(cv_blocklist_t *bl);

/* Normalizes a domain or URL line and adds it to blocked or allowed set. */
int cv_blocklist_add_domain(cv_blocklist_t *bl, const char *raw, int is_allow);

/* Parses plain-text domain list or hosts-file lines. Returns number of entries added. */
size_t cv_blocklist_load_text(cv_blocklist_t *bl, const char *text, size_t len, int is_allow);

/* Checks allowlist first (exact or parent), then blocked set + DoH bypass domains. */
int cv_blocklist_is_blocked(const cv_blocklist_t *bl, const char *domain);

#endif /* COREVETO_BLOCKLIST_H */
