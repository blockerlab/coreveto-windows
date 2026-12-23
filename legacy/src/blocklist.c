/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#include "blocklist.h"
#include <stdlib.h>
#include <string.h>

static const char *const SHARED_DOH_HOSTS[] = {
    "doh.cleanbrowsing.org",
    "dns.nextdns.io",
    "freedns.controld.com",
    "dns.controld.com",
    "cloudflare-dns.com",
    "dns.google",
    "dns.quad9.net",
    "dns9.quad9.net",
    "dns10.quad9.net",
    "dns11.quad9.net",
    "doh.mullvad.net",
};

static uint64_t fnv1a(const char *s) {
    uint64_t h = 14695981039346656037ULL;
    while (*s) {
        h ^= (unsigned char)*s++;
        h *= 1099511628211ULL;
    }
    return h;
}

void cv_strset_init(cv_strset_t *s) {
    s->keys = NULL;
    s->cap = 0;
    s->count = 0;
}

void cv_strset_free(cv_strset_t *s) {
    if (s->keys) {
        for (size_t i = 0; i < s->cap; i++) free(s->keys[i]);
        free(s->keys);
    }
    s->keys = NULL;
    s->cap = 0;
    s->count = 0;
}

void cv_strset_clear(cv_strset_t *s) {
    if (!s->keys) return;
    for (size_t i = 0; i < s->cap; i++) {
        free(s->keys[i]);
        s->keys[i] = NULL;
    }
    s->count = 0;
}

static int strset_grow(cv_strset_t *s) {
    size_t ncap = s->cap ? s->cap * 2 : 64;
    char **nkeys = (char **)calloc(ncap, sizeof(char *));
    if (!nkeys) return 0;
    for (size_t i = 0; i < s->cap; i++) {
        if (!s->keys[i]) continue;
        size_t idx = (size_t)(fnv1a(s->keys[i]) & (ncap - 1));
        while (nkeys[idx]) idx = (idx + 1) & (ncap - 1);
        nkeys[idx] = s->keys[i];
    }
    free(s->keys);
    s->keys = nkeys;
    s->cap = ncap;
    return 1;
}

int cv_strset_add(cv_strset_t *s, const char *str) {
    if (!str || !str[0]) return 0;
    if (s->cap == 0 || (s->count + 1) * 10 >= s->cap * 7) {
        if (!strset_grow(s)) return 0;
    }
    size_t idx = (size_t)(fnv1a(str) & (s->cap - 1));
    while (s->keys[idx]) {
        if (strcmp(s->keys[idx], str) == 0) return 0;
        idx = (idx + 1) & (s->cap - 1);
    }
    size_t len = strlen(str);
    char *dup = (char *)malloc(len + 1);
    if (!dup) return 0;
    memcpy(dup, str, len + 1);
    s->keys[idx] = dup;
    s->count++;
    return 1;
}

int cv_strset_contains(const cv_strset_t *s, const char *str) {
    if (!s->keys || s->cap == 0 || !str || !str[0]) return 0;
    size_t idx = (size_t)(fnv1a(str) & (s->cap - 1));
    while (s->keys[idx]) {
        if (strcmp(s->keys[idx], str) == 0) return 1;
        idx = (idx + 1) & (s->cap - 1);
    }
    return 0;
}

static int normalize_domain(const char *raw, char *out, size_t out_cap) {
    if (!raw || !out || out_cap < 4) return 0;
    while (*raw == ' ' || *raw == '\t' || *raw == '\r' || *raw == '\n') raw++;
    if (!*raw || *raw == '#') return 0;
    /* Skip hosts-file leading IP (0.0.0.0 or 127.0.0.1) */
    if (strncmp(raw, "0.0.0.0", 7) == 0 && (raw[7] == ' ' || raw[7] == '\t')) raw += 7;
    else if (strncmp(raw, "127.0.0.1", 9) == 0 && (raw[9] == ' ' || raw[9] == '\t')) raw += 9;
    while (*raw == ' ' || *raw == '\t') raw++;
    if (strncmp(raw, "http://", 7) == 0) raw += 7;
    else if (strncmp(raw, "https://", 8) == 0) raw += 8;
    if (strncmp(raw, "*.", 2) == 0) raw += 2;
    else if (strncmp(raw, ".", 1) == 0) raw += 1;
    size_t o = 0;
    while (*raw && *raw != '/' && *raw != '?' && *raw != '#' && *raw != ':' &&
           *raw != ' ' && *raw != '\t' && *raw != '\r' && *raw != '\n') {
        char c = *raw++;
        if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
        if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.') {
            if (o + 1 >= out_cap) return 0;
            out[o++] = c;
        } else {
            return 0;
        }
    }
    while (o > 0 && out[o - 1] == '.') o--;
    out[o] = '\0';
    if (o < 3 || !strchr(out, '.')) return 0;
    if (strcmp(out, "localhost") == 0) return 0;
    return 1;
}

void cv_blocklist_init(cv_blocklist_t *bl) {
    cv_strset_init(&bl->blocked_domains);
    cv_strset_init(&bl->allowed_domains);
    cv_strset_init(&bl->doh_bypass_domains);
    bl->block_doh_bypass_domains = 1;
    for (size_t i = 0; i < sizeof(SHARED_DOH_HOSTS) / sizeof(SHARED_DOH_HOSTS[0]); i++) {
        cv_strset_add(&bl->doh_bypass_domains, SHARED_DOH_HOSTS[i]);
    }
}

void cv_blocklist_free(cv_blocklist_t *bl) {
    cv_strset_free(&bl->blocked_domains);
    cv_strset_free(&bl->allowed_domains);
    cv_strset_free(&bl->doh_bypass_domains);
}

void cv_blocklist_clear_rules(cv_blocklist_t *bl) {
    cv_strset_clear(&bl->blocked_domains);
    cv_strset_clear(&bl->allowed_domains);
}

int cv_blocklist_add_domain(cv_blocklist_t *bl, const char *raw, int is_allow) {
    char norm[256];
    if (!normalize_domain(raw, norm, sizeof(norm))) return 0;
    return cv_strset_add(is_allow ? &bl->allowed_domains : &bl->blocked_domains, norm);
}

size_t cv_blocklist_load_text(cv_blocklist_t *bl, const char *text, size_t len, int is_allow) {
    size_t added = 0, pos = 0;
    char line[512];
    while (pos < len) {
        size_t l = 0;
        while (pos < len && text[pos] != '\n') {
            if (text[pos] != '\r' && l + 1 < sizeof(line)) line[l++] = text[pos];
            pos++;
        }
        if (pos < len && text[pos] == '\n') pos++;
        line[l] = '\0';
        added += (size_t)cv_blocklist_add_domain(bl, line, is_allow);
    }
    return added;
}

static int set_matches_domain_or_parent(const cv_strset_t *s, const char *domain) {
    const char *p = domain;
    while (p && *p) {
        if (cv_strset_contains(s, p)) return 1;
        const char *dot = strchr(p, '.');
        if (!dot) break;
        p = dot + 1;
    }
    return 0;
}

int cv_blocklist_is_blocked(const cv_blocklist_t *bl, const char *domain) {
    char norm[256];
    if (!bl || !normalize_domain(domain, norm, sizeof(norm))) return 0;
    if (set_matches_domain_or_parent(&bl->allowed_domains, norm)) return 0;
    if (set_matches_domain_or_parent(&bl->blocked_domains, norm)) return 1;
    if (bl->block_doh_bypass_domains && set_matches_domain_or_parent(&bl->doh_bypass_domains, norm)) return 1;
    return 0;
}
