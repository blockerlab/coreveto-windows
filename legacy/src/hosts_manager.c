/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#include "hosts_manager.h"
#include "platform_compat.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BEGIN_MARKER "# BEGIN COREVETO MANAGED SECTION"
#define END_MARKER   "# END COREVETO MANAGED SECTION"

static int strip_managed_section(const char *src, char *out, size_t out_cap) {
    const char *b = strstr(src, BEGIN_MARKER);
    if (!b) {
        int n = snprintf(out, out_cap, "%s", src);
        return (n >= 0 && (size_t)n < out_cap);
    }
    const char *e = strstr(b, END_MARKER);
    size_t pre = (size_t)(b - src);
    if (pre >= out_cap) return 0;
    memcpy(out, src, pre);
    out[pre] = '\0';
    if (e) {
        e += strlen(END_MARKER);
        while (*e == '\r' || *e == '\n') e++;
        size_t rest = strlen(e);
        if (pre + rest + 1 < out_cap) memcpy(out + pre, e, rest + 1);
    }
    return 1;
}

int cv_hosts_apply(const cv_policy_t *policy, const cv_blocklist_t *bl) {
    wchar_t path[MAX_PATH];
    if (!cv_get_hosts_path_w(path, MAX_PATH)) return 0;
    SetFileAttributesW(path, FILE_ATTRIBUTE_NORMAL);
    cv_apply_admin_system_acl_w(path, 0);

    size_t len = 0;
    char *orig = cv_read_file_all_w(path, &len);
    size_t cap = (orig ? len : 0) + 16384 + (bl ? bl->blocked_domains.count * 40 : 0);
    if (cap > 4 * 1024 * 1024) cap = 4 * 1024 * 1024;
    char *out = (char *)malloc(cap);
    if (!out) { free(orig); return 0; }
    out[0] = '\0';

    if (orig) {
        strip_managed_section(orig, out, cap);
        free(orig);
    } else {
        snprintf(out, cap, "127.0.0.1 localhost\r\n");
    }

    size_t pos = strlen(out);
    if (pos > 0 && out[pos - 1] != '\n' && pos + 2 < cap) {
        out[pos++] = '\r'; out[pos++] = '\n'; out[pos] = '\0';
    }
    pos += (size_t)snprintf(out + pos, cap - pos, "%s\r\n", BEGIN_MARKER);

    if (policy && policy->safe_search_enabled) {
        pos += (size_t)snprintf(out + pos, cap - pos,
            "216.239.38.120 www.google.com google.com\r\n"
            "204.79.197.220 www.bing.com bing.com\r\n"
            "52.142.124.215 duckduckgo.com www.duckduckgo.com\r\n");
    }
    if (policy && policy->youtube_restricted_mode > 0) {
        const char *yt_ip = (policy->youtube_restricted_mode == 2) ? "216.239.38.120" : "216.239.38.119";
        pos += (size_t)snprintf(out + pos, cap - pos,
            "%s www.youtube.com youtube.com m.youtube.com youtubei.googleapis.com www.youtube-nocookie.com\r\n",
            yt_ip);
    }

    /* Cap hosts mirror to keep Windows DNS Client responsive on low-RAM XP machines */
    if (bl && bl->blocked_domains.keys) {
        size_t emitted = 0;
        for (size_t i = 0; i < bl->blocked_domains.cap && emitted < 4000 && pos + 96 < cap; i++) {
            const char *d = bl->blocked_domains.keys[i];
            if (!d) continue;
            if (cv_strset_contains(&bl->allowed_domains, d)) continue;
            pos += (size_t)snprintf(out + pos, cap - pos, "0.0.0.0 %s\r\n", d);
            emitted++;
        }
    }
    pos += (size_t)snprintf(out + pos, cap - pos, "%s\r\n", END_MARKER);

    int ok = cv_write_file_atomic_w(path, out, pos);
    free(out);
    if (ok) {
        cv_apply_admin_system_acl_w(path, 1);
        SetFileAttributesW(path, FILE_ATTRIBUTE_READONLY);
    }
    return ok;
}

int cv_hosts_remove(void) {
    wchar_t path[MAX_PATH];
    if (!cv_get_hosts_path_w(path, MAX_PATH)) return 0;
    SetFileAttributesW(path, FILE_ATTRIBUTE_NORMAL);
    cv_apply_admin_system_acl_w(path, 0);
    size_t len = 0;
    char *orig = cv_read_file_all_w(path, &len);
    if (!orig) return 1;
    char *out = (char *)malloc(len + 16);
    if (!out) { free(orig); return 0; }
    strip_managed_section(orig, out, len + 16);
    free(orig);
    int ok = cv_write_file_atomic_w(path, out, strlen(out));
    free(out);
    return ok;
}
