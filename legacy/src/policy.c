/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#include "policy.h"
#include <mbedtls/sha256.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *const DISTRACTION_PRESET_IDS[CV_PRESET_COUNT] = {
    "youtubeShorts",
    "youtubeHomeFeed",
    "youtubeSidebarAndEndScreens",
    "youtubeComments",
    "instagramReelsAndExplore",
    "facebookFeedAndReels",
    "redditHomeFeed",
    "xTwitterHomeFeed",
    "linkedInFeed",
};

const char *cv_distraction_preset_id(int index) {
    if (index < 0 || index >= CV_PRESET_COUNT) return "";
    return DISTRACTION_PRESET_IDS[index];
}

static void hex_encode(const uint8_t *in, size_t len, char *out) {
    static const char *H = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[i * 2] = H[(in[i] >> 4) & 0xF];
        out[i * 2 + 1] = H[in[i] & 0xF];
    }
    out[len * 2] = '\0';
}

static int hex_decode(const char *in, uint8_t *out, size_t out_len) {
    for (size_t i = 0; i < out_len; i++) {
        unsigned int byte = 0;
        if (sscanf(in + i * 2, "%2x", &byte) != 1) return 0;
        out[i] = (uint8_t)byte;
    }
    return 1;
}

static int ct_equal(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;
}

static char cv_lower_ch(char c) {
    return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
}

static int str_eq_ci(const char *a, const char *b) {
    while (*a && *b) {
        if (cv_lower_ch(*a) != cv_lower_ch(*b)) return 0;
        a++; b++;
    }
    return *a == *b;
}

static int append_str(char *buf, size_t cap, size_t *pos, const char *s) {
    size_t slen = strlen(s);
    if (*pos + slen >= cap) return 0;
    memcpy(buf + *pos, s, slen);
    *pos += slen;
    buf[*pos] = '\0';
    return 1;
}

static int append_json_escaped(char *buf, size_t cap, size_t *pos, const char *s) {
    if (!append_str(buf, cap, pos, "\"")) return 0;
    for (const char *p = s; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (c == '"' || c == '\\') {
            if (*pos + 2 >= cap) return 0;
            buf[(*pos)++] = '\\';
            buf[(*pos)++] = (char)c;
        } else if (c == '\n') {
            if (!append_str(buf, cap, pos, "\\n")) return 0;
        } else if (c == '\r') {
            if (!append_str(buf, cap, pos, "\\r")) return 0;
        } else if (c == '\t') {
            if (!append_str(buf, cap, pos, "\\t")) return 0;
        } else if (c >= 0x20) {
            if (*pos + 1 >= cap) return 0;
            buf[(*pos)++] = (char)c;
        }
    }
    return append_str(buf, cap, pos, "\"");
}

static int append_xml_escaped(char *buf, size_t cap, size_t *pos, const char *s) {
    for (const char *p = s; *p; p++) {
        if (*p == '&') { if (!append_str(buf, cap, pos, "&amp;")) return 0; }
        else if (*p == '<') { if (!append_str(buf, cap, pos, "&lt;")) return 0; }
        else if (*p == '>') { if (!append_str(buf, cap, pos, "&gt;")) return 0; }
        else if (*p == '"') { if (!append_str(buf, cap, pos, "&quot;")) return 0; }
        else if (*p == '\'') { if (!append_str(buf, cap, pos, "&apos;")) return 0; }
        else if ((unsigned char)*p >= 0x20) {
            if (*pos + 1 >= cap) return 0;
            buf[(*pos)++] = *p;
            buf[*pos] = '\0';
        }
    }
    return 1;
}

static const char *trim_token(char *tok) {
    while (*tok == ' ' || *tok == '\t' || *tok == '\r' || *tok == '\n') tok++;
    size_t l = strlen(tok);
    while (l > 0 && (tok[l - 1] == ' ' || tok[l - 1] == '\t' || tok[l - 1] == '\r' || tok[l - 1] == '\n')) {
        tok[--l] = '\0';
    }
    return tok;
}

static void sanitize_block_page_style(char out[16], const char *val) {
    if (val && strcmp(val, "simple") == 0) snprintf(out, 16, "simple");
    else if (val && strcmp(val, "blank") == 0) snprintf(out, 16, "blank");
    else snprintf(out, 16, "standard");
}

static int is_valid_media_action(const char *action) {
    return strcmp(action, "blockMedia") == 0 ||
           strcmp(action, "blockImagesOnly") == 0 ||
           strcmp(action, "blockVideoAndAudio") == 0 ||
           strcmp(action, "allowMedia") == 0 ||
           strcmp(action, "blotSelectors") == 0;
}

static void replace_newlines_with_semi(char *s) {
    for (; *s; s++) {
        if (*s == '\r' || *s == '\n') *s = ';';
    }
}

void cv_policy_set_defaults(cv_policy_t *p) {
    memset(p, 0, sizeof(*p));
    p->dns_enabled = 1;
    snprintf(p->doh_provider_id, sizeof(p->doh_provider_id), "cleanbrowsing-family");
    p->firewall_lock_enabled = 1;
    p->safe_search_enabled = 1;
    p->youtube_restricted_mode = 1;
    p->remote_lists_enabled = 1;
    p->browser_hardening_enabled = 1;
    p->force_coreveto_extension = 1;
    p->extension_tamper_watchdog_enabled = 1;
    p->distraction_presets_mask = 0;
    snprintf(p->block_page_style, sizeof(p->block_page_style), "standard");
    p->block_vpns_enabled = 1;
    p->block_unmanaged_browsers = 0;
    p->keyword_guard_enabled = 1;
    p->service_dacl_locked = 1;
    p->safemode_locked = 1;
    p->uninstall_authorized = 0;
    p->standard_cooldown_minutes = 15;
    p->critical_cooldown_minutes = 60;
    p->next_change_id = 1;
}

void cv_policy_apply_starter_profile(cv_policy_t *p, const char *profile_id) {
    if (!p || !profile_id) return;
    if (strcmp(profile_id, "focus") == 0) {
        p->dns_enabled = 1;
        p->firewall_lock_enabled = 1;
        p->safe_search_enabled = 1;
        p->youtube_restricted_mode = 1;
        p->browser_hardening_enabled = 1;
        p->force_coreveto_extension = 1;
        p->extension_tamper_watchdog_enabled = 1;
        p->distraction_presets_mask =
            CV_PRESET_YOUTUBE_SHORTS |
            CV_PRESET_YOUTUBE_HOME_FEED |
            CV_PRESET_YOUTUBE_SIDEBAR |
            CV_PRESET_REDDIT_HOME_FEED |
            CV_PRESET_X_TWITTER_HOME_FEED;
        p->keyword_guard_enabled = 1;
        p->block_vpns_enabled = 0;
        p->block_unmanaged_browsers = 0;
        if (p->standard_cooldown_minutes < 15) p->standard_cooldown_minutes = 15;
        if (p->critical_cooldown_minutes < 60) p->critical_cooldown_minutes = 60;
    } else if (strcmp(profile_id, "minimalist") == 0) {
        p->dns_enabled = 1;
        snprintf(p->doh_provider_id, sizeof(p->doh_provider_id), "adguard-family");
        p->firewall_lock_enabled = 1;
        p->safe_search_enabled = 1;
        p->youtube_restricted_mode = 2;
        p->remote_lists_enabled = 1;
        p->browser_hardening_enabled = 1;
        p->force_coreveto_extension = 1;
        p->extension_tamper_watchdog_enabled = 1;
        p->distraction_presets_mask = CV_PRESET_ALL_MASK;
        p->keyword_guard_enabled = 1;
        p->block_vpns_enabled = 1;
        p->block_unmanaged_browsers = 0;
        if (p->standard_cooldown_minutes < 30) p->standard_cooldown_minutes = 30;
        if (p->critical_cooldown_minutes < 240) p->critical_cooldown_minutes = 240;
    } else if (strcmp(profile_id, "family") == 0) {
        p->dns_enabled = 1;
        snprintf(p->doh_provider_id, sizeof(p->doh_provider_id), "cleanbrowsing-family");
        p->firewall_lock_enabled = 1;
        p->safe_search_enabled = 1;
        p->youtube_restricted_mode = 2;
        p->remote_lists_enabled = 1;
        p->browser_hardening_enabled = 1;
        p->force_coreveto_extension = 1;
        p->extension_tamper_watchdog_enabled = 1;
        p->distraction_presets_mask =
            CV_PRESET_YOUTUBE_SHORTS |
            CV_PRESET_INSTAGRAM_REELS |
            CV_PRESET_FACEBOOK_FEED_REELS;
        p->block_vpns_enabled = 1;
        p->block_unmanaged_browsers = 1;
        p->keyword_guard_enabled = 1;
        p->service_dacl_locked = 1;
        p->safemode_locked = 1;
        if (p->standard_cooldown_minutes < 60) p->standard_cooldown_minutes = 60;
        if (p->critical_cooldown_minutes < 240) p->critical_cooldown_minutes = 240;
    } else if (strcmp(profile_id, "strict") == 0) {
        cv_policy_apply_starter_profile(p, "family");
        snprintf(p->doh_provider_id, sizeof(p->doh_provider_id), "cleanbrowsing-adult");
        p->distraction_presets_mask = CV_PRESET_ALL_MASK;
        p->extension_tamper_watchdog_enabled = 1;
        if (p->standard_cooldown_minutes < 60) p->standard_cooldown_minutes = 60;
        if (p->critical_cooldown_minutes < 1440) p->critical_cooldown_minutes = 1440;
    }
}

void cv_policy_set_passcode(cv_policy_t *p, const char *passcode, const uint8_t salt[16]) {
    if (!p) return;
    if (!passcode || !passcode[0]) {
        p->passcode_salt_hex[0] = '\0';
        p->passcode_hash_hex[0] = '\0';
        return;
    }
    uint8_t digest[32];
    mbedtls_sha256_context ctx;
    mbedtls_sha256_init(&ctx);
    mbedtls_sha256_starts(&ctx, 0);
    mbedtls_sha256_update(&ctx, salt, 16);
    mbedtls_sha256_update(&ctx, (const unsigned char *)passcode, strlen(passcode));
    mbedtls_sha256_finish(&ctx, digest);
    mbedtls_sha256_free(&ctx);
    hex_encode(salt, 16, p->passcode_salt_hex);
    hex_encode(digest, 32, p->passcode_hash_hex);
}

int cv_policy_verify_passcode(const cv_policy_t *p, const char *passcode) {
    uint8_t salt[16], expected[32], actual[32];
    if (!p || !passcode || strlen(p->passcode_salt_hex) != 32 || strlen(p->passcode_hash_hex) != 64)
        return 0;
    if (!hex_decode(p->passcode_salt_hex, salt, 16) || !hex_decode(p->passcode_hash_hex, expected, 32))
        return 0;
    mbedtls_sha256_context ctx;
    mbedtls_sha256_init(&ctx);
    mbedtls_sha256_starts(&ctx, 0);
    mbedtls_sha256_update(&ctx, salt, 16);
    mbedtls_sha256_update(&ctx, (const unsigned char *)passcode, strlen(passcode));
    mbedtls_sha256_finish(&ctx, actual);
    mbedtls_sha256_free(&ctx);
    return ct_equal(expected, actual, 32);
}

static void parse_block_set_value(cv_block_set_t *bs, const char *val) {
    /* Format: enabled|sched_en|start|end|frozen|mode|allow_m|win_m|used_day|day_key|roll_start|roll_used|name|domains|apps */
    memset(bs, 0, sizeof(*bs));
    char tmp[1024];
    snprintf(tmp, sizeof(tmp), "%s", val);
    char *fields[15] = {0};
    int nf = 0;
    char *cur = tmp;
    while (nf < 15) {
        fields[nf++] = cur;
        char *sep = strchr(cur, '|');
        if (!sep) break;
        *sep = '\0';
        cur = sep + 1;
    }
    if (nf < 13) return;
    bs->active = 1;
    bs->enabled = atoi(fields[0]) ? 1 : 0;
    bs->schedule_enabled = atoi(fields[1]) ? 1 : 0;
    bs->start_minute = atoi(fields[2]);
    if (bs->start_minute < 0) bs->start_minute = 0;
    if (bs->start_minute > 1439) bs->start_minute = 1439;
    bs->end_minute = atoi(fields[3]);
    if (bs->end_minute < 0) bs->end_minute = 0;
    if (bs->end_minute > 1439) bs->end_minute = 1439;
    bs->enforce_frozen_screen = atoi(fields[4]) ? 1 : 0;
    int m = atoi(fields[5]);
    bs->budget_mode = (m == 1) ? CV_BUDGET_DAILY : ((m == 2) ? CV_BUDGET_ROLLING : CV_BUDGET_ALWAYS);
    bs->allowed_minutes = atoi(fields[6]);
    if (bs->allowed_minutes < 0) bs->allowed_minutes = 0;
    if (bs->allowed_minutes > 1440) bs->allowed_minutes = 1440;
    bs->window_minutes = atoi(fields[7]);
    if (bs->window_minutes < 1) bs->window_minutes = 60;
    if (bs->window_minutes > 1440) bs->window_minutes = 1440;
    bs->used_seconds_today = atoi(fields[8]);
    if (bs->used_seconds_today < 0) bs->used_seconds_today = 0;
    bs->last_day_key = atoi(fields[9]);
    bs->rolling_window_start_ms = (uint64_t)strtoull(fields[10], NULL, 10);
    bs->rolling_used_seconds = atoi(fields[11]);
    if (bs->rolling_used_seconds < 0) bs->rolling_used_seconds = 0;
    snprintf(bs->name, sizeof(bs->name), "%s", fields[12]);
    if (nf > 13 && fields[13]) snprintf(bs->domains, sizeof(bs->domains), "%s", fields[13]);
    if (nf > 14 && fields[14]) snprintf(bs->apps, sizeof(bs->apps), "%s", fields[14]);
}

static void apply_kv(cv_policy_t *p, const char *key, const char *val) {
    int iv = atoi(val);
    if (strcmp(key, "dns_enabled") == 0) p->dns_enabled = iv ? 1 : 0;
    else if (strcmp(key, "doh_provider_id") == 0) snprintf(p->doh_provider_id, sizeof(p->doh_provider_id), "%s", val);
    else if (strcmp(key, "custom_doh_host") == 0) snprintf(p->custom_doh_host, sizeof(p->custom_doh_host), "%s", val);
    else if (strcmp(key, "custom_doh_path") == 0) snprintf(p->custom_doh_path, sizeof(p->custom_doh_path), "%s", val);
    else if (strcmp(key, "custom_doh_ip") == 0) snprintf(p->custom_doh_ip, sizeof(p->custom_doh_ip), "%s", val);
    else if (strcmp(key, "firewall_lock_enabled") == 0) p->firewall_lock_enabled = iv ? 1 : 0;
    else if (strcmp(key, "safe_search_enabled") == 0) p->safe_search_enabled = iv ? 1 : 0;
    else if (strcmp(key, "youtube_restricted_mode") == 0) p->youtube_restricted_mode = (iv < 0 ? 0 : (iv > 2 ? 2 : iv));
    else if (strcmp(key, "remote_lists_enabled") == 0) p->remote_lists_enabled = iv ? 1 : 0;
    else if (strcmp(key, "browser_hardening_enabled") == 0) p->browser_hardening_enabled = iv ? 1 : 0;
    else if (strcmp(key, "force_coreveto_extension") == 0) p->force_coreveto_extension = iv ? 1 : 0;
    else if (strcmp(key, "extension_tamper_watchdog_enabled") == 0) p->extension_tamper_watchdog_enabled = iv ? 1 : 0;
    else if (strcmp(key, "distraction_presets_mask") == 0) p->distraction_presets_mask = ((uint32_t)strtoul(val, NULL, 10)) & CV_PRESET_ALL_MASK;
    else if (strcmp(key, "block_page_style") == 0) sanitize_block_page_style(p->block_page_style, val);
    else if (strcmp(key, "media_rules_spec") == 0) {
        snprintf(p->media_rules_spec, sizeof(p->media_rules_spec), "%s", val);
        replace_newlines_with_semi(p->media_rules_spec);
    }
    else if (strcmp(key, "block_vpns_enabled") == 0) p->block_vpns_enabled = iv ? 1 : 0;
    else if (strcmp(key, "block_unmanaged_browsers") == 0) p->block_unmanaged_browsers = iv ? 1 : 0;
    else if (strcmp(key, "keyword_guard_enabled") == 0) p->keyword_guard_enabled = iv ? 1 : 0;
    else if (strcmp(key, "service_dacl_locked") == 0) p->service_dacl_locked = iv ? 1 : 0;
    else if (strcmp(key, "safemode_locked") == 0) p->safemode_locked = iv ? 1 : 0;
    else if (strcmp(key, "uninstall_authorized") == 0) p->uninstall_authorized = iv ? 1 : 0;
    else if (strcmp(key, "standard_cooldown_minutes") == 0) p->standard_cooldown_minutes = iv < 0 ? 0 : (iv > 2880 ? 2880 : iv);
    else if (strcmp(key, "critical_cooldown_minutes") == 0) p->critical_cooldown_minutes = iv < 0 ? 0 : (iv > 2880 ? 2880 : iv);
    else if (strcmp(key, "passcode_salt_hex") == 0) snprintf(p->passcode_salt_hex, sizeof(p->passcode_salt_hex), "%s", val);
    else if (strcmp(key, "passcode_hash_hex") == 0) snprintf(p->passcode_hash_hex, sizeof(p->passcode_hash_hex), "%s", val);
    else if (strcmp(key, "custom_blocked_domains") == 0) snprintf(p->custom_blocked_domains, sizeof(p->custom_blocked_domains), "%s", val);
    else if (strcmp(key, "custom_allowed_domains") == 0) snprintf(p->custom_allowed_domains, sizeof(p->custom_allowed_domains), "%s", val);
    else if (strcmp(key, "custom_blocked_keywords") == 0) snprintf(p->custom_blocked_keywords, sizeof(p->custom_blocked_keywords), "%s", val);
    else if (strcmp(key, "offline_sandbox_apps") == 0) snprintf(p->offline_sandbox_apps, sizeof(p->offline_sandbox_apps), "%s", val);
    else if (strcmp(key, "frozen_until_epoch_sec") == 0) p->frozen_until_epoch_sec = (uint64_t)strtoull(val, NULL, 10);
    else if (strcmp(key, "frozen_reason") == 0) snprintf(p->frozen_reason, sizeof(p->frozen_reason), "%s", val);
    else if (strcmp(key, "hourly_blocks") == 0) {
        char tmp[512];
        snprintf(tmp, sizeof(tmp), "%s", val);
        char *cur = tmp;
        for (int h = 0; h < 24 && cur && *cur; h++) {
            p->hourly_blocks[h] = (uint32_t)strtoul(cur, NULL, 10);
            char *comma = strchr(cur, ',');
            if (!comma) break;
            cur = comma + 1;
        }
    }
    else if (strncmp(key, "blockset.", 9) == 0) {
        int idx = atoi(key + 9);
        if (idx >= 0 && idx < CV_MAX_BLOCK_SETS) {
            parse_block_set_value(&p->block_sets[idx], val);
        }
    }
    else if (strcmp(key, "next_change_id") == 0) { if (iv > 0) p->next_change_id = (uint32_t)iv; }
    else if (strncmp(key, "pending_", 8) == 0) {
        unsigned int id = 0;
        int sev = 0;
        unsigned long long ready = 0, expires = 0;
        char pkey[48] = {0}, pval[128] = {0}, pdesc[96] = {0};
        if (sscanf(val, "%u|%d|%llu|%llu|%47[^|]|%127[^|]|%95[^\r\n]",
                   &id, &sev, &ready, &expires, pkey, pval, pdesc) >= 6 && id > 0) {
            for (int i = 0; i < CV_MAX_PENDING_CHANGES; i++) {
                if (!p->pending[i].active) {
                    p->pending[i].active = 1;
                    p->pending[i].id = id;
                    p->pending[i].severity = sev ? CV_SEV_CRITICAL : CV_SEV_STANDARD;
                    p->pending[i].ready_at_mono_ms = (uint64_t)ready;
                    p->pending[i].expires_at_mono_ms = (uint64_t)expires;
                    snprintf(p->pending[i].key, sizeof(p->pending[i].key), "%s", pkey);
                    snprintf(p->pending[i].value, sizeof(p->pending[i].value), "%s", pval);
                    snprintf(p->pending[i].description, sizeof(p->pending[i].description), "%s", pdesc[0] ? pdesc : pkey);
                    if (id >= p->next_change_id) p->next_change_id = id + 1;
                    break;
                }
            }
        }
    }
}

void cv_policy_apply_change_now(cv_policy_t *p, const char *key, const char *value) {
    if (!p || !key || !value) return;
    apply_kv(p, key, value);
}

int cv_policy_request_change(
    cv_policy_t *p,
    const char *key,
    const char *description,
    const char *value,
    cv_severity_t sev,
    int is_tightening,
    uint64_t now_mono_ms)
{
    int delay_min = (sev == CV_SEV_CRITICAL) ? p->critical_cooldown_minutes : p->standard_cooldown_minutes;
    if (is_tightening || delay_min <= 0) {
        apply_kv(p, key, value);
        return 1;
    }
    cv_policy_prune_expired(p, now_mono_ms);
    for (int i = 0; i < CV_MAX_PENDING_CHANGES; i++) {
        if (!p->pending[i].active) {
            uint64_t ready = now_mono_ms + (uint64_t)delay_min * 60ULL * 1000ULL;
            p->pending[i].active = 1;
            p->pending[i].id = p->next_change_id++;
            snprintf(p->pending[i].key, sizeof(p->pending[i].key), "%s", key);
            snprintf(p->pending[i].description, sizeof(p->pending[i].description), "%s", description ? description : key);
            snprintf(p->pending[i].value, sizeof(p->pending[i].value), "%s", value);
            p->pending[i].severity = sev;
            p->pending[i].ready_at_mono_ms = ready;
            p->pending[i].expires_at_mono_ms = ready + CV_CONFIRM_WINDOW_MS;
            return 2;
        }
    }
    return 0;
}

void cv_policy_prune_expired(cv_policy_t *p, uint64_t now_mono_ms) {
    for (int i = 0; i < CV_MAX_PENDING_CHANGES; i++) {
        if (p->pending[i].active && now_mono_ms > p->pending[i].expires_at_mono_ms) {
            p->pending[i].active = 0;
        }
    }
}

int cv_policy_confirm_change(cv_policy_t *p, uint32_t change_id, uint64_t now_mono_ms) {
    cv_policy_prune_expired(p, now_mono_ms);
    for (int i = 0; i < CV_MAX_PENDING_CHANGES; i++) {
        if (p->pending[i].active && p->pending[i].id == change_id) {
            if (now_mono_ms < p->pending[i].ready_at_mono_ms) return 0;
            apply_kv(p, p->pending[i].key, p->pending[i].value);
            p->pending[i].active = 0;
            return 1;
        }
    }
    return 0;
}

int cv_policy_cancel_change(cv_policy_t *p, uint32_t change_id) {
    for (int i = 0; i < CV_MAX_PENDING_CHANGES; i++) {
        if (p->pending[i].active && p->pending[i].id == change_id) {
            p->pending[i].active = 0;
            return 1;
        }
    }
    return 0;
}

static int parse_hour_from_timestamp(const char *ts) {
    /* Expects "YYYY-MM-DD HH:MM:SS" or "YYYY-MM-DDTHH:MM:SS" */
    if (!ts) return -1;
    if (strlen(ts) >= 13 && isdigit((unsigned char)ts[11]) && isdigit((unsigned char)ts[12])) {
        int h = (ts[11] - '0') * 10 + (ts[12] - '0');
        if (h >= 0 && h <= 23) return h;
    }
    return -1;
}

void cv_policy_log_event(cv_policy_t *p, const char *timestamp, const char *kind, const char *target, const char *reason) {
    if (!p) return;
    if (p->log_count == CV_MAX_ACTIVITY_LOG) {
        memmove(&p->log[0], &p->log[1], (CV_MAX_ACTIVITY_LOG - 1) * sizeof(p->log[0]));
        p->log_count--;
    }
    cv_activity_entry_t *e = &p->log[p->log_count++];
    snprintf(e->timestamp, sizeof(e->timestamp), "%s", timestamp ? timestamp : "");
    snprintf(e->kind, sizeof(e->kind), "%s", kind ? kind : "");
    snprintf(e->target, sizeof(e->target), "%s", target ? target : "");
    snprintf(e->reason, sizeof(e->reason), "%s", reason ? reason : "");

    int hour = parse_hour_from_timestamp(timestamp);
    if (hour >= 0 && hour < 24) {
        p->hourly_blocks[hour]++;
    }
}

void cv_policy_compute_habit_insights(const cv_policy_t *p, cv_habit_summary_t *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (!p) return;
    uint32_t total = 0;
    for (int h = 0; h < 24; h++) total += p->hourly_blocks[h];
    out->total_blocks = total;
    if (total == 0) {
        snprintf(out->coaching_hint, sizeof(out->coaching_hint),
                 "No blocked events recorded yet. Insights appear automatically as CoreVeto protects your device.");
        return;
    }
    uint32_t best_sum = 0;
    int best_h = 0;
    for (int h = 0; h < 24; h++) {
        uint32_t s = p->hourly_blocks[h] + p->hourly_blocks[(h + 1) % 24];
        if (s > best_sum) {
            best_sum = s;
            best_h = h;
        }
    }
    out->peak_start_hour = best_h;
    out->peak_end_hour = (best_h + 2) % 24;
    out->peak_window_blocks = best_sum;
    out->peak_share_pct = (int)((best_sum * 100U) / total);

    int suggest_start_min = ((best_h * 60) + 1440 - 30) % 1440;
    int sh = suggest_start_min / 60;
    int sm = suggest_start_min % 60;
    if (best_sum >= 3 && out->peak_share_pct >= 35) {
        snprintf(out->coaching_hint, sizeof(out->coaching_hint),
                 "%d%% of blocked events occur between %02d:00 and %02d:00. Consider scheduling a Bedtime / Deep-Focus Lock starting at %02d:%02d.",
                 out->peak_share_pct, out->peak_start_hour, out->peak_end_hour, sh, sm);
    } else {
        snprintf(out->coaching_hint, sizeof(out->coaching_hint),
                 "Peak window is %02d:00-%02d:00 (%u of %u events). Enable a rolling hourly Block Set for steadier limits.",
                 out->peak_start_hour, out->peak_end_hour, best_sum, total);
    }
}

/* ==================== Companion Extension Managed Policy Builders ==================== */

int cv_policy_build_json_string_array_csv(const char *csv, int cap_items, char *buf, size_t cap) {
    if (!buf || cap < 3) return -1;
    size_t pos = 0;
    buf[0] = '\0';
    if (!append_str(buf, cap, &pos, "[")) return -1;
    int count = 0;
    if (csv && csv[0]) {
        char copy[2048];
        snprintf(copy, sizeof(copy), "%s", csv);
        char *cur = copy;
        while (*cur && count < cap_items) {
            char *sep = cur;
            while (*sep && *sep != ',' && *sep != ';' && *sep != '\n' && *sep != '\r') sep++;
            char saved = *sep;
            *sep = '\0';
            const char *tok = trim_token(cur);
            if (tok[0]) {
                if (count > 0 && !append_str(buf, cap, &pos, ",")) return -1;
                if (!append_json_escaped(buf, cap, &pos, tok)) return -1;
                count++;
            }
            if (!saved) break;
            cur = sep + 1;
        }
    }
    if (!append_str(buf, cap, &pos, "]")) return -1;
    return (int)pos;
}

int cv_policy_build_presets_json_array(uint32_t mask, char *buf, size_t cap) {
    if (!buf || cap < 3) return -1;
    size_t pos = 0;
    buf[0] = '\0';
    if (!append_str(buf, cap, &pos, "[")) return -1;
    int count = 0;
    for (int i = 0; i < CV_PRESET_COUNT; i++) {
        if ((mask & (1u << i)) == 0) continue;
        if (count > 0 && !append_str(buf, cap, &pos, ",")) return -1;
        if (!append_json_escaped(buf, cap, &pos, DISTRACTION_PRESET_IDS[i])) return -1;
        count++;
    }
    if (!append_str(buf, cap, &pos, "]")) return -1;
    return (int)pos;
}

int cv_policy_build_media_rules_json_array(const char *spec, char *buf, size_t cap) {
    if (!buf || cap < 3) return -1;
    size_t pos = 0;
    buf[0] = '\0';
    if (!append_str(buf, cap, &pos, "[")) return -1;
    int count = 0;
    if (spec && spec[0]) {
        char copy[1024];
        snprintf(copy, sizeof(copy), "%s", spec);
        char *cur = copy;
        while (*cur && count < 64) {
            char *sep = cur;
            while (*sep && *sep != ';' && *sep != '\n' && *sep != '\r') sep++;
            char saved = *sep;
            *sep = '\0';
            const char *line = trim_token(cur);
            if (line[0]) {
                char rulebuf[512];
                snprintf(rulebuf, sizeof(rulebuf), "%s", line);
                char *f[4] = {0};
                int nf = 0;
                char *rc = rulebuf;
                while (nf < 4) {
                    f[nf++] = rc;
                    char *bar = strchr(rc, '|');
                    if (!bar) break;
                    *bar = '\0';
                    rc = bar + 1;
                }
                const char *host = (nf >= 1) ? trim_token(f[0]) : "";
                const char *action = (nf >= 2) ? trim_token(f[1]) : "";
                const char *sels = (nf >= 3) ? trim_token(f[2]) : "";
                const char *exp_s = (nf >= 4) ? trim_token(f[3]) : "";
                if (host[0] && is_valid_media_action(action)) {
                    if (count > 0 && !append_str(buf, cap, &pos, ",")) return -1;
                    char idbuf[32];
                    snprintf(idbuf, sizeof(idbuf), "classic-rule-%d", count + 1);
                    if (!append_str(buf, cap, &pos, "{\"id\":")) return -1;
                    if (!append_json_escaped(buf, cap, &pos, idbuf)) return -1;
                    if (!append_str(buf, cap, &pos, ",\"hostPattern\":")) return -1;
                    if (!append_json_escaped(buf, cap, &pos, host)) return -1;
                    if (!append_str(buf, cap, &pos, ",\"action\":")) return -1;
                    if (!append_json_escaped(buf, cap, &pos, action)) return -1;
                    if (sels[0]) {
                        char sel_json[512];
                        if (cv_policy_build_json_string_array_csv(sels, 32, sel_json, sizeof(sel_json)) > 0) {
                            if (!append_str(buf, cap, &pos, ",\"cssSelectors\":")) return -1;
                            if (!append_str(buf, cap, &pos, sel_json)) return -1;
                        }
                    } else {
                        if (!append_str(buf, cap, &pos, ",\"cssSelectors\":[]")) return -1;
                    }
                    if (exp_s[0]) {
                        unsigned long long exp_ms = strtoull(exp_s, NULL, 10);
                        if (exp_ms > 0) {
                            char ebuf[48];
                            snprintf(ebuf, sizeof(ebuf), ",\"expiresAtEpochMs\":%llu", exp_ms);
                            if (!append_str(buf, cap, &pos, ebuf)) return -1;
                        }
                    }
                    if (!append_str(buf, cap, &pos, "}")) return -1;
                    count++;
                }
            }
            if (!saved) break;
            cur = sep + 1;
        }
    }
    if (!append_str(buf, cap, &pos, "]")) return -1;
    return (int)pos;
}

int cv_policy_build_companion_json(const cv_policy_t *p, char *buf, size_t cap) {
    if (!p || !buf || cap < 64) return -1;
    char presets[512], media[2048], kw[2048], allowed[2048];
    if (cv_policy_build_presets_json_array(p->distraction_presets_mask, presets, sizeof(presets)) < 0) return -1;
    if (cv_policy_build_media_rules_json_array(p->media_rules_spec, media, sizeof(media)) < 0) return -1;
    if (cv_policy_build_json_string_array_csv(p->keyword_guard_enabled ? p->custom_blocked_keywords : "", 250, kw, sizeof(kw)) < 0) return -1;
    if (cv_policy_build_json_string_array_csv(p->custom_allowed_domains, 250, allowed, sizeof(allowed)) < 0) return -1;
    char style[16];
    sanitize_block_page_style(style, p->block_page_style);
    int n = snprintf(buf, cap,
        "{\"schemaVersion\":1,\"blockPageStyle\":\"%s\",\"distractionPresets\":%s,"
        "\"mediaRules\":%s,\"fleeKeywords\":%s,\"ignoredKeywords\":[],"
        "\"allowedDomains\":%s,\"requireIncognitoNotice\":%s}",
        style, presets, media, kw, allowed,
        p->browser_hardening_enabled ? "false" : "true");
    return (n > 0 && (size_t)n < cap) ? n : -1;
}

static int append_plist_string_array_csv(const char *csv, int cap_items, char *buf, size_t cap, size_t *pos) {
    if (!append_str(buf, cap, pos, "<array>")) return 0;
    int count = 0;
    if (csv && csv[0]) {
        char copy[2048];
        snprintf(copy, sizeof(copy), "%s", csv);
        char *cur = copy;
        while (*cur && count < cap_items) {
            char *sep = cur;
            while (*sep && *sep != ',' && *sep != ';' && *sep != '\n' && *sep != '\r') sep++;
            char saved = *sep;
            *sep = '\0';
            const char *tok = trim_token(cur);
            if (tok[0]) {
                if (!append_str(buf, cap, pos, "<string>")) return 0;
                if (!append_xml_escaped(buf, cap, pos, tok)) return 0;
                if (!append_str(buf, cap, pos, "</string>")) return 0;
                count++;
            }
            if (!saved) break;
            cur = sep + 1;
        }
    }
    return append_str(buf, cap, pos, "</array>");
}

int cv_policy_build_companion_plist_xml(const cv_policy_t *p, char *buf, size_t cap) {
    if (!p || !buf || cap < 128) return -1;
    size_t pos = 0;
    buf[0] = '\0';
    char style[16];
    sanitize_block_page_style(style, p->block_page_style);

    if (!append_str(buf, cap, &pos,
        "<dict>"
        "<key>schemaVersion</key><integer>1</integer>"
        "<key>blockPageStyle</key><string>")) return -1;
    if (!append_xml_escaped(buf, cap, &pos, style)) return -1;
    if (!append_str(buf, cap, &pos, "</string><key>distractionPresets</key><array>")) return -1;
    for (int i = 0; i < CV_PRESET_COUNT; i++) {
        if ((p->distraction_presets_mask & (1u << i)) == 0) continue;
        if (!append_str(buf, cap, &pos, "<string>")) return -1;
        if (!append_xml_escaped(buf, cap, &pos, DISTRACTION_PRESET_IDS[i])) return -1;
        if (!append_str(buf, cap, &pos, "</string>")) return -1;
    }
    if (!append_str(buf, cap, &pos, "</array><key>mediaRules</key><array>")) return -1;

    if (p->media_rules_spec[0]) {
        char copy[1024];
        snprintf(copy, sizeof(copy), "%s", p->media_rules_spec);
        char *cur = copy;
        int count = 0;
        while (*cur && count < 64) {
            char *sep = cur;
            while (*sep && *sep != ';' && *sep != '\n' && *sep != '\r') sep++;
            char saved = *sep;
            *sep = '\0';
            const char *line = trim_token(cur);
            if (line[0]) {
                char rulebuf[512];
                snprintf(rulebuf, sizeof(rulebuf), "%s", line);
                char *f[4] = {0};
                int nf = 0;
                char *rc = rulebuf;
                while (nf < 4) {
                    f[nf++] = rc;
                    char *bar = strchr(rc, '|');
                    if (!bar) break;
                    *bar = '\0';
                    rc = bar + 1;
                }
                const char *host = (nf >= 1) ? trim_token(f[0]) : "";
                const char *action = (nf >= 2) ? trim_token(f[1]) : "";
                const char *sels = (nf >= 3) ? trim_token(f[2]) : "";
                const char *exp_s = (nf >= 4) ? trim_token(f[3]) : "";
                if (host[0] && is_valid_media_action(action)) {
                    char idbuf[32];
                    snprintf(idbuf, sizeof(idbuf), "classic-rule-%d", count + 1);
                    if (!append_str(buf, cap, &pos, "<dict><key>id</key><string>")) return -1;
                    if (!append_xml_escaped(buf, cap, &pos, idbuf)) return -1;
                    if (!append_str(buf, cap, &pos, "</string><key>hostPattern</key><string>")) return -1;
                    if (!append_xml_escaped(buf, cap, &pos, host)) return -1;
                    if (!append_str(buf, cap, &pos, "</string><key>action</key><string>")) return -1;
                    if (!append_xml_escaped(buf, cap, &pos, action)) return -1;
                    if (!append_str(buf, cap, &pos, "</string><key>cssSelectors</key>")) return -1;
                    if (!append_plist_string_array_csv(sels, 32, buf, cap, &pos)) return -1;
                    if (exp_s[0]) {
                        unsigned long long exp_ms = strtoull(exp_s, NULL, 10);
                        if (exp_ms > 0) {
                            char ebuf[96];
                            snprintf(ebuf, sizeof(ebuf), "<key>expiresAtEpochMs</key><integer>%llu</integer>", exp_ms);
                            if (!append_str(buf, cap, &pos, ebuf)) return -1;
                        }
                    }
                    if (!append_str(buf, cap, &pos, "</dict>")) return -1;
                    count++;
                }
            }
            if (!saved) break;
            cur = sep + 1;
        }
    }

    if (!append_str(buf, cap, &pos, "</array><key>fleeKeywords</key>")) return -1;
    if (!append_plist_string_array_csv(p->keyword_guard_enabled ? p->custom_blocked_keywords : "", 250, buf, cap, &pos)) return -1;
    if (!append_str(buf, cap, &pos, "<key>ignoredKeywords</key><array/>")) return -1;
    if (!append_str(buf, cap, &pos, "<key>allowedDomains</key>")) return -1;
    if (!append_plist_string_array_csv(p->custom_allowed_domains, 250, buf, cap, &pos)) return -1;
    if (!append_str(buf, cap, &pos, p->browser_hardening_enabled
        ? "<key>requireIncognitoNotice</key><false/></dict>"
        : "<key>requireIncognitoNotice</key><true/></dict>")) return -1;
    return (int)pos;
}

/* ==================== Block Sets & Rolling Hourly Budgets ==================== */

int cv_schedule_is_active(int start_min, int end_min, int cur_min) {
    if (cur_min < 0) cur_min = 0;
    if (cur_min > 1439) cur_min = 1439;
    if (start_min == end_min) return 1; /* full-day window */
    if (start_min < end_min) {
        return (cur_min >= start_min && cur_min < end_min) ? 1 : 0;
    }
    /* Overnight wrap e.g. 22:00..06:00 */
    return (cur_min >= start_min || cur_min < end_min) ? 1 : 0;
}

int cv_block_set_is_enforcing(const cv_block_set_t *bs, int cur_min, uint64_t now_mono_ms) {
    if (!bs || !bs->active || !bs->enabled) return 0;
    if (bs->schedule_enabled && !cv_schedule_is_active(bs->start_minute, bs->end_minute, cur_min))
        return 0;
    if (bs->budget_mode == CV_BUDGET_ALWAYS) return 1;
    if (bs->budget_mode == CV_BUDGET_DAILY) {
        return (bs->used_seconds_today >= bs->allowed_minutes * 60) ? 1 : 0;
    }
    if (bs->budget_mode == CV_BUDGET_ROLLING) {
        int win = bs->window_minutes > 0 ? bs->window_minutes : 60;
        uint64_t win_ms = (uint64_t)win * 60000ULL;
        if (bs->rolling_window_start_ms > 0 && now_mono_ms >= bs->rolling_window_start_ms + win_ms) {
            return 0; /* window rolled over */
        }
        return (bs->rolling_used_seconds >= bs->allowed_minutes * 60) ? 1 : 0;
    }
    return 1;
}

void cv_block_set_record_usage(cv_block_set_t *bs, int delta_sec, int cur_day_key, uint64_t now_mono_ms) {
    if (!bs || !bs->active || !bs->enabled || delta_sec <= 0) return;
    if (bs->budget_mode == CV_BUDGET_DAILY) {
        if (bs->last_day_key != cur_day_key) {
            bs->last_day_key = cur_day_key;
            bs->used_seconds_today = 0;
        }
        bs->used_seconds_today += delta_sec;
    } else if (bs->budget_mode == CV_BUDGET_ROLLING) {
        int win = bs->window_minutes > 0 ? bs->window_minutes : 60;
        uint64_t win_ms = (uint64_t)win * 60000ULL;
        if (bs->rolling_window_start_ms == 0 || now_mono_ms < bs->rolling_window_start_ms ||
            now_mono_ms >= bs->rolling_window_start_ms + win_ms) {
            bs->rolling_window_start_ms = now_mono_ms;
            bs->rolling_used_seconds = 0;
        }
        bs->rolling_used_seconds += delta_sec;
    }
}

static int domain_matches_suffix(const char *host, const char *pattern) {
    char h[256], pat[256];
    size_t hl = 0, pl = 0;
    while (host[hl] && hl + 1 < sizeof(h)) { h[hl] = cv_lower_ch(host[hl]); hl++; }
    while (hl > 0 && h[hl - 1] == '.') hl--;
    h[hl] = '\0';
    while (pattern[pl] && pl + 1 < sizeof(pat)) { pat[pl] = cv_lower_ch(pattern[pl]); pl++; }
    while (pl > 0 && pat[pl - 1] == '.') pl--;
    pat[pl] = '\0';
    if (!hl || !pl) return 0;
    if (strcmp(h, pat) == 0) return 1;
    if (hl > pl && h[hl - pl - 1] == '.' && strcmp(h + (hl - pl), pat) == 0) return 1;
    return 0;
}

static int csv_contains_domain(const char *csv, const char *domain) {
    if (!csv || !csv[0] || !domain || !domain[0]) return 0;
    char copy[512];
    snprintf(copy, sizeof(copy), "%s", csv);
    char *cur = copy;
    while (*cur) {
        char *sep = cur;
        while (*sep && *sep != ',' && *sep != ';' && *sep != '\n' && *sep != '\r') sep++;
        char saved = *sep;
        *sep = '\0';
        const char *tok = trim_token(cur);
        if (tok[0] && domain_matches_suffix(domain, tok)) return 1;
        if (!saved) break;
        cur = sep + 1;
    }
    return 0;
}

static int csv_contains_app(const char *csv, const char *proc_name) {
    if (!csv || !csv[0] || !proc_name || !proc_name[0]) return 0;
    char copy[256];
    snprintf(copy, sizeof(copy), "%s", csv);
    char *cur = copy;
    while (*cur) {
        char *sep = cur;
        while (*sep && *sep != ',' && *sep != ';' && *sep != '\n' && *sep != '\r') sep++;
        char saved = *sep;
        *sep = '\0';
        const char *tok = trim_token(cur);
        if (tok[0] && str_eq_ci(proc_name, tok)) return 1;
        if (!saved) break;
        cur = sep + 1;
    }
    return 0;
}

int cv_policy_domain_in_active_block_sets(
    cv_policy_t *p,
    const char *domain,
    int cur_min,
    int cur_day_key,
    uint64_t now_mono_ms,
    int record_delta_sec)
{
    if (!p || !domain || !domain[0]) return 0;
    int blocked = 0;
    for (int i = 0; i < CV_MAX_BLOCK_SETS; i++) {
        cv_block_set_t *bs = &p->block_sets[i];
        if (!bs->active || !bs->enabled) continue;
        if (bs->schedule_enabled && !cv_schedule_is_active(bs->start_minute, bs->end_minute, cur_min))
            continue;
        if (!csv_contains_domain(bs->domains, domain)) continue;
        if (bs->budget_mode == CV_BUDGET_ALWAYS) {
            blocked = 1;
            continue;
        }
        if (bs->budget_mode == CV_BUDGET_DAILY && bs->last_day_key != cur_day_key) {
            bs->last_day_key = cur_day_key;
            bs->used_seconds_today = 0;
        }
        if (cv_block_set_is_enforcing(bs, cur_min, now_mono_ms)) {
            blocked = 1;
        } else if (record_delta_sec > 0) {
            cv_block_set_record_usage(bs, record_delta_sec, cur_day_key, now_mono_ms);
            if (cv_block_set_is_enforcing(bs, cur_min, now_mono_ms)) blocked = 1;
        }
    }
    return blocked;
}

int cv_policy_app_in_active_block_sets(
    cv_policy_t *p,
    const char *proc_name,
    int cur_min,
    int cur_day_key,
    uint64_t now_mono_ms,
    int record_delta_sec)
{
    if (!p || !proc_name || !proc_name[0]) return 0;
    int blocked = 0;
    for (int i = 0; i < CV_MAX_BLOCK_SETS; i++) {
        cv_block_set_t *bs = &p->block_sets[i];
        if (!bs->active || !bs->enabled) continue;
        if (bs->schedule_enabled && !cv_schedule_is_active(bs->start_minute, bs->end_minute, cur_min))
            continue;
        if (!csv_contains_app(bs->apps, proc_name)) continue;
        if (bs->budget_mode == CV_BUDGET_ALWAYS) {
            blocked = 1;
            continue;
        }
        if (bs->budget_mode == CV_BUDGET_DAILY && bs->last_day_key != cur_day_key) {
            bs->last_day_key = cur_day_key;
            bs->used_seconds_today = 0;
        }
        if (cv_block_set_is_enforcing(bs, cur_min, now_mono_ms)) {
            blocked = 1;
        } else if (record_delta_sec > 0) {
            cv_block_set_record_usage(bs, record_delta_sec, cur_day_key, now_mono_ms);
            if (cv_block_set_is_enforcing(bs, cur_min, now_mono_ms)) blocked = 1;
        }
    }
    return blocked;
}

/* ==================== Frozen Screen Helpers ==================== */

int cv_policy_is_frozen_now(
    const cv_policy_t *p,
    uint64_t now_epoch_sec,
    int cur_min,
    uint64_t *remaining_sec_out,
    char *reason_out,
    size_t reason_cap)
{
    if (remaining_sec_out) *remaining_sec_out = 0;
    if (reason_out && reason_cap) reason_out[0] = '\0';
    if (!p) return 0;

    if (p->frozen_until_epoch_sec > now_epoch_sec) {
        if (remaining_sec_out) *remaining_sec_out = p->frozen_until_epoch_sec - now_epoch_sec;
        if (reason_out && reason_cap) {
            snprintf(reason_out, reason_cap, "%s",
                     p->frozen_reason[0] ? p->frozen_reason : "Frozen Screen Lock Active");
        }
        return 1;
    }

    for (int i = 0; i < CV_MAX_BLOCK_SETS; i++) {
        const cv_block_set_t *bs = &p->block_sets[i];
        if (!bs->active || !bs->enabled || !bs->enforce_frozen_screen) continue;
        if (!bs->schedule_enabled || cv_schedule_is_active(bs->start_minute, bs->end_minute, cur_min)) {
            if (remaining_sec_out) {
                if (bs->schedule_enabled) {
                    int diff = bs->end_minute - cur_min;
                    if (diff <= 0) diff += 1440;
                    *remaining_sec_out = (uint64_t)diff * 60ULL;
                } else {
                    *remaining_sec_out = 0;
                }
            }
            if (reason_out && reason_cap) {
                snprintf(reason_out, reason_cap, "Scheduled Lock: %s", bs->name[0] ? bs->name : "Bedtime / Focus");
            }
            return 1;
        }
    }
    return 0;
}

int cv_policy_start_freeze(cv_policy_t *p, uint64_t now_epoch_sec, int minutes, const char *reason) {
    if (!p || minutes <= 0) return 0;
    if (minutes > 1440) minutes = 1440;
    p->frozen_until_epoch_sec = now_epoch_sec + (uint64_t)minutes * 60ULL;
    snprintf(p->frozen_reason, sizeof(p->frozen_reason), "%s",
             (reason && reason[0]) ? reason : "Deep Work / Bedtime Lock");
    return 1;
}

int cv_policy_unlock_frozen(cv_policy_t *p, const char *passcode) {
    if (!p) return 0;
    int has_passcode = (strlen(p->passcode_salt_hex) == 32 && strlen(p->passcode_hash_hex) == 64);
    if (has_passcode) {
        if (!cv_policy_verify_passcode(p, passcode)) return 0;
    }
    p->frozen_until_epoch_sec = 0;
    p->frozen_reason[0] = '\0';
    return 1;
}

/* ==================== Extension Tamper Watchdog JSON Inspectors ==================== */

static const char *find_json_object_slice(const char *json, size_t len, const char *key, size_t *slice_len) {
    char needle[128];
    int nlen = snprintf(needle, sizeof(needle), "\"%s\"", key);
    if (nlen <= 0 || !json || len == 0) return NULL;
    const char *end = json + len;
    const char *p = json;
    while (p < end) {
        const char *hit = strstr(p, needle);
        if (!hit || hit >= end) return NULL;
        const char *q = hit + nlen;
        while (q < end && (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n')) q++;
        if (q < end && *q == ':') {
            q++;
            while (q < end && (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n')) q++;
            if (q < end && *q == '{') {
                const char *start = q;
                int depth = 0;
                int in_str = 0;
                while (q < end) {
                    char c = *q;
                    if (in_str) {
                        if (c == '\\' && q + 1 < end) q++;
                        else if (c == '"') in_str = 0;
                    } else {
                        if (c == '"') in_str = 1;
                        else if (c == '{') depth++;
                        else if (c == '}') {
                            depth--;
                            if (depth == 0) {
                                *slice_len = (size_t)((q - start) + 1);
                                return start;
                            }
                        }
                    }
                    q++;
                }
                return NULL;
            }
        }
        p = hit + nlen;
    }
    return NULL;
}

static int slice_has_int_value(const char *slice, size_t slen, const char *key, int expected) {
    char needle[64];
    int nlen = snprintf(needle, sizeof(needle), "\"%s\"", key);
    if (nlen <= 0) return 0;
    const char *end = slice + slen;
    const char *p = slice;
    while (p + nlen < end) {
        const char *hit = strstr(p, needle);
        if (!hit || hit >= end) return 0;
        const char *q = hit + nlen;
        while (q < end && (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n')) q++;
        if (q < end && *q == ':') {
            q++;
            while (q < end && (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n')) q++;
            if (q < end && (isdigit((unsigned char)*q) || *q == '-')) {
                return (atoi(q) == expected) ? 1 : 0;
            }
        }
        p = hit + nlen;
    }
    return 0;
}

static int slice_has_bool_value(const char *slice, size_t slen, const char *key, int expected_true) {
    char needle[64];
    int nlen = snprintf(needle, sizeof(needle), "\"%s\"", key);
    if (nlen <= 0) return 0;
    const char *end = slice + slen;
    const char *p = slice;
    while (p + nlen < end) {
        const char *hit = strstr(p, needle);
        if (!hit || hit >= end) return 0;
        const char *q = hit + nlen;
        while (q < end && (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n')) q++;
        if (q < end && *q == ':') {
            q++;
            while (q < end && (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n')) q++;
            if (expected_true && q + 4 <= end && strncmp(q, "true", 4) == 0) return 1;
            if (!expected_true && q + 5 <= end && strncmp(q, "false", 5) == 0) return 1;
            return 0;
        }
        p = hit + nlen;
    }
    return 0;
}

static int slice_has_nonempty_array(const char *slice, size_t slen, const char *key) {
    char needle[64];
    int nlen = snprintf(needle, sizeof(needle), "\"%s\"", key);
    if (nlen <= 0) return 0;
    const char *end = slice + slen;
    const char *p = slice;
    while (p + nlen < end) {
        const char *hit = strstr(p, needle);
        if (!hit || hit >= end) return 0;
        const char *q = hit + nlen;
        while (q < end && (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n')) q++;
        if (q < end && *q == ':') {
            q++;
            while (q < end && (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n')) q++;
            if (q < end && *q == '[') {
                q++;
                while (q < end && (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n')) q++;
                return (q < end && *q != ']') ? 1 : 0;
            }
        }
        p = hit + nlen;
    }
    return 0;
}

int cv_inspect_chromium_prefs_tampered(const char *json, size_t len, const char *ext_id) {
    if (!json || len == 0 || !ext_id || !ext_id[0]) return -1;
    size_t slen = 0;
    const char *slice = find_json_object_slice(json, len, ext_id, &slen);
    if (!slice) return -1;
    if (slice_has_int_value(slice, slen, "state", 0)) return 1;
    if (slice_has_nonempty_array(slice, slen, "disable_reasons")) return 1;
    return 0;
}

int cv_inspect_firefox_extensions_tampered(const char *json, size_t len, const char *gecko_id) {
    if (!json || len == 0 || !gecko_id || !gecko_id[0]) return -1;
    char needle[160];
    int nlen = snprintf(needle, sizeof(needle), "\"id\":\"%s\"", gecko_id);
    char needle_sp[160];
    int nlen_sp = snprintf(needle_sp, sizeof(needle_sp), "\"id\": \"%s\"", gecko_id);
    if (nlen <= 0 || nlen_sp <= 0) return -1;

    const char *hit = strstr(json, needle);
    if (!hit) hit = strstr(json, needle_sp);
    if (!hit || hit >= json + len) return -1;

    /* Walk backwards to enclosing '{' and forward to matching '}' */
    const char *start = hit;
    int depth = 0;
    while (start > json) {
        if (*start == '}') depth++;
        else if (*start == '{') {
            if (depth == 0) break;
            depth--;
        }
        start--;
    }
    if (*start != '{') return -1;
    const char *q = start;
    const char *end = json + len;
    depth = 0;
    int in_str = 0;
    while (q < end) {
        char c = *q;
        if (in_str) {
            if (c == '\\' && q + 1 < end) q++;
            else if (c == '"') in_str = 0;
        } else {
            if (c == '"') in_str = 1;
            else if (c == '{') depth++;
            else if (c == '}') {
                depth--;
                if (depth == 0) break;
            }
        }
        q++;
    }
    if (q >= end) return -1;
    size_t slen = (size_t)((q - start) + 1);
    if (slice_has_bool_value(start, slen, "active", 0)) return 1;
    if (slice_has_bool_value(start, slen, "userDisabled", 1)) return 1;
    if (slice_has_bool_value(start, slen, "appDisabled", 1)) return 1;
    return 0;
}

/* ==================== INI Serialization ==================== */

int cv_policy_serialize(const cv_policy_t *p, char *buf, size_t cap) {
    char style[16];
    sanitize_block_page_style(style, p->block_page_style);
    int n = snprintf(buf, cap,
        "dns_enabled=%d\n"
        "doh_provider_id=%s\n"
        "custom_doh_host=%s\n"
        "custom_doh_path=%s\n"
        "custom_doh_ip=%s\n"
        "firewall_lock_enabled=%d\n"
        "safe_search_enabled=%d\n"
        "youtube_restricted_mode=%d\n"
        "remote_lists_enabled=%d\n"
        "browser_hardening_enabled=%d\n"
        "force_coreveto_extension=%d\n"
        "extension_tamper_watchdog_enabled=%d\n"
        "distraction_presets_mask=%u\n"
        "block_page_style=%s\n"
        "media_rules_spec=%s\n"
        "block_vpns_enabled=%d\n"
        "block_unmanaged_browsers=%d\n"
        "keyword_guard_enabled=%d\n"
        "service_dacl_locked=%d\n"
        "safemode_locked=%d\n"
        "uninstall_authorized=%d\n"
        "standard_cooldown_minutes=%d\n"
        "critical_cooldown_minutes=%d\n"
        "passcode_salt_hex=%s\n"
        "passcode_hash_hex=%s\n"
        "custom_blocked_domains=%s\n"
        "custom_allowed_domains=%s\n"
        "custom_blocked_keywords=%s\n"
        "offline_sandbox_apps=%s\n"
        "frozen_until_epoch_sec=%llu\n"
        "frozen_reason=%s\n"
        "next_change_id=%u\n",
        p->dns_enabled, p->doh_provider_id, p->custom_doh_host, p->custom_doh_path, p->custom_doh_ip,
        p->firewall_lock_enabled, p->safe_search_enabled, p->youtube_restricted_mode, p->remote_lists_enabled,
        p->browser_hardening_enabled, p->force_coreveto_extension, p->extension_tamper_watchdog_enabled,
        p->distraction_presets_mask, style, p->media_rules_spec,
        p->block_vpns_enabled, p->block_unmanaged_browsers, p->keyword_guard_enabled,
        p->service_dacl_locked, p->safemode_locked, p->uninstall_authorized,
        p->standard_cooldown_minutes, p->critical_cooldown_minutes, p->passcode_salt_hex, p->passcode_hash_hex,
        p->custom_blocked_domains, p->custom_allowed_domains, p->custom_blocked_keywords,
        p->offline_sandbox_apps, (unsigned long long)p->frozen_until_epoch_sec, p->frozen_reason,
        p->next_change_id);
    if (n <= 0 || (size_t)n >= cap) return -1;
    size_t pos = (size_t)n;

    if (!append_str(buf, cap, &pos, "hourly_blocks=")) return -1;
    for (int h = 0; h < 24; h++) {
        char hbuf[32];
        snprintf(hbuf, sizeof(hbuf), "%s%u", h ? "," : "", p->hourly_blocks[h]);
        if (!append_str(buf, cap, &pos, hbuf)) return -1;
    }
    if (!append_str(buf, cap, &pos, "\n")) return -1;

    for (int i = 0; i < CV_MAX_BLOCK_SETS; i++) {
        const cv_block_set_t *bs = &p->block_sets[i];
        if (!bs->active) continue;
        int m = snprintf(buf + pos, cap - pos,
            "blockset.%d=%d|%d|%d|%d|%d|%d|%d|%d|%d|%d|%llu|%d|%s|%s|%s\n",
            i, bs->enabled, bs->schedule_enabled, bs->start_minute, bs->end_minute,
            bs->enforce_frozen_screen, (int)bs->budget_mode, bs->allowed_minutes, bs->window_minutes,
            bs->used_seconds_today, bs->last_day_key, (unsigned long long)bs->rolling_window_start_ms,
            bs->rolling_used_seconds, bs->name, bs->domains, bs->apps);
        if (m <= 0 || (size_t)m >= cap - pos) return -1;
        pos += (size_t)m;
    }

    int pi = 0;
    for (int i = 0; i < CV_MAX_PENDING_CHANGES; i++) {
        if (!p->pending[i].active) continue;
        int m = snprintf(buf + pos, cap - pos, "pending_%d=%u|%d|%llu|%llu|%s|%s|%s\n",
            pi++, p->pending[i].id, (int)p->pending[i].severity,
            (unsigned long long)p->pending[i].ready_at_mono_ms,
            (unsigned long long)p->pending[i].expires_at_mono_ms,
            p->pending[i].key, p->pending[i].value, p->pending[i].description);
        if (m <= 0 || (size_t)m >= cap - pos) return -1;
        pos += (size_t)m;
    }
    return (int)pos;
}

int cv_policy_deserialize(cv_policy_t *p, const char *buf, size_t len) {
    cv_policy_set_defaults(p);
    size_t pos = 0;
    char line[2304];
    while (pos < len) {
        size_t l = 0;
        while (pos < len && buf[pos] != '\n') {
            if (buf[pos] != '\r' && l + 1 < sizeof(line)) line[l++] = buf[pos];
            pos++;
        }
        if (pos < len && buf[pos] == '\n') pos++;
        line[l] = '\0';
        char *eq = strchr(line, '=');
        if (!eq) continue;
        *eq = '\0';
        apply_kv(p, line, eq + 1);
    }
    return 1;
}
