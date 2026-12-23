/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#include "policy.h"
#include <mbedtls/sha256.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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
        p->keyword_guard_enabled = 1;
        p->block_vpns_enabled = 0;
        p->block_unmanaged_browsers = 0;
    } else if (strcmp(profile_id, "family") == 0) {
        p->dns_enabled = 1;
        snprintf(p->doh_provider_id, sizeof(p->doh_provider_id), "cleanbrowsing-family");
        p->firewall_lock_enabled = 1;
        p->safe_search_enabled = 1;
        p->youtube_restricted_mode = 2;
        p->remote_lists_enabled = 1;
        p->browser_hardening_enabled = 1;
        p->force_coreveto_extension = 1;
        p->block_vpns_enabled = 1;
        p->block_unmanaged_browsers = 1;
        p->keyword_guard_enabled = 1;
        p->service_dacl_locked = 1;
        p->safemode_locked = 1;
    } else if (strcmp(profile_id, "strict") == 0) {
        cv_policy_apply_starter_profile(p, "family");
        snprintf(p->doh_provider_id, sizeof(p->doh_provider_id), "cleanbrowsing-adult");
        if (p->standard_cooldown_minutes < 30) p->standard_cooldown_minutes = 30;
        if (p->critical_cooldown_minutes < 180) p->critical_cooldown_minutes = 180;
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
    else if (strcmp(key, "next_change_id") == 0) { if (iv > 0) p->next_change_id = (uint32_t)iv; }
    else if (strncmp(key, "pending_", 8) == 0) {
        /* Format: id|sev|ready_ms|expires_ms|key|value|desc */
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
}

int cv_policy_serialize(const cv_policy_t *p, char *buf, size_t cap) {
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
        "next_change_id=%u\n",
        p->dns_enabled, p->doh_provider_id, p->custom_doh_host, p->custom_doh_path, p->custom_doh_ip,
        p->firewall_lock_enabled, p->safe_search_enabled, p->youtube_restricted_mode, p->remote_lists_enabled,
        p->browser_hardening_enabled, p->force_coreveto_extension, p->block_vpns_enabled, p->block_unmanaged_browsers,
        p->keyword_guard_enabled, p->service_dacl_locked, p->safemode_locked, p->uninstall_authorized,
        p->standard_cooldown_minutes, p->critical_cooldown_minutes, p->passcode_salt_hex, p->passcode_hash_hex,
        p->custom_blocked_domains, p->custom_allowed_domains, p->custom_blocked_keywords,
        p->next_change_id);
    if (n <= 0 || (size_t)n >= cap) return -1;
    size_t pos = (size_t)n;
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
