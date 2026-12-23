/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef COREVETO_POLICY_H
#define COREVETO_POLICY_H

#include <stddef.h>
#include <stdint.h>

#define CV_MAX_PENDING_CHANGES 32
#define CV_MAX_ACTIVITY_LOG    64
#define CV_CONFIRM_WINDOW_MS   (30ULL * 60ULL * 1000ULL)

typedef enum cv_severity {
    CV_SEV_STANDARD = 0,
    CV_SEV_CRITICAL = 1
} cv_severity_t;

typedef struct cv_pending_change {
    int active;
    uint32_t id;
    char key[48];
    char description[96];
    char value[128];
    cv_severity_t severity;
    uint64_t ready_at_mono_ms;
    uint64_t expires_at_mono_ms;
} cv_pending_change_t;

typedef struct cv_activity_entry {
    char timestamp[24];
    char kind[24];
    char target[128];
    char reason[128];
} cv_activity_entry_t;

typedef struct cv_policy {
    int dns_enabled;
    char doh_provider_id[32];
    char custom_doh_host[128];
    char custom_doh_path[128];
    char custom_doh_ip[48];
    int firewall_lock_enabled;
    int safe_search_enabled;
    int youtube_restricted_mode; /* 0=off, 1=moderate, 2=strict */
    int remote_lists_enabled;
    int browser_hardening_enabled;
    int force_coreveto_extension;
    int block_vpns_enabled;
    int block_unmanaged_browsers;
    int keyword_guard_enabled;
    int service_dacl_locked;
    int safemode_locked;
    int uninstall_authorized;
    int standard_cooldown_minutes;
    int critical_cooldown_minutes;
    char passcode_salt_hex[33];
    char passcode_hash_hex[65];
    char custom_blocked_domains[2048];
    char custom_allowed_domains[1024];
    char custom_blocked_keywords[1024];
    uint32_t next_change_id;
    cv_pending_change_t pending[CV_MAX_PENDING_CHANGES];
    cv_activity_entry_t log[CV_MAX_ACTIVITY_LOG];
    size_t log_count;
} cv_policy_t;

void cv_policy_set_defaults(cv_policy_t *p);
void cv_policy_apply_starter_profile(cv_policy_t *p, const char *profile_id);

/* Salted SHA-256 passcode (empty passcode clears it). */
void cv_policy_set_passcode(cv_policy_t *p, const char *passcode, const uint8_t salt[16]);
int cv_policy_verify_passcode(const cv_policy_t *p, const char *passcode);

/* Applies a policy change immediately (used after passcode override or tightening). */
void cv_policy_apply_change_now(cv_policy_t *p, const char *key, const char *value);

/* Two-tier asymmetric cooldown queue. Returns 1 if applied immediately, 2 if queued, 0 on error. */
int cv_policy_request_change(
    cv_policy_t *p,
    const char *key,
    const char *description,
    const char *value,
    cv_severity_t sev,
    int is_tightening,
    uint64_t now_mono_ms);

/* Returns 1 if confirmed and applied, 0 if not found/not ready/expired. */
int cv_policy_confirm_change(cv_policy_t *p, uint32_t change_id, uint64_t now_mono_ms);
int cv_policy_cancel_change(cv_policy_t *p, uint32_t change_id);
void cv_policy_prune_expired(cv_policy_t *p, uint64_t now_mono_ms);

void cv_policy_log_event(cv_policy_t *p, const char *timestamp, const char *kind, const char *target, const char *reason);

/* Lightweight INI/KV state persistence (zero external JSON parser deps, XP-safe). */
int cv_policy_serialize(const cv_policy_t *p, char *buf, size_t cap);
int cv_policy_deserialize(cv_policy_t *p, const char *buf, size_t len);

#endif /* COREVETO_POLICY_H */
