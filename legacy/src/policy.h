/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef COREVETO_POLICY_H
#define COREVETO_POLICY_H

#include <stddef.h>
#include <stdint.h>

#define CV_MAX_PENDING_CHANGES 32
#define CV_MAX_ACTIVITY_LOG    64
#define CV_MAX_BLOCK_SETS      6
#define CV_CONFIRM_WINDOW_MS   (30ULL * 60ULL * 1000ULL)

/* Bit positions for companion extension distractionPresets */
#define CV_PRESET_YOUTUBE_SHORTS         (1u << 0)
#define CV_PRESET_YOUTUBE_HOME_FEED      (1u << 1)
#define CV_PRESET_YOUTUBE_SIDEBAR        (1u << 2)
#define CV_PRESET_YOUTUBE_COMMENTS       (1u << 3)
#define CV_PRESET_INSTAGRAM_REELS        (1u << 4)
#define CV_PRESET_FACEBOOK_FEED_REELS    (1u << 5)
#define CV_PRESET_REDDIT_HOME_FEED       (1u << 6)
#define CV_PRESET_X_TWITTER_HOME_FEED    (1u << 7)
#define CV_PRESET_LINKEDIN_FEED          (1u << 8)
#define CV_PRESET_ALL_MASK               0x1FFu
#define CV_PRESET_COUNT                  9

typedef enum cv_severity {
    CV_SEV_STANDARD = 0,
    CV_SEV_CRITICAL = 1
} cv_severity_t;

typedef enum cv_budget_mode {
    CV_BUDGET_ALWAYS  = 0,
    CV_BUDGET_DAILY   = 1,
    CV_BUDGET_ROLLING = 2
} cv_budget_mode_t;

typedef struct cv_block_set {
    int active;
    int enabled;
    char name[48];
    char domains[512];
    char apps[256];
    int schedule_enabled;
    int start_minute; /* 0..1439 */
    int end_minute;   /* 0..1439 (supports overnight wrap when start > end) */
    int enforce_frozen_screen;
    cv_budget_mode_t budget_mode;
    int allowed_minutes;
    int window_minutes;
    int used_seconds_today;
    int last_day_key; /* YYYYMMDD */
    uint64_t rolling_window_start_ms;
    int rolling_used_seconds;
} cv_block_set_t;

typedef struct cv_habit_summary {
    uint32_t total_blocks;
    int peak_start_hour;
    int peak_end_hour;
    uint32_t peak_window_blocks;
    int peak_share_pct;
    char coaching_hint[256];
} cv_habit_summary_t;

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
    int extension_tamper_watchdog_enabled;
    uint32_t distraction_presets_mask;
    char block_page_style[16]; /* "standard", "simple", "blank" */
    char media_rules_spec[1024]; /* host|action|sel1,sel2|expiresMs;... */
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
    char offline_sandbox_apps[1024]; /* CSV exe paths for Vista-8.1 WFP sandboxing */
    uint64_t frozen_until_epoch_sec;
    char frozen_reason[96];
    cv_block_set_t block_sets[CV_MAX_BLOCK_SETS];
    uint32_t hourly_blocks[24];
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

/* Activity log & local 24h habit insights. */
void cv_policy_log_event(cv_policy_t *p, const char *timestamp, const char *kind, const char *target, const char *reason);
void cv_policy_compute_habit_insights(const cv_policy_t *p, cv_habit_summary_t *out);

/* Companion extension managed policy builders (matches CoreVeto v1.6.0 managed_schema.json). */
const char *cv_distraction_preset_id(int index);
int cv_policy_build_json_string_array_csv(const char *csv, int cap_items, char *buf, size_t cap);
int cv_policy_build_presets_json_array(uint32_t mask, char *buf, size_t cap);
int cv_policy_build_media_rules_json_array(const char *spec, char *buf, size_t cap);
int cv_policy_build_companion_json(const cv_policy_t *p, char *buf, size_t cap);
int cv_policy_build_companion_plist_xml(const cv_policy_t *p, char *buf, size_t cap);

/* Independent Block Sets & Rolling Hourly Budgets. */
int cv_schedule_is_active(int start_min, int end_min, int cur_min);
int cv_block_set_is_enforcing(const cv_block_set_t *bs, int cur_min, uint64_t now_mono_ms);
void cv_block_set_record_usage(cv_block_set_t *bs, int delta_sec, int cur_day_key, uint64_t now_mono_ms);
int cv_policy_domain_in_active_block_sets(
    cv_policy_t *p,
    const char *domain,
    int cur_min,
    int cur_day_key,
    uint64_t now_mono_ms,
    int record_delta_sec);
int cv_policy_app_in_active_block_sets(
    cv_policy_t *p,
    const char *proc_name,
    int cur_min,
    int cur_day_key,
    uint64_t now_mono_ms,
    int record_delta_sec);

/* Frozen Screen lock helpers. */
int cv_policy_is_frozen_now(
    const cv_policy_t *p,
    uint64_t now_epoch_sec,
    int cur_min,
    uint64_t *remaining_sec_out,
    char *reason_out,
    size_t reason_cap);
int cv_policy_start_freeze(cv_policy_t *p, uint64_t now_epoch_sec, int minutes, const char *reason);
int cv_policy_unlock_frozen(cv_policy_t *p, const char *passcode);

/* Extension Tamper Watchdog pure-C JSON inspectors.
 * Return 1 if tampered/disabled, 0 if healthy, -1 if extension entry not present yet. */
int cv_inspect_chromium_prefs_tampered(const char *json, size_t len, const char *ext_id);
int cv_inspect_firefox_extensions_tampered(const char *json, size_t len, const char *gecko_id);

/* Lightweight INI/KV state persistence (zero external JSON parser deps, XP-safe). */
int cv_policy_serialize(const cv_policy_t *p, char *buf, size_t cap);
int cv_policy_deserialize(cv_policy_t *p, const char *buf, size_t len);

#endif /* COREVETO_POLICY_H */
