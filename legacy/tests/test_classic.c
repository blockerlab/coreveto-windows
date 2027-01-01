/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Host unit tests for CoreVeto Classic platform-independent modules.
 */
#ifdef NDEBUG
#undef NDEBUG
#endif
#include "blocklist.h"
#include "context_brain.h"
#include "dns_wire.h"
#include "ed25519_verify.h"
#include "keyword_match.h"
#include "policy.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

/* Required on Linux host builds when MBEDTLS_ENTROPY_HARDWARE_ALT is set. */
int mbedtls_hardware_poll(void *data, unsigned char *output, size_t len, size_t *olen) {
    (void)data;
    FILE *fp = fopen("/dev/urandom", "rb");
    if (!fp) return -1;
    *olen = fread(output, 1, len, fp);
    fclose(fp);
    return *olen == len ? 0 : -1;
}

static void hex_to_bytes(const char *hex, uint8_t *out, size_t len) {
    for (size_t i = 0; i < len; i++) {
        unsigned int v = 0;
        assert(sscanf(hex + 2 * i, "%2x", &v) == 1);
        out[i] = (uint8_t)v;
    }
}

static void test_ed25519_rfc8032(void) {
    /* RFC 8032 Section 7.1 TEST 1 (empty message) */
    uint8_t pk[32], sig[64];
    hex_to_bytes("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", pk, 32);
    hex_to_bytes(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        sig, 64);
    assert(cv_ed25519_verify(sig, NULL, 0, pk) == 1);

    /* Tampered byte must fail */
    sig[0] ^= 0x01;
    assert(cv_ed25519_verify(sig, NULL, 0, pk) == 0);
    sig[0] ^= 0x01;

    /* Non-empty message must fail against empty-message signature */
    assert(cv_ed25519_verify(sig, (const uint8_t *)"x", 1, pk) == 0);

    /* RFC 8032 Section 7.1 TEST 2 (single byte 0x72) */
    hex_to_bytes("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", pk, 32);
    hex_to_bytes(
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        sig, 64);
    uint8_t msg2[1] = {0x72};
    assert(cv_ed25519_verify(sig, msg2, 1, pk) == 1);
    printf("PASS: test_ed25519_rfc8032\n");
}

static void test_dns_wire(void) {
    /* Query for www.google.com A */
    const uint8_t q[] = {
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        3,'w','w','w', 6,'G','o','o','g','l','e', 3,'c','o','m', 0,
        0x00, 0x01, 0x00, 0x01
    };
    cv_dns_query_t parsed;
    assert(cv_dns_parse_query(q, sizeof(q), &parsed) == 1);
    assert(parsed.id == 0x1234);
    assert(parsed.qtype == CV_DNS_TYPE_A);
    assert(strcmp(parsed.qname, "www.google.com") == 0);
    const char *ss = cv_safesearch_cname(parsed.qname, 1, 2);
    assert(ss && strcmp(ss, "forcesafesearch.google.com") == 0);
    assert(strcmp(cv_safesearch_cname("www.youtube.com", 1, 2), "restrict.youtube.com") == 0);
    assert(strcmp(cv_safesearch_cname("www.youtube.com", 1, 1), "restrictmoderate.youtube.com") == 0);

    uint8_t reply[256];
    size_t rlen = cv_dns_build_blocked_reply(q, sizeof(q), &parsed, reply, sizeof(reply));
    assert(rlen == sizeof(q) + 16);
    assert(reply[rlen - 1] == 0 && reply[rlen - 2] == 0 && reply[rlen - 3] == 0 && reply[rlen - 4] == 0);

    size_t clen = cv_dns_build_cname_reply(q, sizeof(q), &parsed, ss, 300, reply, sizeof(reply));
    assert(clen > sizeof(q));

    /* SafeSearch A-record query build, reply build, extraction, and fallback IP */
    uint8_t uq[256], ar[256], ip4[4] = {0}, fb[4] = {0};
    size_t uqlen = cv_dns_build_query_packet(0xABCD, ss, CV_DNS_TYPE_A, uq, sizeof(uq));
    assert(uqlen > 12);
    assert(cv_safesearch_fallback_ip4(ss, fb) == 1 && fb[0] == 216 && fb[3] == 120);
    size_t alen = cv_dns_build_a_reply(q, sizeof(q), &parsed, fb, 300, ar, sizeof(ar));
    assert(alen == sizeof(q) + 16);
    assert(cv_dns_extract_first_a_record(ar, alen, ip4) == 1);
    assert(ip4[0] == 216 && ip4[1] == 239 && ip4[2] == 38 && ip4[3] == 120);
    printf("PASS: test_dns_wire\n");
}

static void test_blocklist(void) {
    cv_blocklist_t bl;
    cv_blocklist_init(&bl);
    const char *feed = "# comment\n0.0.0.0 bad.example\nhttps://sub.worse.example/path\n";
    assert(cv_blocklist_load_text(&bl, feed, strlen(feed), 0) == 2);
    assert(cv_blocklist_is_blocked(&bl, "bad.example") == 1);
    assert(cv_blocklist_is_blocked(&bl, "a.b.bad.example") == 1);
    assert(cv_blocklist_is_blocked(&bl, "sub.worse.example") == 1);
    assert(cv_blocklist_is_blocked(&bl, "doh.cleanbrowsing.org") == 1);
    assert(cv_blocklist_add_domain(&bl, "good.bad.example", 1) == 1);
    assert(cv_blocklist_is_blocked(&bl, "good.bad.example") == 0);
    assert(cv_blocklist_is_blocked(&bl, "bad.example") == 1);
    cv_blocklist_free(&bl);
    printf("PASS: test_blocklist\n");
}

static void test_keywords(void) {
    cv_keyword_matcher_t m;
    cv_kw_init(&m);
    cv_kw_add_keyword(&m, "blockedterm");
    cv_kw_add_substring(&m, "badpath123");
    cv_kw_add_ignored(&m, "ignoredterm");
    cv_kw_add_keyword(&m, "ignoredterm");

    char hit[128] = {0};
    /* Zero-width space injection must still be caught */
    assert(cv_kw_match(&m, "test block\xE2\x80\x8B""edterm page", hit, sizeof(hit)) == 1);
    assert(strcmp(hit, "blockedterm") == 0);
    assert(cv_kw_match(&m, "notblockedtermhere", hit, sizeof(hit)) == 0);
    assert(cv_kw_match(&m, "https://x.com/badpath123/foo", hit, sizeof(hit)) == 1);
    assert(cv_kw_match(&m, "this has ignoredterm inside", hit, sizeof(hit)) == 0);
    cv_kw_free(&m);
    printf("PASS: test_keywords\n");
}

static void test_policy_and_cooldowns(void) {
    cv_policy_t p, p2;
    cv_policy_set_defaults(&p);
    uint8_t salt[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
    cv_policy_set_passcode(&p, "S3cure!Pass", salt);
    assert(cv_policy_verify_passcode(&p, "S3cure!Pass") == 1);
    assert(cv_policy_verify_passcode(&p, "wrong") == 0);

    /* Tightening applies immediately; weakening waits for cooldown */
    assert(cv_policy_request_change(&p, "block_unmanaged_browsers", "Block unmanaged", "1", CV_SEV_STANDARD, 1, 1000) == 1);
    assert(p.block_unmanaged_browsers == 1);
    assert(cv_policy_request_change(&p, "firewall_lock_enabled", "Disable FW", "0", CV_SEV_CRITICAL, 0, 1000) == 2);
    assert(p.firewall_lock_enabled == 1);
    uint32_t cid = p.pending[0].id;
    assert(cv_policy_confirm_change(&p, cid, 1000 + 60000) == 0); /* Too early */
    assert(cv_policy_confirm_change(&p, cid, 1000 + 60ULL * 60ULL * 1000ULL + 10) == 1);
    assert(p.firewall_lock_enabled == 0);

    /* Serialize/deserialize round-trip (including active pending cooldown change) */
    assert(cv_policy_request_change(&p, "dns_enabled", "Disable DNS", "0", CV_SEV_STANDARD, 0, 2000) == 2);
    char buf[16384];
    assert(cv_policy_serialize(&p, buf, sizeof(buf)) > 0);
    assert(cv_policy_deserialize(&p2, buf, strlen(buf)) == 1);
    assert(cv_policy_verify_passcode(&p2, "S3cure!Pass") == 1);
    assert(p2.block_unmanaged_browsers == 1);
    assert(p2.pending[0].active == 1 && strcmp(p2.pending[0].key, "dns_enabled") == 0);
    assert(cv_policy_confirm_change(&p2, p2.pending[0].id, 2000 + 16ULL * 60ULL * 1000ULL) == 1);
    assert(p2.dns_enabled == 0);

    /* Semver checks */
    cv_semver_t v1, v2;
    assert(cv_semver_parse("v1.5.0", &v1) && cv_semver_parse("2.0.0", &v2));
    assert(cv_semver_compare(v1, v2) < 0);
    printf("PASS: test_policy_and_cooldowns\n");
}

static void test_companion_and_starter_profiles(void) {
    cv_policy_t p, p2;
    cv_policy_set_defaults(&p);
    cv_policy_apply_starter_profile(&p, "minimalist");
    assert(p.distraction_presets_mask == CV_PRESET_ALL_MASK);
    assert(strcmp(p.doh_provider_id, "adguard-family") == 0);
    assert(p.youtube_restricted_mode == 2);
    assert(p.standard_cooldown_minutes >= 30 && p.critical_cooldown_minutes >= 240);

    cv_policy_apply_starter_profile(&p, "focus");
    assert((p.distraction_presets_mask & CV_PRESET_YOUTUBE_SHORTS) != 0);
    assert(p.block_vpns_enabled == 0);

    snprintf(p.block_page_style, sizeof(p.block_page_style), "simple");
    snprintf(p.media_rules_spec, sizeof(p.media_rules_spec), "example.com|blockImagesOnly||0;news.org|blotSelectors|.ad,.promo|1999999999000");
    snprintf(p.custom_blocked_keywords, sizeof(p.custom_blocked_keywords), "badterm, otherterm");
    snprintf(p.custom_allowed_domains, sizeof(p.custom_allowed_domains), "docs.example");
    snprintf(p.offline_sandbox_apps, sizeof(p.offline_sandbox_apps), "C:\\Apps\\Tool.exe");

    char json[8192];
    assert(cv_policy_build_companion_json(&p, json, sizeof(json)) > 0);
    assert(strstr(json, "\"schemaVersion\":1") != NULL);
    assert(strstr(json, "\"blockPageStyle\":\"simple\"") != NULL);
    assert(strstr(json, "\"youtubeShorts\"") != NULL);
    assert(strstr(json, "\"blockImagesOnly\"") != NULL);
    assert(strstr(json, "\"blotSelectors\"") != NULL);
    assert(strstr(json, "\"fleeKeywords\":[\"badterm\",\"otherterm\"]") != NULL);
    assert(strstr(json, "\"allowedDomains\":[\"docs.example\"]") != NULL);
    assert(strstr(json, "\"expiresAtEpochMs\":1999999999000") != NULL);

    char plist[8192];
    assert(cv_policy_build_companion_plist_xml(&p, plist, sizeof(plist)) > 0);
    assert(strstr(plist, "<key>distractionPresets</key>") != NULL);
    assert(strstr(plist, "<string>youtubeShorts</string>") != NULL);
    assert(strstr(plist, "<key>blockPageStyle</key><string>simple</string>") != NULL);
    assert(strstr(plist, "<key>mediaRules</key>") != NULL);

    char buf[16384];
    assert(cv_policy_serialize(&p, buf, sizeof(buf)) > 0);
    assert(cv_policy_deserialize(&p2, buf, strlen(buf)) == 1);
    assert(p2.distraction_presets_mask == p.distraction_presets_mask);
    assert(strcmp(p2.block_page_style, "simple") == 0);
    assert(strstr(p2.media_rules_spec, "example.com|blockImagesOnly") != NULL);
    assert(strcmp(p2.offline_sandbox_apps, "C:\\Apps\\Tool.exe") == 0);
    printf("PASS: test_companion_and_starter_profiles\n");
}

static void test_blocksets_budgets_and_freeze(void) {
    /* Schedule daytime and overnight wrap */
    assert(cv_schedule_is_active(9 * 60, 17 * 60, 10 * 60) == 1);
    assert(cv_schedule_is_active(9 * 60, 17 * 60, 20 * 60) == 0);
    assert(cv_schedule_is_active(22 * 60, 6 * 60, 23 * 60) == 1);
    assert(cv_schedule_is_active(22 * 60, 6 * 60, 2 * 60) == 1);
    assert(cv_schedule_is_active(22 * 60, 6 * 60, 12 * 60) == 0);

    cv_policy_t p, p2;
    cv_policy_set_defaults(&p);
    cv_block_set_t *bs = &p.block_sets[0];
    bs->active = 1;
    bs->enabled = 1;
    snprintf(bs->name, sizeof(bs->name), "Social Rolling");
    snprintf(bs->domains, sizeof(bs->domains), "reddit.com,x.com");
    snprintf(bs->apps, sizeof(bs->apps), "discord");
    bs->schedule_enabled = 1;
    bs->start_minute = 9 * 60;
    bs->end_minute = 17 * 60;
    bs->budget_mode = CV_BUDGET_ROLLING;
    bs->allowed_minutes = 1;  /* 60s allowed per 60m window */
    bs->window_minutes = 60;

    /* Outside schedule -> not blocked */
    assert(cv_policy_domain_in_active_block_sets(&p, "www.reddit.com", 20 * 60, 20261224, 1000, 30) == 0);
    /* Inside schedule: 30s used -> allowed; +30s -> exhausted and blocked */
    assert(cv_policy_domain_in_active_block_sets(&p, "www.reddit.com", 10 * 60, 20261224, 1000, 30) == 0);
    assert(cv_policy_domain_in_active_block_sets(&p, "www.reddit.com", 10 * 60, 20261224, 2000, 30) == 1);
    assert(cv_policy_app_in_active_block_sets(&p, "Discord", 10 * 60, 20261224, 3000, 0) == 1);
    /* After rolling window expires -> allowed again */
    assert(cv_policy_domain_in_active_block_sets(&p, "www.reddit.com", 10 * 60, 20261224, 1000 + 61ULL * 60000ULL, 10) == 0);

    /* Daily budget reset on next day key */
    bs->budget_mode = CV_BUDGET_DAILY;
    bs->allowed_minutes = 1;
    bs->used_seconds_today = 60;
    bs->last_day_key = 20261224;
    assert(cv_policy_domain_in_active_block_sets(&p, "x.com", 10 * 60, 20261224, 5000, 0) == 1);
    assert(cv_policy_domain_in_active_block_sets(&p, "x.com", 10 * 60, 20261225, 6000, 10) == 0);

    /* Frozen screen manual + passcode unlock */
    uint8_t salt[16] = {9,8,7,6,5,4,3,2,1,0,1,2,3,4,5,6};
    cv_policy_set_passcode(&p, "FreezePass9", salt);
    assert(cv_policy_start_freeze(&p, 10000, 30, "Deep Work") == 1);
    uint64_t rem = 0; char reason[96] = {0};
    assert(cv_policy_is_frozen_now(&p, 10060, 10 * 60, &rem, reason, sizeof(reason)) == 1);
    assert(rem == 1740 && strcmp(reason, "Deep Work") == 0);
    assert(cv_policy_unlock_frozen(&p, "wrong") == 0);
    assert(cv_policy_is_frozen_now(&p, 10060, 10 * 60, &rem, NULL, 0) == 1);
    assert(cv_policy_unlock_frozen(&p, "FreezePass9") == 1);
    assert(cv_policy_is_frozen_now(&p, 10060, 10 * 60, &rem, NULL, 0) == 0);

    /* Round-trip block sets & freeze state */
    bs->enforce_frozen_screen = 1;
    char buf[16384];
    assert(cv_policy_serialize(&p, buf, sizeof(buf)) > 0);
    assert(cv_policy_deserialize(&p2, buf, strlen(buf)) == 1);
    assert(p2.block_sets[0].active == 1 && strcmp(p2.block_sets[0].name, "Social Rolling") == 0);
    assert(p2.block_sets[0].enforce_frozen_screen == 1);
    assert(cv_policy_is_frozen_now(&p2, 10060, 10 * 60, &rem, reason, sizeof(reason)) == 1);
    printf("PASS: test_blocksets_budgets_and_freeze\n");
}

static void test_habits_tamper_and_manifest_sha256(void) {
    cv_policy_t p, p2;
    cv_policy_set_defaults(&p);
    cv_policy_log_event(&p, "2026-12-24 23:10:00", "DnsBlocked", "a.example", "rule");
    cv_policy_log_event(&p, "2026-12-24 23:45:00", "DnsBlocked", "b.example", "rule");
    cv_policy_log_event(&p, "2026-12-25 00:15:00", "DnsBlocked", "c.example", "rule");
    cv_policy_log_event(&p, "2026-12-24 14:00:00", "DnsBlocked", "d.example", "rule");
    cv_habit_summary_t hs;
    cv_policy_compute_habit_insights(&p, &hs);
    assert(hs.total_blocks == 4);
    assert(hs.peak_start_hour == 23 && hs.peak_end_hour == 1);
    assert(hs.peak_window_blocks == 3 && hs.peak_share_pct == 75);
    assert(strstr(hs.coaching_hint, "22:30") != NULL);

    char buf[16384];
    assert(cv_policy_serialize(&p, buf, sizeof(buf)) > 0);
    assert(cv_policy_deserialize(&p2, buf, strlen(buf)) == 1);
    assert(p2.hourly_blocks[23] == 2 && p2.hourly_blocks[0] == 1 && p2.hourly_blocks[14] == 1);

    /* Chromium tamper inspection */
    const char *chr_ok = "{\"extensions\":{\"settings\":{\"ojggippnioiklpoieenpbgkndnnmobel\":{\"state\":1,\"disable_reasons\":[]}}}}";
    const char *chr_dis = "{\"extensions\":{\"settings\":{\"ojggippnioiklpoieenpbgkndnnmobel\":{\"state\":0,\"disable_reasons\":[1]}}}}";
    assert(cv_inspect_chromium_prefs_tampered(chr_ok, strlen(chr_ok), "ojggippnioiklpoieenpbgkndnnmobel") == 0);
    assert(cv_inspect_chromium_prefs_tampered(chr_dis, strlen(chr_dis), "ojggippnioiklpoieenpbgkndnnmobel") == 1);
    assert(cv_inspect_chromium_prefs_tampered(chr_ok, strlen(chr_ok), "missingid") == -1);

    /* Firefox tamper inspection */
    const char *ff_ok = "{\"addons\":[{\"id\":\"coreveto@blockerlab.com\",\"active\":true,\"userDisabled\":false,\"appDisabled\":false}]}";
    const char *ff_dis = "{\"addons\":[{\"id\":\"coreveto@blockerlab.com\",\"active\":false,\"userDisabled\":true,\"appDisabled\":false}]}";
    assert(cv_inspect_firefox_extensions_tampered(ff_ok, strlen(ff_ok), "coreveto@blockerlab.com") == 0);
    assert(cv_inspect_firefox_extensions_tampered(ff_dis, strlen(ff_dis), "coreveto@blockerlab.com") == 1);

    /* Manifest SHA-256 verification (both Windows classicArtifacts array and macOS flat classicZipSHA256 key) */
    const uint8_t sample[] = "abc";
    char hex[65];
    assert(cv_sha256_hex(sample, 3, hex) == 1);
    assert(strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0);
    const char *manifest_win = "{\"classicArtifacts\":[{\"name\":\"CoreVeto-Classic-win-x64-Setup-1.6.1.exe\",\"sha256\":\"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\"}]}";
    assert(cv_verify_manifest_artifact_sha256(manifest_win, "CoreVeto-Classic-win-x64-Setup-1.6.1.exe", sample, 3) == 1);
    assert(cv_verify_manifest_artifact_sha256(manifest_win, "CoreVeto-Classic-win-x64-Setup-1.6.1.exe", (const uint8_t *)"abd", 3) == 0);
    const char *manifest_mac = "{\"classicZipSHA256\":\"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\",\"version\":\"1.8.1\"}";
    assert(cv_verify_manifest_artifact_sha256(manifest_mac, "CoreVeto-Classic-macOS.zip", sample, 3) == 1);
    assert(cv_verify_manifest_artifact_sha256(manifest_mac, "CoreVeto-Classic-macOS.zip", (const uint8_t *)"abd", 3) == 0);

    /* Reject malformed envelope & accept both keyID/manifestJSONBase64 and keyId/manifestJsonBase64 casing */
    char err[128] = {0};
    assert(cv_verify_release_signature_json_ex("{\"keyID\":\"x\",\"manifestJSONBase64\":\"e30=\",\"signatureBase64\":\"AA==\"}", 66,
           "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "x", "1.0.0", 0, NULL, NULL, 0, err, sizeof(err)) == 0);
    printf("PASS: test_habits_tamper_and_manifest_sha256\n");
}

static void test_context_brain_ml(void) {
    /* Safe dev app / medical context suppresses false positives on ambiguous keywords */
    assert(cv_context_brain_should_allow("Code", "ContextBrain.swift", "", "breast") == 1);
    assert(cv_context_brain_should_allow("Safari", "Breast cancer screening",
           "https://www.mayoclinic.org/diseases-conditions/breast-cancer", "breast") == 1);
    /* Explicit adult context stays blocked */
    assert(cv_context_brain_should_allow("Safari", "Watch free porn nudes 18+ xxx",
           "https://example.xyz/nsfw", "nudes") == 0);
    /* Proactive CVML v1: clean homepages & work stay allowed; explicit adult blocks */
    assert(cv_context_brain_evaluate_proactive("Safari", "Zoho", "https://www.zoho.com/") == 0);
    assert(cv_context_brain_evaluate_proactive("Safari", "Facebook", "https://www.facebook.com/") == 0);
    assert(cv_context_brain_evaluate_proactive("Code", "test fixtures", "") == 0);
    assert(cv_context_brain_evaluate_proactive("Safari", "Free hardcore porn videos xxx 18+ nudes",
           "https://free-porn-videos-xxx.xyz/watch") == 1);
    printf("PASS: test_context_brain_ml\n");
}

int main(void) {
    test_ed25519_rfc8032();
    test_dns_wire();
    test_blocklist();
    test_keywords();
    test_policy_and_cooldowns();
    test_companion_and_starter_profiles();
    test_blocksets_budgets_and_freeze();
    test_habits_tamper_and_manifest_sha256();
    test_context_brain_ml();
    printf("ALL CLASSIC HOST TESTS PASSED.\n");
    return 0;
}
#ifdef __APPLE__
#include <time.h>
unsigned long long mbedtls_ms_time(void) {
    return (unsigned long long)time(NULL) * 1000ULL;
}
#endif
