/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Host unit tests for CoreVeto Classic platform-independent modules.
 */
#include "blocklist.h"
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
    char buf[4096];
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

int main(void) {
    test_ed25519_rfc8032();
    test_dns_wire();
    test_blocklist();
    test_keywords();
    test_policy_and_cooldowns();
    printf("ALL CLASSIC HOST TESTS PASSED.\n");
    return 0;
}
