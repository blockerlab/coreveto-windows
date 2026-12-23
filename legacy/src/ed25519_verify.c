/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Clean-room RFC 8032 Ed25519 signature verifier over GF(2^255 - 19) using mbedTLS SHA-512.
 */
#include "ed25519_verify.h"
#include <mbedtls/base64.h>
#include <mbedtls/sha256.h>
#include <mbedtls/sha512.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef int64_t fe[16];

static const fe FE_ZERO = {0};
static const fe FE_ONE = {1};
/* d = -121665 / 121666 mod p */
static const fe ED_D = {
    0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070,
    0xe898, 0x7779, 0x4079, 0x8cc7, 0xfe73, 0x2b6f, 0x6cee, 0x5203
};
/* sqrt(-1) mod p */
static const fe ED_SQRT_M1 = {
    0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43,
    0xd7a7, 0x3dfb, 0x0099, 0x2b4d, 0xdf0b, 0x4fc1, 0x2480, 0x2b83
};
/* Basepoint B = (Bx, By) */
static const fe ED_BX = {
    0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c,
    0xdc5c, 0xfdd6, 0xe231, 0xc0a4, 0x53fe, 0xcd6e, 0x36d3, 0x2169
};
static const fe ED_BY = {
    0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
    0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666
};
/* Group order L */
static const uint8_t ED_L[32] = {
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
    0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10
};

static void fe_copy(fe out, const fe a) { memcpy(out, a, sizeof(fe)); }

static void fe_carry(fe h) {
    int i;
    for (i = 0; i < 16; i++) {
        int64_t c = h[i] >> 16;
        h[i] -= c << 16;
        if (i < 15) h[i + 1] += c;
        else h[0] += 38 * c;
    }
}

static void fe_add(fe out, const fe a, const fe b) {
    int i;
    for (i = 0; i < 16; i++) out[i] = a[i] + b[i];
}

static void fe_sub(fe out, const fe a, const fe b) {
    int i;
    for (i = 0; i < 16; i++) out[i] = a[i] - b[i];
}

static void fe_mul(fe out, const fe a, const fe b) {
    int64_t t[31] = {0};
    int i, j;
    for (i = 0; i < 16; i++)
        for (j = 0; j < 16; j++)
            t[i + j] += a[i] * b[j];
    for (i = 0; i < 15; i++)
        t[i] += 38 * t[i + 16];
    for (i = 0; i < 16; i++) out[i] = t[i];
    fe_carry(out);
    fe_carry(out);
}

static void fe_sq(fe out, const fe a) { fe_mul(out, a, a); }

static void fe_cswap(fe p, fe q, int b) {
    int64_t mask = -(int64_t)(b & 1);
    int i;
    for (i = 0; i < 16; i++) {
        int64_t t = mask & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

static void fe_pack(uint8_t out[32], const fe n) {
    fe t;
    int i, j;
    fe_copy(t, n);
    fe_carry(t);
    fe_carry(t);
    fe_carry(t);
    for (j = 0; j < 2; j++) {
        fe m;
        int64_t c;
        m[0] = t[0] - 0xffed;
        for (i = 1; i < 15; i++) {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        c = (m[15] >> 16) & 1;
        m[14] &= 0xffff;
        fe_cswap(t, m, 1 - (int)c);
    }
    for (i = 0; i < 16; i++) {
        out[2 * i] = (uint8_t)(t[i] & 0xff);
        out[2 * i + 1] = (uint8_t)(t[i] >> 8);
    }
}

static void fe_unpack(fe out, const uint8_t s[32]) {
    int i;
    for (i = 0; i < 16; i++)
        out[i] = (int64_t)s[2 * i] + ((int64_t)s[2 * i + 1] << 8);
    out[15] &= 0x7fff;
}

static void fe_pow2523(fe out, const fe z) {
    fe t;
    int i;
    fe_copy(t, z);
    for (i = 250; i >= 0; i--) {
        fe_sq(t, t);
        if (i != 1) fe_mul(t, t, z);
    }
    fe_copy(out, t);
}

static void fe_inv(fe out, const fe z) {
    fe t;
    int i;
    fe_copy(t, z);
    for (i = 253; i >= 0; i--) {
        fe_sq(t, t);
        if (i != 2 && i != 4) fe_mul(t, t, z);
    }
    fe_copy(out, t);
}

typedef struct ge_p3 { fe x, y, z, t; } ge_p3;

static void ge_zero(ge_p3 *p) {
    fe_copy(p->x, FE_ZERO);
    fe_copy(p->y, FE_ONE);
    fe_copy(p->z, FE_ONE);
    fe_copy(p->t, FE_ZERO);
}

static void ge_add(ge_p3 *r, const ge_p3 *p, const ge_p3 *q) {
    fe a, b, c, d, e, f, g, h, t1, t2;
    fe_sub(t1, p->y, p->x);
    fe_sub(t2, q->y, q->x);
    fe_mul(a, t1, t2);
    fe_add(t1, p->y, p->x);
    fe_add(t2, q->y, q->x);
    fe_mul(b, t1, t2);
    fe_mul(c, p->t, q->t);
    fe_mul(c, c, ED_D);
    fe_add(c, c, c);
    fe_mul(d, p->z, q->z);
    fe_add(d, d, d);
    fe_sub(e, b, a);
    fe_sub(f, d, c);
    fe_add(g, d, c);
    fe_add(h, b, a);
    fe_mul(r->x, e, f);
    fe_mul(r->y, g, h);
    fe_mul(r->z, f, g);
    fe_mul(r->t, e, h);
}

static void ge_scalarmult(ge_p3 *r, const ge_p3 *base, const uint8_t s[32]) {
    ge_p3 acc, q;
    int i;
    ge_zero(&acc);
    q = *base;
    for (i = 255; i >= 0; i--) {
        int bit = (s[i >> 3] >> (i & 7)) & 1;
        ge_add(&acc, &acc, &acc);
        if (bit) ge_add(&acc, &acc, &q);
    }
    *r = acc;
}

static void ge_pack(uint8_t out[32], const ge_p3 *p) {
    fe zi, tx, ty;
    uint8_t xb[32];
    fe_inv(zi, p->z);
    fe_mul(tx, p->x, zi);
    fe_mul(ty, p->y, zi);
    fe_pack(out, ty);
    fe_pack(xb, tx);
    out[31] ^= (uint8_t)((xb[0] & 1) << 7);
}

static int ge_unpack(ge_p3 *p, const uint8_t s[32]) {
    fe y, y2, u, v, v2, v3, v7, x, x2, check, chk2;
    uint8_t cb[32], xb[32];
    /* Verify canonical y < p */
    fe_unpack(y, s);
    fe_pack(cb, y);
    cb[31] |= (uint8_t)(s[31] & 0x80);
    if (memcmp(cb, s, 32) != 0) return 0;

    fe_copy(p->y, y);
    fe_copy(p->z, FE_ONE);
    fe_sq(y2, y);
    fe_sub(u, y2, FE_ONE);        /* u = y^2 - 1 */
    fe_mul(v, y2, ED_D);
    fe_add(v, v, FE_ONE);         /* v = d*y^2 + 1 */
    fe_sq(v2, v);
    fe_mul(v3, v2, v);
    fe_sq(v7, v3);
    fe_mul(v7, v7, v);            /* v^7 */
    fe_mul(x, u, v7);
    fe_pow2523(x, x);             /* (u*v^7)^((p-5)/8) */
    fe_mul(x, x, u);
    fe_mul(x, x, v3);             /* x = u*v^3*(u*v^7)^((p-5)/8) */

    fe_sq(x2, x);
    fe_mul(check, x2, v);
    fe_sub(chk2, check, u);
    fe_pack(cb, chk2);
    if (memcmp(cb, "\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0", 32) != 0) {
        fe_add(chk2, check, u);
        fe_pack(cb, chk2);
        if (memcmp(cb, "\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0", 32) != 0)
            return 0;
        fe_mul(x, x, ED_SQRT_M1);
    }

    fe_pack(xb, x);
    if ((xb[0] & 1) != (s[31] >> 7)) {
        fe_sub(x, FE_ZERO, x);
    }
    fe_copy(p->x, x);
    fe_mul(p->t, p->x, p->y);
    return 1;
}

static int scalar_lt_l(const uint8_t s[32]) {
    int i;
    for (i = 31; i >= 0; i--) {
        if (s[i] < ED_L[i]) return 1;
        if (s[i] > ED_L[i]) return 0;
    }
    return 0;
}

/* Reduce 64-byte little-endian integer mod L using simple double-and-add on uint8_t[32] */
static void sc_reduce64(uint8_t out[32], const uint8_t h[64]) {
    uint8_t acc[32] = {0};
    int i;
    for (i = 511; i >= 0; i--) {
        int bit = (h[i >> 3] >> (i & 7)) & 1;
        uint32_t carry = (uint32_t)bit;
        int j, ge = 1;
        for (j = 0; j < 32; j++) {
            uint32_t v = ((uint32_t)acc[j] << 1) | carry;
            acc[j] = (uint8_t)(v & 0xff);
            carry = v >> 8;
        }
        if (carry == 0) {
            for (j = 31; j >= 0; j--) {
                if (acc[j] > ED_L[j]) { ge = 1; break; }
                if (acc[j] < ED_L[j]) { ge = 0; break; }
            }
        }
        if (ge) {
            int borrow = 0;
            for (j = 0; j < 32; j++) {
                int diff = (int)acc[j] - (int)ED_L[j] - borrow;
                if (diff < 0) { diff += 256; borrow = 1; } else borrow = 0;
                acc[j] = (uint8_t)diff;
            }
        }
    }
    memcpy(out, acc, 32);
}

int cv_ed25519_verify(const uint8_t sig[64], const uint8_t *msg, size_t msg_len, const uint8_t pubkey[32]) {
    ge_p3 A, B, sB, kA, rhs;
    uint8_t h[64], k[32], rhs_bytes[32];
    mbedtls_sha512_context ctx;

    if (!sig || !pubkey) return 0;
    if (!scalar_lt_l(sig + 32)) return 0;
    if (!ge_unpack(&A, pubkey)) return 0;

    mbedtls_sha512_init(&ctx);
    mbedtls_sha512_starts(&ctx, 0);
    mbedtls_sha512_update(&ctx, sig, 32);
    mbedtls_sha512_update(&ctx, pubkey, 32);
    if (msg && msg_len > 0) mbedtls_sha512_update(&ctx, msg, msg_len);
    mbedtls_sha512_finish(&ctx, h);
    mbedtls_sha512_free(&ctx);
    sc_reduce64(k, h);

    fe_copy(B.x, ED_BX);
    fe_copy(B.y, ED_BY);
    fe_copy(B.z, FE_ONE);
    fe_mul(B.t, ED_BX, ED_BY);

    /* RFC 8032 check: [S]B == R + [k]A (equivalently [S]B + [k](-A) == R) */
    ge_scalarmult(&sB, &B, sig + 32);
    fe_sub(A.x, FE_ZERO, A.x);
    fe_sub(A.t, FE_ZERO, A.t);
    ge_scalarmult(&kA, &A, k);
    ge_add(&rhs, &sB, &kA);
    ge_pack(rhs_bytes, &rhs);

    return memcmp(rhs_bytes, sig, 32) == 0 ? 1 : 0;
}

int cv_semver_parse(const char *s, cv_semver_t *out) {
    int maj = 0, min = 0, pat = 0;
    const char *p;
    if (!s || !out) return 0;
    while (*s == ' ' || *s == '\t') s++;
    if (*s == 'v' || *s == 'V') s++;
    p = s;
    if (*p < '0' || *p > '9') return 0;
    while (*p >= '0' && *p <= '9') { maj = maj * 10 + (*p - '0'); p++; }
    if (*p != '.') return 0;
    p++;
    if (*p < '0' || *p > '9') return 0;
    while (*p >= '0' && *p <= '9') { min = min * 10 + (*p - '0'); p++; }
    if (*p == '.') {
        p++;
        if (*p < '0' || *p > '9') return 0;
        while (*p >= '0' && *p <= '9') { pat = pat * 10 + (*p - '0'); p++; }
    }
    out->major = maj;
    out->minor = min;
    out->patch = pat;
    return 1;
}

int cv_semver_compare(cv_semver_t a, cv_semver_t b) {
    if (a.major != b.major) return a.major < b.major ? -1 : 1;
    if (a.minor != b.minor) return a.minor < b.minor ? -1 : 1;
    if (a.patch != b.patch) return a.patch < b.patch ? -1 : 1;
    return 0;
}

/* Minimal JSON string/int extractor for flat trusted/signed envelopes */
static int json_extract_string(const char *json, size_t len, const char *key, char *out, size_t out_cap) {
    char needle[96];
    const char *p, *end = json + len;
    int nlen = snprintf(needle, sizeof(needle), "\"%s\"", key);
    if (nlen <= 0 || (size_t)nlen >= sizeof(needle)) return 0;
    p = strstr(json, needle);
    if (!p || p >= end) return 0;
    p += nlen;
    while (p < end && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) p++;
    if (p >= end || *p != ':') return 0;
    p++;
    while (p < end && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) p++;
    if (p >= end || *p != '"') return 0;
    p++;
    size_t i = 0;
    while (p < end && *p != '"') {
        if (*p == '\\' && p + 1 < end) p++;
        if (i + 1 < out_cap) out[i++] = *p;
        else return 0;
        p++;
    }
    if (p >= end || *p != '"') return 0;
    out[i] = '\0';
    return 1;
}

static int json_extract_int(const char *json, size_t len, const char *key, int *out) {
    char needle[96];
    const char *p, *end = json + len;
    int nlen = snprintf(needle, sizeof(needle), "\"%s\"", key);
    if (nlen <= 0) return 0;
    p = strstr(json, needle);
    if (!p || p >= end) return 0;
    p += nlen;
    while (p < end && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) p++;
    if (p >= end || *p != ':') return 0;
    p++;
    while (p < end && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) p++;
    if (p >= end) return 0;
    *out = (int)strtol(p, NULL, 10);
    return 1;
}

static int eq_ci(const char *a, const char *b) {
    while (*a && *b) {
        char ca = (*a >= 'A' && *a <= 'Z') ? (char)(*a + 32) : *a;
        char cb = (*b >= 'A' && *b <= 'Z') ? (char)(*b + 32) : *b;
        if (ca != cb) return 0;
        a++; b++;
    }
    return *a == *b;
}

int cv_verify_release_signature_json_ex(
    const char *envelope_json,
    size_t envelope_len,
    const char *pubkey_b64,
    const char *expected_key_id,
    const char *installed_ver,
    int require_strictly_newer,
    cv_release_info_t *out_info,
    char *manifest_out,
    size_t manifest_cap,
    char *err_buf,
    size_t err_cap)
{
    char key_id[64] = {0};
    char *manifest_b64 = NULL;
    char sig_b64[256] = {0};
    uint8_t pubkey[32], sig[64];
    size_t olen = 0, manifest_b64_cap = envelope_len + 16;
    uint8_t *manifest_bytes = NULL;
    int ok = 0;

    if (manifest_out && manifest_cap) manifest_out[0] = '\0';
    if (err_buf && err_cap) err_buf[0] = '\0';
    if (!envelope_json || envelope_len == 0 || !pubkey_b64) {
        if (err_buf) snprintf(err_buf, err_cap, "Missing release signature envelope.");
        return 0;
    }

    manifest_b64 = (char *)calloc(manifest_b64_cap, 1);
    if (!manifest_b64) return 0;

    if (mbedtls_base64_decode(pubkey, sizeof(pubkey), &olen, (const unsigned char *)pubkey_b64, strlen(pubkey_b64)) != 0 || olen != 32) {
        if (err_buf) snprintf(err_buf, err_cap, "Invalid pinned Ed25519 public key.");
        goto done;
    }
    int got_kid = json_extract_string(envelope_json, envelope_len, "keyId", key_id, sizeof(key_id)) ||
                  json_extract_string(envelope_json, envelope_len, "keyID", key_id, sizeof(key_id));
    int got_man = json_extract_string(envelope_json, envelope_len, "manifestJsonBase64", manifest_b64, manifest_b64_cap) ||
                  json_extract_string(envelope_json, envelope_len, "manifestJSONBase64", manifest_b64, manifest_b64_cap);
    if (!got_kid || !got_man ||
        !json_extract_string(envelope_json, envelope_len, "signatureBase64", sig_b64, sizeof(sig_b64))) {
        if (err_buf) snprintf(err_buf, err_cap, "Malformed ReleaseSignature.json envelope.");
        goto done;
    }
    if (expected_key_id && expected_key_id[0] && strcmp(key_id, expected_key_id) != 0) {
        if (err_buf) snprintf(err_buf, err_cap, "Unexpected release signing keyId.");
        goto done;
    }
    if (mbedtls_base64_decode(sig, sizeof(sig), &olen, (const unsigned char *)sig_b64, strlen(sig_b64)) != 0 || olen != 64) {
        if (err_buf) snprintf(err_buf, err_cap, "Invalid Ed25519 signature length.");
        goto done;
    }

    size_t mb64_len = strlen(manifest_b64);
    manifest_bytes = (uint8_t *)calloc(mb64_len + 16, 1);
    if (!manifest_bytes) goto done;
    if (mbedtls_base64_decode(manifest_bytes, mb64_len + 8, &olen, (const unsigned char *)manifest_b64, mb64_len) != 0) {
        if (err_buf) snprintf(err_buf, err_cap, "Invalid Base64 manifest payload.");
        goto done;
    }
    manifest_bytes[olen] = '\0';

    if (!cv_ed25519_verify(sig, manifest_bytes, olen, pubkey)) {
        if (err_buf) snprintf(err_buf, err_cap, "Ed25519 release signature verification failed.");
        goto done;
    }

    char ver[32] = {0}, proj[128] = {0};
    int build_num = 0;
    if (!json_extract_string((const char *)manifest_bytes, olen, "version", ver, sizeof(ver)) ||
        !json_extract_string((const char *)manifest_bytes, olen, "gitlabProject", proj, sizeof(proj))) {
        if (err_buf) snprintf(err_buf, err_cap, "Signed manifest missing version or gitlabProject.");
        goto done;
    }
    json_extract_int((const char *)manifest_bytes, olen, "buildNumber", &build_num);

#ifdef _WIN32
    if (!eq_ci(proj, "blockerlab/coreguard-windows") &&
        !eq_ci(proj, "blockerlab/coreveto-windows") &&
        !eq_ci(proj, "blockerguy/coreguard-windows")) {
        if (err_buf) snprintf(err_buf, err_cap, "Signed manifest belongs to unexpected project.");
        goto done;
    }
#else
    if (!eq_ci(proj, "blockerlab/coreguard-mac") &&
        !eq_ci(proj, "blockerlab/coreveto-mac") &&
        !eq_ci(proj, "blockerguy/coreguard-mac")) {
        if (err_buf) snprintf(err_buf, err_cap, "Signed manifest belongs to unexpected project.");
        goto done;
    }
#endif

    cv_semver_t incoming, current;
    if (!cv_semver_parse(ver, &incoming)) {
        if (err_buf) snprintf(err_buf, err_cap, "Invalid semantic version in signed manifest.");
        goto done;
    }
    if (installed_ver && installed_ver[0]) {
        if (!cv_semver_parse(installed_ver, &current)) {
            if (err_buf) snprintf(err_buf, err_cap, "Invalid installed version string.");
            goto done;
        }
        int cmp = cv_semver_compare(incoming, current);
        if (require_strictly_newer && cmp <= 0) {
            if (err_buf) snprintf(err_buf, err_cap, "Release is not newer than installed version.");
            goto done;
        }
        if (!require_strictly_newer && cmp < 0) {
            if (err_buf) snprintf(err_buf, err_cap, "Downgrade rejected by anti-tamper policy.");
            goto done;
        }
    }

    if (out_info) {
        memset(out_info, 0, sizeof(*out_info));
        snprintf(out_info->version, sizeof(out_info->version), "%s", ver);
        snprintf(out_info->gitlab_project, sizeof(out_info->gitlab_project), "%s", proj);
        snprintf(out_info->key_id, sizeof(out_info->key_id), "%s", key_id);
        out_info->build_number = build_num;
    }
    if (manifest_out && manifest_cap > 0) {
        size_t copy_len = olen < (manifest_cap - 1) ? olen : (manifest_cap - 1);
        memcpy(manifest_out, manifest_bytes, copy_len);
        manifest_out[copy_len] = '\0';
    }
    ok = 1;

done:
    free(manifest_b64);
    free(manifest_bytes);
    return ok;
}

int cv_verify_release_signature_json(
    const char *envelope_json,
    size_t envelope_len,
    const char *pubkey_b64,
    const char *expected_key_id,
    const char *installed_ver,
    int require_strictly_newer,
    cv_release_info_t *out_info,
    char *err_buf,
    size_t err_cap)
{
    return cv_verify_release_signature_json_ex(
        envelope_json, envelope_len, pubkey_b64, expected_key_id,
        installed_ver, require_strictly_newer, out_info, NULL, 0, err_buf, err_cap);
}

int cv_sha256_hex(const uint8_t *data, size_t len, char out_hex[65]) {
    static const char *H = "0123456789abcdef";
    uint8_t digest[32];
    if (!out_hex) return 0;
    mbedtls_sha256_context ctx;
    mbedtls_sha256_init(&ctx);
    mbedtls_sha256_starts(&ctx, 0);
    if (data && len > 0) mbedtls_sha256_update(&ctx, data, len);
    mbedtls_sha256_finish(&ctx, digest);
    mbedtls_sha256_free(&ctx);
    for (int i = 0; i < 32; i++) {
        out_hex[i * 2] = H[(digest[i] >> 4) & 0xF];
        out_hex[i * 2 + 1] = H[digest[i] & 0xF];
    }
    out_hex[64] = '\0';
    return 1;
}

int cv_verify_manifest_artifact_sha256(
    const char *manifest_json,
    const char *asset_filename,
    const uint8_t *file_bytes,
    size_t file_len)
{
    if (!manifest_json || !asset_filename || !asset_filename[0] || !file_bytes || file_len == 0)
        return 0;
    char actual[65];
    if (!cv_sha256_hex(file_bytes, file_len, actual)) return 0;

    char expected[80] = {0};
    size_t mlen = strlen(manifest_json);

    /* 1. Support macOS flat key style: "classicZipSHA256": "<hex>" */
    if (strcmp(asset_filename, "CoreVeto-Classic-macOS.zip") == 0 ||
        strcmp(asset_filename, "classicZipSHA256") == 0) {
        if (json_extract_string(manifest_json, mlen, "classicZipSHA256", expected, sizeof(expected)) &&
            strlen(expected) == 64) {
            return eq_ci(expected, actual) ? 1 : 0;
        }
    }

    /* 2. Support object-array style: {"name":"<asset>","sha256":"<hex>"} (Windows classicArtifacts) */
    const char *hit = strstr(manifest_json, asset_filename);
    if (!hit) return 0;

    const char *start = hit;
    int depth = 0;
    while (start > manifest_json) {
        if (*start == '}') depth++;
        else if (*start == '{') {
            if (depth == 0) break;
            depth--;
        }
        start--;
    }
    if (*start != '{') return 0;

    const char *end = start;
    depth = 0;
    int in_str = 0;
    while (*end) {
        if (in_str) {
            if (*end == '\\' && end[1]) end++;
            else if (*end == '"') in_str = 0;
        } else {
            if (*end == '"') in_str = 1;
            else if (*end == '{') depth++;
            else if (*end == '}') {
                depth--;
                if (depth == 0) { end++; break; }
            }
        }
        end++;
    }
    if (end <= start) return 0;

    if (!json_extract_string(start, (size_t)(end - start), "sha256", expected, sizeof(expected))) {
        return 0;
    }
    if (strlen(expected) != 64) return 0;
    return eq_ci(expected, actual) ? 1 : 0;
}
