/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef COREVETO_ED25519_VERIFY_H
#define COREVETO_ED25519_VERIFY_H

#include <stddef.h>
#include <stdint.h>

typedef struct cv_semver {
    int major;
    int minor;
    int patch;
} cv_semver_t;

typedef struct cv_release_info {
    char version[32];
    char gitlab_project[128];
    char key_id[64];
    int build_number;
} cv_release_info_t;

/* Pure RFC 8032 Ed25519 verification using mbedTLS SHA-512. Returns 1 if valid, 0 otherwise. */
int cv_ed25519_verify(const uint8_t sig[64], const uint8_t *msg, size_t msg_len, const uint8_t pubkey[32]);

/* Lowercase hex SHA-256 digest of a byte buffer. Returns 1 on success, 0 on error. */
int cv_sha256_hex(const uint8_t *data, size_t len, char out_hex[65]);

/* Verifies that file_bytes matches the expected SHA-256 for asset_filename in an Ed25519-verified
 * ReleaseManifest.json (checks matching artifact object containing asset_filename + "sha256"). */
int cv_verify_manifest_artifact_sha256(
    const char *manifest_json,
    const char *asset_filename,
    const uint8_t *file_bytes,
    size_t file_len);

/* Semantic version helpers. */
int cv_semver_parse(const char *s, cv_semver_t *out);
int cv_semver_compare(cv_semver_t a, cv_semver_t b);

/* Verifies a ReleaseSignature.json envelope against a Base64 32-byte Ed25519 public key,
 * accepts both Windows ("keyId"/"manifestJsonBase64") and macOS ("keyID"/"manifestJSONBase64")
 * envelope casing, checks project allowlist, and optionally copies the Ed25519-verified decoded
 * manifest JSON into manifest_out. Returns 1 on success, 0 on rejection. */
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
    size_t err_cap);

/* Thin wrapper around cv_verify_release_signature_json_ex(..., NULL, 0, ...). */
int cv_verify_release_signature_json(
    const char *envelope_json,
    size_t envelope_len,
    const char *pubkey_b64,
    const char *expected_key_id,
    const char *installed_ver,
    int require_strictly_newer,
    cv_release_info_t *out_info,
    char *err_buf,
    size_t err_cap);

#endif /* COREVETO_ED25519_VERIFY_H */
