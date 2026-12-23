/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef COREVETO_TLS_CLIENT_H
#define COREVETO_TLS_CLIENT_H

#include <stddef.h>
#include <stdint.h>

/* Initializes bundled Mozilla Root CAs & PSA Crypto once at startup. */
int cv_tls_global_init(void);

/* Performs an HTTPS/1.1 GET or POST using bundled mbedTLS 3.6 (TLS 1.2/1.3).
 * connect_host may be an IPv4 bootstrap address while sni_host is verified for TLS.
 * Caller must free(*out_body). Returns HTTP status code (e.g. 200), or negative on error. */
int cv_https_request(
    const char *method,
    const char *connect_host,
    const char *sni_host,
    const char *port_str,
    const char *path,
    const char *content_type,
    const uint8_t *req_body,
    size_t req_body_len,
    uint8_t **out_body,
    size_t *out_body_len,
    size_t max_body_bytes,
    int timeout_ms);

#endif /* COREVETO_TLS_CLIENT_H */
