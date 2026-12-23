/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef COREVETO_DNS_WIRE_H
#define COREVETO_DNS_WIRE_H

#include <stddef.h>
#include <stdint.h>

#define CV_DNS_TYPE_A     1
#define CV_DNS_TYPE_CNAME 5
#define CV_DNS_TYPE_AAAA  28

typedef struct cv_dns_query {
    uint16_t id;
    uint16_t qtype;
    uint16_t qclass;
    size_t question_end;
    char qname[256]; /* lowercase, no trailing dot */
} cv_dns_query_t;

int cv_dns_parse_query(const uint8_t *pkt, size_t len, cv_dns_query_t *out);

/* Builds a blocked reply (0.0.0.0 for A, :: for AAAA, NXDOMAIN otherwise). */
size_t cv_dns_build_blocked_reply(const uint8_t *query, size_t qlen, const cv_dns_query_t *parsed, uint8_t *out, size_t out_cap);

/* Builds a CNAME SafeSearch rewrite response (e.g. forcesafesearch.google.com). */
size_t cv_dns_build_cname_reply(const uint8_t *query, size_t qlen, const cv_dns_query_t *parsed, const char *target_host, uint32_t ttl, uint8_t *out, size_t out_cap);

/* Returns SafeSearch CNAME target for domain if enabled, else NULL. */
const char *cv_safesearch_cname(const char *qname, int safe_search, int youtube_mode);

#endif /* COREVETO_DNS_WIRE_H */
