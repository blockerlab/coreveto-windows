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

/* Builds an A-record reply with an explicit IPv4 address (safe for XP/Vista/7/8 stub resolvers). */
size_t cv_dns_build_a_reply(const uint8_t *query, size_t qlen, const cv_dns_query_t *parsed, const uint8_t ip4[4], uint32_t ttl, uint8_t *out, size_t out_cap);

/* Builds an upstream DNS query packet (RD=1). */
size_t cv_dns_build_query_packet(uint16_t id, const char *host, uint16_t qtype, uint8_t *out, size_t out_cap);

/* Extracts the first IPv4 A record answer from a DNS response packet. Returns 1 if found. */
int cv_dns_extract_first_a_record(const uint8_t *resp, size_t len, uint8_t ip4[4]);

/* Fallback static SafeSearch IPv4 address if upstream DoH lookup fails. Returns 1 if known. */
int cv_safesearch_fallback_ip4(const char *target_host, uint8_t ip4[4]);

/* Returns SafeSearch CNAME target for domain if enabled, else NULL. */
const char *cv_safesearch_cname(const char *qname, int safe_search, int youtube_mode);

#endif /* COREVETO_DNS_WIRE_H */
