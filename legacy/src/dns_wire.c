/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#include "dns_wire.h"
#include <string.h>

static uint16_t rd16(const uint8_t *p) { return (uint16_t)(((uint16_t)p[0] << 8) | p[1]); }
static void wr16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)(v & 0xff); }
static void wr32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v & 0xff);
}

int cv_dns_parse_query(const uint8_t *pkt, size_t len, cv_dns_query_t *out) {
    size_t pos = 12, name_pos = 0;
    int jumps = 0, jumped = 0;
    size_t end_pos = 0;

    if (!pkt || !out || len < 17) return 0;
    memset(out, 0, sizeof(*out));
    if (rd16(pkt + 4) < 1) return 0; /* QDCOUNT == 0 */
    out->id = rd16(pkt);

    while (pos < len) {
        uint8_t lab = pkt[pos];
        if (lab == 0) {
            if (!jumped) end_pos = pos + 1;
            break;
        }
        if ((lab & 0xC0) == 0xC0) {
            if (pos + 1 >= len || ++jumps > 8) return 0;
            if (!jumped) { end_pos = pos + 2; jumped = 1; }
            pos = (size_t)(((lab & 0x3F) << 8) | pkt[pos + 1]);
            continue;
        }
        if (lab > 63 || pos + 1 + lab > len) return 0;
        if (name_pos > 0) {
            if (name_pos + 1 >= sizeof(out->qname)) return 0;
            out->qname[name_pos++] = '.';
        }
        if (name_pos + lab >= sizeof(out->qname)) return 0;
        for (size_t i = 0; i < lab; i++) {
            uint8_t c = pkt[pos + 1 + i];
            if (c >= 'A' && c <= 'Z') c = (uint8_t)(c + 32);
            out->qname[name_pos++] = (char)c;
        }
        pos += 1 + lab;
    }
    if (end_pos == 0 || end_pos + 4 > len) return 0;
    out->qname[name_pos] = '\0';
    out->qtype = rd16(pkt + end_pos);
    out->qclass = rd16(pkt + end_pos + 2);
    out->question_end = end_pos + 4;
    return 1;
}

size_t cv_dns_build_blocked_reply(const uint8_t *query, size_t qlen, const cv_dns_query_t *parsed, uint8_t *out, size_t out_cap) {
    if (!query || !parsed || !out || qlen < parsed->question_end) return 0;
    size_t hdr_q = parsed->question_end;
    if (parsed->qtype == CV_DNS_TYPE_A && hdr_q + 16 <= out_cap) {
        memcpy(out, query, hdr_q);
        out[2] = 0x81; out[3] = 0x80; /* QR=1, RD=1, RA=1, NOERROR */
        wr16(out + 6, 1); /* ANCOUNT=1 */
        wr16(out + 8, 0); wr16(out + 10, 0);
        size_t o = hdr_q;
        wr16(out + o, 0xC00C); o += 2;
        wr16(out + o, CV_DNS_TYPE_A); o += 2;
        wr16(out + o, 1); o += 2;
        wr32(out + o, 60); o += 4;
        wr16(out + o, 4); o += 2;
        out[o++] = 0; out[o++] = 0; out[o++] = 0; out[o++] = 0;
        return o;
    }
    if (parsed->qtype == CV_DNS_TYPE_AAAA && hdr_q + 28 <= out_cap) {
        memcpy(out, query, hdr_q);
        out[2] = 0x81; out[3] = 0x80;
        wr16(out + 6, 1);
        wr16(out + 8, 0); wr16(out + 10, 0);
        size_t o = hdr_q;
        wr16(out + o, 0xC00C); o += 2;
        wr16(out + o, CV_DNS_TYPE_AAAA); o += 2;
        wr16(out + o, 1); o += 2;
        wr32(out + o, 60); o += 4;
        wr16(out + o, 16); o += 2;
        memset(out + o, 0, 16); o += 16;
        return o;
    }
    if (hdr_q <= out_cap) {
        memcpy(out, query, hdr_q);
        out[2] = 0x81; out[3] = 0x83; /* NXDOMAIN */
        wr16(out + 6, 0); wr16(out + 8, 0); wr16(out + 10, 0);
        return hdr_q;
    }
    return 0;
}

static size_t encode_dns_name(const char *host, uint8_t *out, size_t out_cap) {
    size_t o = 0;
    const char *p = host;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t lab = dot ? (size_t)(dot - p) : strlen(p);
        if (lab == 0 || lab > 63 || o + 1 + lab >= out_cap) return 0;
        out[o++] = (uint8_t)lab;
        memcpy(out + o, p, lab);
        o += lab;
        p = dot ? dot + 1 : p + lab;
    }
    if (o + 1 > out_cap) return 0;
    out[o++] = 0;
    return o;
}

size_t cv_dns_build_cname_reply(const uint8_t *query, size_t qlen, const cv_dns_query_t *parsed, const char *target_host, uint32_t ttl, uint8_t *out, size_t out_cap) {
    uint8_t enc[260];
    if (!query || !parsed || !target_host || !out || qlen < parsed->question_end) return 0;
    size_t elen = encode_dns_name(target_host, enc, sizeof(enc));
    if (elen == 0) return 0;
    size_t hdr_q = parsed->question_end;
    if (hdr_q + 12 + elen > out_cap) return 0;
    memcpy(out, query, hdr_q);
    out[2] = 0x81; out[3] = 0x80;
    wr16(out + 6, 1);
    wr16(out + 8, 0); wr16(out + 10, 0);
    size_t o = hdr_q;
    wr16(out + o, 0xC00C); o += 2;
    wr16(out + o, CV_DNS_TYPE_CNAME); o += 2;
    wr16(out + o, 1); o += 2;
    wr32(out + o, ttl); o += 4;
    wr16(out + o, (uint16_t)elen); o += 2;
    memcpy(out + o, enc, elen); o += elen;
    return o;
}

static int eq_host_or_www(const char *qname, const char *base) {
    if (strcmp(qname, base) == 0) return 1;
    if (strncmp(qname, "www.", 4) == 0 && strcmp(qname + 4, base) == 0) return 1;
    return 0;
}

const char *cv_safesearch_cname(const char *qname, int safe_search, int youtube_mode) {
    if (!qname || !qname[0]) return NULL;
    if (safe_search) {
        if (eq_host_or_www(qname, "google.com") || eq_host_or_www(qname, "google.co.uk") ||
            eq_host_or_www(qname, "google.ca") || eq_host_or_www(qname, "google.de") ||
            eq_host_or_www(qname, "google.fr") || eq_host_or_www(qname, "google.com.eg"))
            return "forcesafesearch.google.com";
        if (eq_host_or_www(qname, "bing.com"))
            return "strict.bing.com";
        if (eq_host_or_www(qname, "duckduckgo.com"))
            return "safe.duckduckgo.com";
        if (strcmp(qname, "search.brave.com") == 0)
            return "safesearch.brave.com";
        if (eq_host_or_www(qname, "pixabay.com"))
            return "safesearch.pixabay.com";
    }
    if (youtube_mode > 0) {
        if (eq_host_or_www(qname, "youtube.com") || strcmp(qname, "m.youtube.com") == 0 ||
            strcmp(qname, "youtubei.googleapis.com") == 0 || strcmp(qname, "youtube.googleapis.com") == 0 ||
            strcmp(qname, "www.youtube-nocookie.com") == 0) {
            return youtube_mode == 2 ? "restrict.youtube.com" : "restrictmoderate.youtube.com";
        }
    }
    return NULL;
}
