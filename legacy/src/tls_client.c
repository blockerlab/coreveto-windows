/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#include "tls_client.h"
#include "ca_bundle.h"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/entropy.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>
#include <psa/crypto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static CRITICAL_SECTION g_tls_cs;
static int g_tls_inited = 0;
static mbedtls_x509_crt g_ca_chain;
static mbedtls_entropy_context g_entropy;
static mbedtls_ctr_drbg_context g_ctr_drbg;

int cv_tls_global_init(void) {
    if (g_tls_inited) return 1;
    InitializeCriticalSection(&g_tls_cs);
    EnterCriticalSection(&g_tls_cs);
    psa_crypto_init();
    mbedtls_x509_crt_init(&g_ca_chain);
    mbedtls_entropy_init(&g_entropy);
    mbedtls_ctr_drbg_init(&g_ctr_drbg);

    const char *pers = "coreveto-classic-tls";
    if (mbedtls_ctr_drbg_seed(&g_ctr_drbg, mbedtls_entropy_func, &g_entropy,
                              (const unsigned char *)pers, strlen(pers)) != 0) {
        LeaveCriticalSection(&g_tls_cs);
        return 0;
    }
    if (mbedtls_x509_crt_parse(&g_ca_chain, COREVETO_CA_BUNDLE_PEM, COREVETO_CA_BUNDLE_PEM_LEN) < 0) {
        LeaveCriticalSection(&g_tls_cs);
        return 0;
    }
    g_tls_inited = 1;
    LeaveCriticalSection(&g_tls_cs);
    return 1;
}

static int bio_send(void *ctx, const unsigned char *buf, size_t len) {
    SOCKET s = *(SOCKET *)ctx;
    int r = send(s, (const char *)buf, (int)len, 0);
    if (r < 0) {
        int e = WSAGetLastError();
        if (e == WSAEWOULDBLOCK || e == WSAETIMEDOUT) return MBEDTLS_ERR_SSL_WANT_WRITE;
        return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
    }
    return r;
}

static int bio_recv(void *ctx, unsigned char *buf, size_t len) {
    SOCKET s = *(SOCKET *)ctx;
    int r = recv(s, (char *)buf, (int)len, 0);
    if (r < 0) {
        int e = WSAGetLastError();
        if (e == WSAEWOULDBLOCK || e == WSAETIMEDOUT) return MBEDTLS_ERR_SSL_WANT_READ;
        return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
    }
    if (r == 0) return MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY;
    return r;
}

static int ci_strstr(const char *hay, const char *needle) {
    size_t nlen = strlen(needle);
    for (const char *p = hay; *p; p++) {
        size_t i = 0;
        while (i < nlen && p[i]) {
            char a = p[i], b = needle[i];
            if (a >= 'A' && a <= 'Z') a = (char)(a + 32);
            if (b >= 'A' && b <= 'Z') b = (char)(b + 32);
            if (a != b) break;
            i++;
        }
        if (i == nlen) return 1;
    }
    return 0;
}

static int decode_chunked(const uint8_t *in, size_t in_len, uint8_t **out, size_t *out_len) {
    uint8_t *buf = (uint8_t *)malloc(in_len + 1);
    if (!buf) return 0;
    size_t pos = 0, o = 0;
    while (pos < in_len) {
        char sz_hex[32];
        size_t s = 0;
        while (pos < in_len && in[pos] != '\n' && in[pos] != ';' && s + 1 < sizeof(sz_hex)) {
            if (in[pos] != '\r') sz_hex[s++] = (char)in[pos];
            pos++;
        }
        sz_hex[s] = '\0';
        while (pos < in_len && in[pos] != '\n') pos++;
        if (pos < in_len) pos++;
        unsigned long chunk_sz = strtoul(sz_hex, NULL, 16);
        if (chunk_sz == 0) break;
        if (pos + chunk_sz > in_len) { free(buf); return 0; }
        memcpy(buf + o, in + pos, chunk_sz);
        o += chunk_sz;
        pos += chunk_sz;
        if (pos + 2 <= in_len && in[pos] == '\r' && in[pos + 1] == '\n') pos += 2;
    }
    buf[o] = '\0';
    *out = buf;
    *out_len = o;
    return 1;
}

static SOCKET tcp_connect_host(const char *host, const char *port_str, int timeout_ms) {
    struct addrinfo hints, *res = NULL, *cur = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port_str, &hints, &res) != 0) return INVALID_SOCKET;
    SOCKET sock = INVALID_SOCKET;
    for (cur = res; cur; cur = cur->ai_next) {
        sock = socket(cur->ai_family, cur->ai_socktype, cur->ai_protocol);
        if (sock == INVALID_SOCKET) continue;
        DWORD to = (DWORD)(timeout_ms > 0 ? timeout_ms : 5000);
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char *)&to, sizeof(to));
        setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (const char *)&to, sizeof(to));
        if (connect(sock, cur->ai_addr, (int)cur->ai_addrlen) == 0) break;
        closesocket(sock);
        sock = INVALID_SOCKET;
    }
    freeaddrinfo(res);
    return sock;
}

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
    int timeout_ms)
{
    SOCKET sock = INVALID_SOCKET;
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    uint8_t *raw = NULL;
    size_t raw_len = 0, raw_cap = 16384;
    int status = -1;

    if (out_body) *out_body = NULL;
    if (out_body_len) *out_body_len = 0;
    if (!cv_tls_global_init()) return -1;

    sock = tcp_connect_host(connect_host, port_str ? port_str : "443", timeout_ms);
    if (sock == INVALID_SOCKET) return -2;

    mbedtls_ssl_init(&ssl);
    mbedtls_ssl_config_init(&conf);

    EnterCriticalSection(&g_tls_cs);
    int rc = mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT);
    if (rc == 0) {
        mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_REQUIRED);
        mbedtls_ssl_conf_ca_chain(&conf, &g_ca_chain, NULL);
        mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random, &g_ctr_drbg);
        rc = mbedtls_ssl_setup(&ssl, &conf);
    }
    LeaveCriticalSection(&g_tls_cs);
    if (rc != 0) { status = -3; goto cleanup; }

    mbedtls_ssl_set_hostname(&ssl, sni_host);
    mbedtls_ssl_set_bio(&ssl, &sock, bio_send, bio_recv, NULL);

    while ((rc = mbedtls_ssl_handshake(&ssl)) != 0) {
        if (rc != MBEDTLS_ERR_SSL_WANT_READ && rc != MBEDTLS_ERR_SSL_WANT_WRITE) {
            status = -4;
            goto cleanup;
        }
    }

    char hdr[1024];
    int hlen;
    if (req_body && req_body_len > 0) {
        hlen = snprintf(hdr, sizeof(hdr),
            "%s %s HTTP/1.1\r\n"
            "Host: %s\r\n"
            "User-Agent: CoreVeto-Classic/1.8.0\r\n"
            "Accept: %s\r\n"
            "Content-Type: %s\r\n"
            "Content-Length: %lu\r\n"
            "Connection: close\r\n\r\n",
            method, path, sni_host,
            content_type ? content_type : "*/*",
            content_type ? content_type : "application/octet-stream",
            (unsigned long)req_body_len);
    } else {
        hlen = snprintf(hdr, sizeof(hdr),
            "%s %s HTTP/1.1\r\n"
            "Host: %s\r\n"
            "User-Agent: CoreVeto-Classic/1.8.0\r\n"
            "Accept: */*\r\n"
            "Connection: close\r\n\r\n",
            method, path, sni_host);
    }
    if (hlen <= 0 || (size_t)hlen >= sizeof(hdr)) { status = -5; goto cleanup; }

    size_t sent = 0;
    while (sent < (size_t)hlen) {
        rc = mbedtls_ssl_write(&ssl, (const unsigned char *)hdr + sent, (size_t)hlen - sent);
        if (rc > 0) sent += (size_t)rc;
        else if (rc != MBEDTLS_ERR_SSL_WANT_READ && rc != MBEDTLS_ERR_SSL_WANT_WRITE) { status = -6; goto cleanup; }
    }
    if (req_body && req_body_len > 0) {
        sent = 0;
        while (sent < req_body_len) {
            rc = mbedtls_ssl_write(&ssl, req_body + sent, req_body_len - sent);
            if (rc > 0) sent += (size_t)rc;
            else if (rc != MBEDTLS_ERR_SSL_WANT_READ && rc != MBEDTLS_ERR_SSL_WANT_WRITE) { status = -6; goto cleanup; }
        }
    }

    raw = (uint8_t *)malloc(raw_cap + 1);
    if (!raw) { status = -7; goto cleanup; }
    for (;;) {
        if (raw_len + 4096 > raw_cap) {
            if (raw_cap >= max_body_bytes + 8192) break;
            size_t ncap = raw_cap * 2;
            if (ncap > max_body_bytes + 8192) ncap = max_body_bytes + 8192;
            uint8_t *nr = (uint8_t *)realloc(raw, ncap + 1);
            if (!nr) { status = -7; goto cleanup; }
            raw = nr;
            raw_cap = ncap;
        }
        rc = mbedtls_ssl_read(&ssl, raw + raw_len, raw_cap - raw_len);
        if (rc > 0) raw_len += (size_t)rc;
        else if (rc == 0 || rc == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) break;
        else if (rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE) continue;
        else break;
    }
    raw[raw_len] = '\0';

    char *sep = strstr((char *)raw, "\r\n\r\n");
    if (!sep) { status = -8; goto cleanup; }
    *sep = '\0';
    int http_code = 0;
    sscanf((char *)raw, "HTTP/%*d.%*d %d", &http_code);
    status = http_code > 0 ? http_code : -8;

    const uint8_t *body_ptr = (const uint8_t *)(sep + 4);
    size_t body_len = raw_len - (size_t)(body_ptr - raw);

    if (out_body && out_body_len) {
        if (ci_strstr((const char *)raw, "transfer-encoding: chunked")) {
            decode_chunked(body_ptr, body_len, out_body, out_body_len);
        } else {
            uint8_t *copy = (uint8_t *)malloc(body_len + 1);
            if (copy) {
                memcpy(copy, body_ptr, body_len);
                copy[body_len] = '\0';
                *out_body = copy;
                *out_body_len = body_len;
            }
        }
    }

cleanup:
    free(raw);
    mbedtls_ssl_close_notify(&ssl);
    mbedtls_ssl_free(&ssl);
    mbedtls_ssl_config_free(&conf);
    if (sock != INVALID_SOCKET) closesocket(sock);
    return status;
}
