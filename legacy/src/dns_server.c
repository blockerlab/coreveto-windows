/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#include "dns_server.h"
#include "classic_common.h"
#include "dns_wire.h"
#include "platform_compat.h"
#include "tls_client.h"
#include <winsock2.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct dns_cache_entry {
    int used;
    char qname[256];
    uint16_t qtype;
    uint64_t expires_ms;
    uint8_t data[1500];
    size_t len;
} dns_cache_entry_t;

#define DNS_CACHE_CAP 128

static volatile LONG g_running = 0;
static SOCKET g_udp_sock = INVALID_SOCKET;
static HANDLE g_udp_thread = NULL;
static CRITICAL_SECTION g_dns_cs;
static int g_dns_cs_inited = 0;
static cv_policy_t g_policy;
static const cv_blocklist_t *g_bl = NULL;
static dns_cache_entry_t g_cache[DNS_CACHE_CAP];

static const cv_doh_provider_t *find_provider(const char *id) {
    for (size_t i = 0; i < COREVETO_DOH_PROVIDER_COUNT; i++) {
        if (strcmp(COREVETO_DOH_PROVIDERS[i].id, id) == 0) return &COREVETO_DOH_PROVIDERS[i];
    }
    return &COREVETO_DOH_PROVIDERS[0];
}

static void cache_put(const char *qname, uint16_t qtype, const uint8_t *resp, size_t rlen) {
    if (rlen > sizeof(g_cache[0].data)) return;
    EnterCriticalSection(&g_dns_cs);
    size_t slot = 0;
    uint64_t now = cv_monotonic_ms();
    uint64_t oldest = UINT64_MAX;
    for (size_t i = 0; i < DNS_CACHE_CAP; i++) {
        if (!g_cache[i].used || (strcmp(g_cache[i].qname, qname) == 0 && g_cache[i].qtype == qtype)) {
            slot = i; break;
        }
        if (g_cache[i].expires_ms < oldest) { oldest = g_cache[i].expires_ms; slot = i; }
    }
    g_cache[slot].used = 1;
    snprintf(g_cache[slot].qname, sizeof(g_cache[slot].qname), "%s", qname);
    g_cache[slot].qtype = qtype;
    g_cache[slot].expires_ms = now + 120000ULL;
    memcpy(g_cache[slot].data, resp, rlen);
    g_cache[slot].len = rlen;
    LeaveCriticalSection(&g_dns_cs);
}

static size_t cache_get(const char *qname, uint16_t qtype, uint16_t qid, uint8_t *out, size_t out_cap) {
    size_t rlen = 0;
    uint64_t now = cv_monotonic_ms();
    EnterCriticalSection(&g_dns_cs);
    for (size_t i = 0; i < DNS_CACHE_CAP; i++) {
        if (g_cache[i].used && g_cache[i].qtype == qtype && strcmp(g_cache[i].qname, qname) == 0) {
            if (g_cache[i].expires_ms >= now && g_cache[i].len <= out_cap) {
                memcpy(out, g_cache[i].data, g_cache[i].len);
                out[0] = (uint8_t)(qid >> 8);
                out[1] = (uint8_t)(qid & 0xff);
                rlen = g_cache[i].len;
            }
            break;
        }
    }
    LeaveCriticalSection(&g_dns_cs);
    return rlen;
}

static size_t forward_doh(const uint8_t *query, size_t qlen, uint8_t *out, size_t out_cap) {
    cv_policy_t snap;
    EnterCriticalSection(&g_dns_cs);
    snap = g_policy;
    LeaveCriticalSection(&g_dns_cs);

    const char *host, *path, *ip1, *ip2;
    if (strcmp(snap.doh_provider_id, "custom") == 0 && snap.custom_doh_host[0]) {
        host = snap.custom_doh_host;
        path = snap.custom_doh_path[0] ? snap.custom_doh_path : "/dns-query";
        ip1 = snap.custom_doh_ip[0] ? snap.custom_doh_ip : snap.custom_doh_host;
        ip2 = NULL;
    } else {
        const cv_doh_provider_t *prov = find_provider(snap.doh_provider_id);
        host = prov->host;
        path = prov->path;
        ip1 = prov->bootstrap_ip;
        ip2 = prov->bootstrap_ip2;
    }

    uint8_t *resp = NULL;
    size_t rlen = 0;
    int status = cv_https_request("POST", ip1, host, "443", path, "application/dns-message",
                                  query, qlen, &resp, &rlen, 4096, 4000);
    if (status != 200 && ip2 && ip2[0]) {
        free(resp); resp = NULL; rlen = 0;
        status = cv_https_request("POST", ip2, host, "443", path, "application/dns-message",
                                  query, qlen, &resp, &rlen, 4096, 4000);
    }
    size_t copied = 0;
    if (status == 200 && resp && rlen >= 12 && rlen <= out_cap) {
        memcpy(out, resp, rlen);
        copied = rlen;
    }
    free(resp);
    return copied;
}

static DWORD WINAPI dns_udp_worker(LPVOID arg) {
    (void)arg;
    uint8_t qbuf[1500], rbuf[1500];
    while (InterlockedCompareExchange(&g_running, 1, 1) == 1) {
        struct sockaddr_in client;
        int clen = sizeof(client);
        int n = recvfrom(g_udp_sock, (char *)qbuf, sizeof(qbuf), 0, (struct sockaddr *)&client, &clen);
        if (n <= 0) continue;

        cv_dns_query_t q;
        if (!cv_dns_parse_query(qbuf, (size_t)n, &q)) continue;

        size_t rlen = 0;
        int is_blocked = 0;
        const char *ss = NULL;

        EnterCriticalSection(&g_dns_cs);
        if (g_bl && cv_blocklist_is_blocked(g_bl, q.qname)) is_blocked = 1;
        else ss = cv_safesearch_cname(q.qname, g_policy.safe_search_enabled, g_policy.youtube_restricted_mode);
        LeaveCriticalSection(&g_dns_cs);

        if (is_blocked) {
            rlen = cv_dns_build_blocked_reply(qbuf, (size_t)n, &q, rbuf, sizeof(rbuf));
        } else if (ss) {
            rlen = cv_dns_build_cname_reply(qbuf, (size_t)n, &q, ss, 300, rbuf, sizeof(rbuf));
        } else {
            rlen = cache_get(q.qname, q.qtype, q.id, rbuf, sizeof(rbuf));
            if (rlen == 0) {
                rlen = forward_doh(qbuf, (size_t)n, rbuf, sizeof(rbuf));
                if (rlen > 0) cache_put(q.qname, q.qtype, rbuf, rlen);
            }
        }
        if (rlen > 0) {
            sendto(g_udp_sock, (const char *)rbuf, (int)rlen, 0, (struct sockaddr *)&client, clen);
        }
    }
    return 0;
}

int cv_dns_server_start(const cv_policy_t *policy, const cv_blocklist_t *bl) {
    if (!g_dns_cs_inited) {
        InitializeCriticalSection(&g_dns_cs);
        g_dns_cs_inited = 1;
    }
    cv_dns_server_update_policy(policy, bl);
    if (InterlockedCompareExchange(&g_running, 1, 0) != 0) return 1;

    g_udp_sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (g_udp_sock == INVALID_SOCKET) {
        InterlockedExchange(&g_running, 0);
        return 0;
    }
    DWORD to = 500;
    setsockopt(g_udp_sock, SOL_SOCKET, SO_RCVTIMEO, (const char *)&to, sizeof(to));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(53);
    addr.sin_addr.s_addr = inet_addr("127.0.0.1");
    if (bind(g_udp_sock, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        closesocket(g_udp_sock);
        g_udp_sock = INVALID_SOCKET;
        InterlockedExchange(&g_running, 0);
        return 0;
    }

    g_udp_thread = CreateThread(NULL, 0, dns_udp_worker, NULL, 0, NULL);
    return g_udp_thread != NULL;
}

void cv_dns_server_update_policy(const cv_policy_t *policy, const cv_blocklist_t *bl) {
    if (!g_dns_cs_inited) {
        InitializeCriticalSection(&g_dns_cs);
        g_dns_cs_inited = 1;
    }
    EnterCriticalSection(&g_dns_cs);
    if (policy) g_policy = *policy;
    g_bl = bl;
    LeaveCriticalSection(&g_dns_cs);
}

void cv_dns_server_stop(void) {
    if (InterlockedExchange(&g_running, 0) == 0) return;
    if (g_udp_sock != INVALID_SOCKET) {
        closesocket(g_udp_sock);
        g_udp_sock = INVALID_SOCKET;
    }
    if (g_udp_thread) {
        WaitForSingleObject(g_udp_thread, 2000);
        CloseHandle(g_udp_thread);
        g_udp_thread = NULL;
    }
}

int cv_dns_server_is_running(void) {
    return InterlockedCompareExchange(&g_running, 1, 1) == 1;
}

void cv_dns_bind_interfaces_loopback(void) {
    HKEY hIfs = NULL;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces",
                      0, KEY_READ, &hIfs) != ERROR_SUCCESS) return;
    wchar_t sub[256];
    for (DWORD i = 0; ; i++) {
        DWORD sz = 256;
        if (RegEnumKeyExW(hIfs, i, sub, &sz, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) break;
        HKEY hOne = NULL;
        if (RegOpenKeyExW(hIfs, sub, 0, KEY_QUERY_VALUE | KEY_SET_VALUE, &hOne) == ERROR_SUCCESS) {
            wchar_t ip[64] = {0};
            DWORD ip_sz = sizeof(ip);
            if ((RegQueryValueExW(hOne, L"DhcpIPAddress", NULL, NULL, (LPBYTE)ip, &ip_sz) == ERROR_SUCCESS &&
                 ip[0] && wcscmp(ip, L"0.0.0.0") != 0) ||
                RegQueryValueExW(hOne, L"IPAddress", NULL, NULL, NULL, NULL) == ERROR_SUCCESS) {
                const wchar_t *ns = L"127.0.0.1";
                RegSetValueExW(hOne, L"NameServer", 0, REG_SZ, (const BYTE *)ns, (DWORD)((wcslen(ns) + 1) * sizeof(wchar_t)));
            }
            RegCloseKey(hOne);
        }
    }
    RegCloseKey(hIfs);
    cv_run_hidden_cmd_w(L"ipconfig /flushdns", 5000);
}

void cv_dns_restore_interfaces_dhcp(void) {
    HKEY hIfs = NULL;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces",
                      0, KEY_READ, &hIfs) != ERROR_SUCCESS) return;
    wchar_t sub[256];
    for (DWORD i = 0; ; i++) {
        DWORD sz = 256;
        if (RegEnumKeyExW(hIfs, i, sub, &sz, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) break;
        HKEY hOne = NULL;
        if (RegOpenKeyExW(hIfs, sub, 0, KEY_QUERY_VALUE | KEY_SET_VALUE, &hOne) == ERROR_SUCCESS) {
            wchar_t ns[64] = {0};
            DWORD ns_sz = sizeof(ns);
            if (RegQueryValueExW(hOne, L"NameServer", NULL, NULL, (LPBYTE)ns, &ns_sz) == ERROR_SUCCESS &&
                wcscmp(ns, L"127.0.0.1") == 0) {
                const wchar_t *empty = L"";
                RegSetValueExW(hOne, L"NameServer", 0, REG_SZ, (const BYTE *)empty, sizeof(wchar_t));
            }
            RegCloseKey(hOne);
        }
    }
    RegCloseKey(hIfs);
    cv_run_hidden_cmd_w(L"ipconfig /flushdns", 5000);
}
