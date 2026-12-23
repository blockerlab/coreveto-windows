/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#include "dns_server.h"
#include "classic_common.h"
#include "dns_wire.h"
#include "platform_compat.h"
#include "tls_client.h"
#include <winsock2.h>
#include <iphlpapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef struct dns_cache_entry {
    int used;
    char qname[256];
    uint16_t qtype;
    uint64_t expires_ms;
    uint64_t stale_until_ms;
    uint8_t data[1500];
    size_t len;
} dns_cache_entry_t;

#define DNS_CACHE_CAP 128
#define DNS_TTL_FRESH_MS (120ULL * 1000ULL)
#define DNS_TTL_STALE_MS (600ULL * 1000ULL)

static volatile LONG g_running = 0;
static SOCKET g_udp_sock = INVALID_SOCKET;
static SOCKET g_tcp_sock = INVALID_SOCKET;
static HANDLE g_udp_thread = NULL;
static HANDLE g_tcp_thread = NULL;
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

static int is_captive_portal_host(const char *qname) {
    return strcmp(qname, "www.msftconnecttest.com") == 0 ||
           strcmp(qname, "www.msftncsi.com") == 0 ||
           strcmp(qname, "dns.msftncsi.com") == 0;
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
    g_cache[slot].expires_ms = now + DNS_TTL_FRESH_MS;
    g_cache[slot].stale_until_ms = now + DNS_TTL_FRESH_MS + DNS_TTL_STALE_MS;
    memcpy(g_cache[slot].data, resp, rlen);
    g_cache[slot].len = rlen;
    LeaveCriticalSection(&g_dns_cs);
}

static size_t cache_get(const char *qname, uint16_t qtype, uint16_t qid, int allow_stale, uint8_t *out, size_t out_cap) {
    size_t rlen = 0;
    uint64_t now = cv_monotonic_ms();
    EnterCriticalSection(&g_dns_cs);
    for (size_t i = 0; i < DNS_CACHE_CAP; i++) {
        if (g_cache[i].used && g_cache[i].qtype == qtype && strcmp(g_cache[i].qname, qname) == 0) {
            uint64_t deadline = allow_stale ? g_cache[i].stale_until_ms : g_cache[i].expires_ms;
            if (deadline >= now && g_cache[i].len <= out_cap) {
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

static size_t handle_dns_query(const uint8_t *qbuf, size_t qlen, uint8_t *rbuf, size_t rcap) {
    cv_dns_query_t q;
    if (!cv_dns_parse_query(qbuf, qlen, &q)) return 0;

    int is_blocked = 0;
    const char *ss = NULL;
    int is_portal = is_captive_portal_host(q.qname);

    if (!is_portal) {
        time_t now_t = time(NULL);
        struct tm *ltm = localtime(&now_t);
        int cur_min = ltm ? (ltm->tm_hour * 60 + ltm->tm_min) : 0;
        int cur_day_key = ltm ? ((ltm->tm_year + 1900) * 10000 + (ltm->tm_mon + 1) * 100 + ltm->tm_mday) : 0;
        uint64_t now_ms = cv_monotonic_ms();

        EnterCriticalSection(&g_dns_cs);
        if (g_bl && cv_blocklist_is_blocked(g_bl, q.qname)) {
            is_blocked = 1;
        } else if (cv_policy_domain_in_active_block_sets(&g_policy, q.qname, cur_min, cur_day_key, now_ms, 15)) {
            is_blocked = 1;
        } else {
            ss = cv_safesearch_cname(q.qname, g_policy.safe_search_enabled, g_policy.youtube_restricted_mode);
        }
        if (is_blocked) {
            char ts[24];
            cv_now_timestamp(ts, sizeof(ts));
            cv_policy_log_event(&g_policy, ts, "DnsBlocked", q.qname, "Blocked by rule or Block Set");
        }
        LeaveCriticalSection(&g_dns_cs);
    }

    if (is_blocked) {
        return cv_dns_build_blocked_reply(qbuf, qlen, &q, rbuf, rcap);
    }

    if (ss) {
        if (q.qtype == CV_DNS_TYPE_A) {
            uint8_t ip4[4] = {0};
            uint8_t tq[300], tr[1500];
            size_t tqlen = cv_dns_build_query_packet(q.id, ss, CV_DNS_TYPE_A, tq, sizeof(tq));
            size_t trlen = 0;
            if (tqlen > 0) {
                trlen = cache_get(ss, CV_DNS_TYPE_A, q.id, 0, tr, sizeof(tr));
                if (trlen == 0) {
                    trlen = forward_doh(tq, tqlen, tr, sizeof(tr));
                    if (trlen > 0) cache_put(ss, CV_DNS_TYPE_A, tr, trlen);
                }
            }
            if ((trlen > 0 && cv_dns_extract_first_a_record(tr, trlen, ip4)) ||
                cv_safesearch_fallback_ip4(ss, ip4)) {
                return cv_dns_build_a_reply(qbuf, qlen, &q, ip4, 300, rbuf, rcap);
            }
        }
        return cv_dns_build_cname_reply(qbuf, qlen, &q, ss, 300, rbuf, rcap);
    }

    size_t rlen = cache_get(q.qname, q.qtype, q.id, 0, rbuf, rcap);
    if (rlen == 0) {
        rlen = forward_doh(qbuf, qlen, rbuf, rcap);
        if (rlen > 0) {
            cache_put(q.qname, q.qtype, rbuf, rlen);
        } else {
            /* Stale-cache fallback for flaky Wi-Fi / temporary DoH blips */
            rlen = cache_get(q.qname, q.qtype, q.id, 1, rbuf, rcap);
        }
    }
    return rlen;
}

static DWORD WINAPI dns_udp_worker(LPVOID arg) {
    (void)arg;
    uint8_t qbuf[1500], rbuf[1500];
    while (InterlockedCompareExchange(&g_running, 1, 1) == 1) {
        struct sockaddr_in client;
        int clen = sizeof(client);
        int n = recvfrom(g_udp_sock, (char *)qbuf, sizeof(qbuf), 0, (struct sockaddr *)&client, &clen);
        if (n <= 0) continue;
        size_t rlen = handle_dns_query(qbuf, (size_t)n, rbuf, sizeof(rbuf));
        if (rlen > 0) {
            sendto(g_udp_sock, (const char *)rbuf, (int)rlen, 0, (struct sockaddr *)&client, clen);
        }
    }
    return 0;
}

static int recv_exact(SOCKET s, uint8_t *buf, size_t n) {
    size_t got = 0;
    while (got < n) {
        int r = recv(s, (char *)(buf + got), (int)(n - got), 0);
        if (r <= 0) return 0;
        got += (size_t)r;
    }
    return 1;
}

static DWORD WINAPI dns_tcp_worker(LPVOID arg) {
    (void)arg;
    uint8_t lenhdr[2], qbuf[2048], rbuf[2048];
    while (InterlockedCompareExchange(&g_running, 1, 1) == 1) {
        SOCKET c = accept(g_tcp_sock, NULL, NULL);
        if (c == INVALID_SOCKET) {
            if (InterlockedCompareExchange(&g_running, 1, 1) == 0) break;
            Sleep(50);
            continue;
        }
        DWORD to = 2000;
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (const char *)&to, sizeof(to));
        setsockopt(c, SOL_SOCKET, SO_SNDTIMEO, (const char *)&to, sizeof(to));
        if (recv_exact(c, lenhdr, 2)) {
            uint16_t qlen = (uint16_t)(((uint16_t)lenhdr[0] << 8) | lenhdr[1]);
            if (qlen >= 12 && qlen <= sizeof(qbuf) && recv_exact(c, qbuf, qlen)) {
                size_t rlen = handle_dns_query(qbuf, qlen, rbuf, sizeof(rbuf));
                if (rlen > 0 && rlen <= 65535) {
                    uint8_t outhdr[2] = { (uint8_t)(rlen >> 8), (uint8_t)(rlen & 0xff) };
                    send(c, (const char *)outhdr, 2, 0);
                    send(c, (const char *)rbuf, (int)rlen, 0);
                }
            }
        }
        closesocket(c);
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

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(53);
    addr.sin_addr.s_addr = inet_addr("127.0.0.1");

    g_udp_sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (g_udp_sock == INVALID_SOCKET) {
        InterlockedExchange(&g_running, 0);
        return 0;
    }
    DWORD to = 500;
    setsockopt(g_udp_sock, SOL_SOCKET, SO_RCVTIMEO, (const char *)&to, sizeof(to));
    if (bind(g_udp_sock, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        closesocket(g_udp_sock);
        g_udp_sock = INVALID_SOCKET;
        InterlockedExchange(&g_running, 0);
        return 0;
    }

    g_udp_thread = CreateThread(NULL, 0, dns_udp_worker, NULL, 0, NULL);
    if (!g_udp_thread) {
        closesocket(g_udp_sock);
        g_udp_sock = INVALID_SOCKET;
        InterlockedExchange(&g_running, 0);
        return 0;
    }

    /* Best-effort TCP/53 listener on 127.0.0.1:53 for large DNS responses */
    g_tcp_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (g_tcp_sock != INVALID_SOCKET) {
        int reuse = 1;
        setsockopt(g_tcp_sock, SOL_SOCKET, SO_REUSEADDR, (const char *)&reuse, sizeof(reuse));
        if (bind(g_tcp_sock, (struct sockaddr *)&addr, sizeof(addr)) == 0 && listen(g_tcp_sock, 8) == 0) {
            g_tcp_thread = CreateThread(NULL, 0, dns_tcp_worker, NULL, 0, NULL);
        } else {
            closesocket(g_tcp_sock);
            g_tcp_sock = INVALID_SOCKET;
        }
    }
    return 1;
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

int cv_dns_server_flush_stats(cv_policy_t *dst) {
    if (!dst || !g_dns_cs_inited) return 0;
    int changed = 0;
    EnterCriticalSection(&g_dns_cs);
    for (int h = 0; h < 24; h++) {
        if (g_policy.hourly_blocks[h] > dst->hourly_blocks[h]) {
            dst->hourly_blocks[h] = g_policy.hourly_blocks[h];
            changed = 1;
        }
    }
    for (int i = 0; i < CV_MAX_BLOCK_SETS; i++) {
        if (!dst->block_sets[i].active || !g_policy.block_sets[i].active) continue;
        if (strcmp(dst->block_sets[i].name, g_policy.block_sets[i].name) != 0) continue;
        if (g_policy.block_sets[i].used_seconds_today > dst->block_sets[i].used_seconds_today ||
            g_policy.block_sets[i].last_day_key != dst->block_sets[i].last_day_key) {
            dst->block_sets[i].used_seconds_today = g_policy.block_sets[i].used_seconds_today;
            dst->block_sets[i].last_day_key = g_policy.block_sets[i].last_day_key;
            changed = 1;
        }
        if (g_policy.block_sets[i].rolling_used_seconds != dst->block_sets[i].rolling_used_seconds ||
            g_policy.block_sets[i].rolling_window_start_ms != dst->block_sets[i].rolling_window_start_ms) {
            dst->block_sets[i].rolling_used_seconds = g_policy.block_sets[i].rolling_used_seconds;
            dst->block_sets[i].rolling_window_start_ms = g_policy.block_sets[i].rolling_window_start_ms;
            changed = 1;
        }
    }
    LeaveCriticalSection(&g_dns_cs);
    return changed;
}

void cv_dns_server_stop(void) {
    if (InterlockedExchange(&g_running, 0) == 0) return;
    if (g_udp_sock != INVALID_SOCKET) { closesocket(g_udp_sock); g_udp_sock = INVALID_SOCKET; }
    if (g_tcp_sock != INVALID_SOCKET) { closesocket(g_tcp_sock); g_tcp_sock = INVALID_SOCKET; }
    if (g_udp_thread) { WaitForSingleObject(g_udp_thread, 2000); CloseHandle(g_udp_thread); g_udp_thread = NULL; }
    if (g_tcp_thread) { WaitForSingleObject(g_tcp_thread, 2000); CloseHandle(g_tcp_thread); g_tcp_thread = NULL; }
}

int cv_dns_server_is_running(void) {
    return InterlockedCompareExchange(&g_running, 1, 1) == 1;
}

static void apply_live_adapter_dns(int restore_dhcp) {
    /* Use XP-compatible GetAdaptersInfo + netsh so active interfaces pick up DNS without reboot */
    ULONG buf_len = 16384;
    PIP_ADAPTER_INFO info = (PIP_ADAPTER_INFO)malloc(buf_len);
    if (!info) return;
    DWORD rc = GetAdaptersInfo(info, &buf_len);
    if (rc == ERROR_BUFFER_OVERFLOW) {
        free(info);
        info = (PIP_ADAPTER_INFO)malloc(buf_len);
        if (!info) return;
        rc = GetAdaptersInfo(info, &buf_len);
    }
    if (rc == NO_ERROR) {
        for (PIP_ADAPTER_INFO cur = info; cur; cur = cur->Next) {
            if (cur->Type == MIB_IF_TYPE_LOOPBACK) continue;
            if (!cur->IpAddressList.IpAddress.String[0] ||
                strcmp(cur->IpAddressList.IpAddress.String, "0.0.0.0") == 0) continue;
            wchar_t widx[32], cmd[256];
            _snwprintf(widx, 32, L"%lu", (unsigned long)cur->Index);
            if (restore_dhcp) {
                _snwprintf(cmd, 256, L"netsh interface ip set dns name=%ls source=dhcp", widx);
            } else {
                _snwprintf(cmd, 256, L"netsh interface ip set dns name=%ls static 127.0.0.1 primary", widx);
            }
            cv_run_hidden_cmd_w(cmd, 5000);
        }
    }
    free(info);
}

void cv_dns_bind_interfaces_loopback(void) {
    HKEY hIfs = NULL;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces",
                      0, KEY_READ, &hIfs) == ERROR_SUCCESS) {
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
    }
    apply_live_adapter_dns(0);
    cv_run_hidden_cmd_w(L"ipconfig /flushdns", 5000);
}

void cv_dns_restore_interfaces_dhcp(void) {
    HKEY hIfs = NULL;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces",
                      0, KEY_READ, &hIfs) == ERROR_SUCCESS) {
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
    }
    apply_live_adapter_dns(1);
    cv_run_hidden_cmd_w(L"ipconfig /flushdns", 5000);
}
