/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef COREVETO_CLASSIC_COMMON_H
#define COREVETO_CLASSIC_COMMON_H

#include <stddef.h>
#include <stdint.h>

#define COREVETO_CLASSIC_VERSION "1.10.0"
#define COREVETO_CLASSIC_BUILD_NUM 6

#define COREVETO_SERVICE_NAME "CoreGuardService"
#define COREVETO_SERVICE_NAME_W L"CoreGuardService"
#define COREVETO_SERVICE_DISPLAY "CoreVeto Protection Service"
#define COREVETO_SERVICE_DISPLAY_W L"CoreVeto Protection Service"
#define COREVETO_SERVICE_DESC_W L"CoreVeto Classic local DNS, firewall, browser policy, and cooldown enforcement service."

#define COREVETO_IPC_PIPE "\\\\.\\pipe\\CoreGuard.IPC"
#define COREVETO_IPC_PIPE_W L"\\\\.\\pipe\\CoreGuard.IPC"

#define COREVETO_RELEASE_KEY_ID "blockerguy-release-2026-v1"
#define COREVETO_RELEASE_PUBKEY_B64 "WsTJQlC4j1Hb8j+stvGFooK0AB3jOqNTgkAfV7LXxx0="

#define COREVETO_REMOTE_LISTS_HOST "gitlab.com"
#define COREVETO_REMOTE_LISTS_BASE_PATH "/blockerlab/coredpc/-/raw/main/lists/"
#define COREVETO_REMOTE_LISTS_BASE_URL "https://gitlab.com/blockerlab/coredpc/-/raw/main/lists"

#define COREVETO_HAGEZI_DOH_HOST "cdn.jsdelivr.net"
#define COREVETO_HAGEZI_DOH_PATH "/gh/hagezi/dns-blocklists@latest/ips/doh.txt"
#define COREVETO_HAGEZI_DOH_URL "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/ips/doh.txt"

#define COREVETO_GITLAB_API_HOST "gitlab.com"
#define COREVETO_GITLAB_LATEST_PATH "/api/v4/projects/blockerlab%2Fcoreguard-windows/releases/permalink/latest"

/* Official CoreVeto browser extension store IDs */
#define COREVETO_EXT_CHROME_ID "iaklhmkmdacfefcfnndhpjegcanbjnag"
#define COREVETO_EXT_EDGE_ID   "ojggippnioiklpoieenpbgkndnnmobel"
#define COREVETO_EXT_GECKO_ID  "coreveto@blockerlab.com"
#define COREVETO_EXT_CHROME_URL "https://clients2.google.com/service/update2/crx"
#define COREVETO_EXT_EDGE_URL   "https://edge.microsoft.com/extensionwebstorebase/v1/crx"
#define COREVETO_EXT_GECKO_URL  "https://addons.mozilla.org/firefox/downloads/latest/coreveto/latest.xpi"

typedef struct cv_doh_provider {
    const char *id;
    const char *display_name;
    const char *host;
    const char *path;
    const char *bootstrap_ip;
    const char *bootstrap_ip2;
} cv_doh_provider_t;

static const cv_doh_provider_t COREVETO_DOH_PROVIDERS[] = {
    { "cleanbrowsing-family", "CleanBrowsing Family Filter", "doh.cleanbrowsing.org", "/doh/family-filter/", "185.228.168.168", "185.228.169.168" },
    { "cleanbrowsing-adult",  "CleanBrowsing Adult Filter",  "doh.cleanbrowsing.org", "/doh/adult-filter/",  "185.228.168.10",  "185.228.169.11" },
    { "cleanbrowsing-sec",    "CleanBrowsing Security",      "doh.cleanbrowsing.org", "/doh/security-filter/", "185.228.168.9", "185.228.169.9" },
    { "cloudflare-family",    "Cloudflare Family (1.1.1.3)", "family.cloudflare-dns.com", "/dns-query", "1.1.1.3", "1.0.0.3" },
    { "adguard-family",       "AdGuard Family Protection",   "family.adguard-dns.com", "/dns-query", "94.140.14.15", "94.140.15.16" },
    { "controld-family",      "Control D Family",            "freedns.controld.com", "/family", "76.76.2.4", "76.76.10.4" },
    { "quad9-security",       "Quad9 Security",              "dns.quad9.net", "/dns-query", "9.9.9.9", "149.112.112.112" },
    { "custom",               "Custom DoH URL",              "", "", "", "" },
};
#define COREVETO_DOH_PROVIDER_COUNT (sizeof(COREVETO_DOH_PROVIDERS) / sizeof(COREVETO_DOH_PROVIDERS[0]))

/* Shared public blocklist filenames on GitLab */
static const char *const COREVETO_REMOTE_DOMAIN_LISTS[] = {
    "adult_domains.txt",
    "proxy_domains.txt",
    "ai_nsfw_domains.txt",
    "anon_viewer_domains.txt",
    "search_engines_domains.txt",
    "search_engines_high_priority_domains.txt",
};
#define COREVETO_REMOTE_DOMAIN_LIST_COUNT (sizeof(COREVETO_REMOTE_DOMAIN_LISTS) / sizeof(COREVETO_REMOTE_DOMAIN_LISTS[0]))

static const char *const COREVETO_REMOTE_KEYWORD_LISTS[] = {
    "adult_keywords.txt",
    "proxy_keywords.txt",
    "ai_nsfw_keywords.txt",
};
#define COREVETO_REMOTE_KEYWORD_LIST_COUNT (sizeof(COREVETO_REMOTE_KEYWORD_LISTS) / sizeof(COREVETO_REMOTE_KEYWORD_LISTS[0]))

static const char *const COREVETO_REMOTE_SUBSTRING_LISTS[] = {
    "adult_url_substrings.txt",
    "proxy_url_substrings.txt",
    "ai_nsfw_url_substrings.txt",
    "anon_viewer_url_substrings.txt",
};
#define COREVETO_REMOTE_SUBSTRING_LIST_COUNT (sizeof(COREVETO_REMOTE_SUBSTRING_LISTS) / sizeof(COREVETO_REMOTE_SUBSTRING_LISTS[0]))

/* Top unfiltered public DoH IPs used as fallback/IPSec targets on XP */
static const char *const COREVETO_CORE_DOH_BYPASS_IPS[] = {
    "8.8.8.8", "8.8.4.4",
    "1.1.1.1", "1.0.0.1",
    "9.9.9.10", "149.112.112.10",
    "94.140.14.14", "94.140.14.140",
    "45.90.28.0", "45.90.30.0",
    "76.76.2.0", "76.76.10.0",
    "194.242.2.2", "194.242.2.3",
};
#define COREVETO_CORE_DOH_BYPASS_IP_COUNT (sizeof(COREVETO_CORE_DOH_BYPASS_IPS) / sizeof(COREVETO_CORE_DOH_BYPASS_IPS[0]))

#endif /* COREVETO_CLASSIC_COMMON_H */
