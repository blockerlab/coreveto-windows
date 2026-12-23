/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#include "browser_policy.h"
#include "classic_common.h"
#include "platform_compat.h"
#include <stdio.h>
#include <string.h>

static const wchar_t *const CHROMIUM_KEYS[] = {
    L"SOFTWARE\\Policies\\Google\\Chrome",
    L"SOFTWARE\\Policies\\Microsoft\\Edge",
    L"SOFTWARE\\Policies\\BraveSoftware\\Brave",
    L"SOFTWARE\\Policies\\Supermium",
    L"SOFTWARE\\Policies\\Thorium",
};

static const wchar_t *const GECKO_EXES[] = {
    L"C:\\Program Files\\Mozilla Firefox\\firefox.exe",
    L"C:\\Program Files (x86)\\Mozilla Firefox\\firefox.exe",
    L"C:\\Program Files\\r3dfox\\r3dfox.exe",
    L"C:\\Program Files (x86)\\r3dfox\\r3dfox.exe",
    L"C:\\Program Files\\Mypal\\mypal.exe",
    L"C:\\Program Files (x86)\\Mypal\\mypal.exe",
};

static void reg_set_dword(HKEY hk, const wchar_t *name, DWORD val) {
    RegSetValueExW(hk, name, 0, REG_DWORD, (const BYTE *)&val, sizeof(val));
}

static void reg_set_sz(HKEY hk, const wchar_t *name, const wchar_t *val) {
    RegSetValueExW(hk, name, 0, REG_SZ, (const BYTE *)val, (DWORD)((wcslen(val) + 1) * sizeof(wchar_t)));
}

static void apply_chromium_key(const wchar_t *key_path, int is_edge, const cv_policy_t *p) {
    HKEY hk = NULL;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, key_path, 0, NULL, 0, KEY_SET_VALUE | KEY_CREATE_SUB_KEY, NULL, &hk, NULL) != ERROR_SUCCESS)
        return;

    reg_set_dword(hk, L"IncognitoModeAvailability", 1);
    if (is_edge) reg_set_dword(hk, L"InPrivateModeAvailability", 1);
    reg_set_dword(hk, L"BrowserGuestModeEnabled", 0);
    reg_set_dword(hk, L"AllowDeletingBrowserHistory", 0);
    reg_set_dword(hk, L"DeveloperToolsAvailability", 2);
    reg_set_sz(hk, L"DnsOverHttpsMode", L"off");
    reg_set_dword(hk, L"ForceGoogleSafeSearch", p->safe_search_enabled ? 1 : 0);
    reg_set_dword(hk, L"ForceYouTubeRestrict", (DWORD)p->youtube_restricted_mode);

    /* Force-install CoreVeto official extension */
    if (p->force_coreveto_extension) {
        HKEY hExt = NULL;
        if (RegCreateKeyExW(hk, L"ExtensionInstallForcelist", 0, NULL, 0, KEY_SET_VALUE, NULL, &hExt, NULL) == ERROR_SUCCESS) {
            const wchar_t *entry = is_edge
                ? L"" COREVETO_EXT_EDGE_ID L";" COREVETO_EXT_EDGE_URL
                : L"" COREVETO_EXT_CHROME_ID L";" COREVETO_EXT_CHROME_URL;
            reg_set_sz(hExt, L"1", entry);
            RegCloseKey(hExt);
        }
    }

    /* Block escape URLs & shared-host DoH endpoints */
    HKEY hUrl = NULL;
    if (RegCreateKeyExW(hk, L"URLBlocklist", 0, NULL, 0, KEY_SET_VALUE, NULL, &hUrl, NULL) == ERROR_SUCCESS) {
        const wchar_t *const blocks[] = {
            L"chrome://flags", L"edge://flags", L"brave://flags",
            L"doh.cleanbrowsing.org", L"dns.nextdns.io", L"freedns.controld.com",
            L"cloudflare-dns.com", L"dns.google", L"dns.quad9.net"
        };
        for (size_t i = 0; i < sizeof(blocks) / sizeof(blocks[0]); i++) {
            wchar_t idx[16];
            _snwprintf(idx, 16, L"%lu", (unsigned long)(i + 1));
            reg_set_sz(hUrl, idx, blocks[i]);
        }
        RegCloseKey(hUrl);
    }
    RegCloseKey(hk);
}

static void apply_gecko_policies(const cv_policy_t *p) {
    char json[2048];
    const char *yt_hdr = (p->youtube_restricted_mode == 2) ? "Strict" : (p->youtube_restricted_mode == 1 ? "Moderate" : "Off");
    int jlen = snprintf(json, sizeof(json),
        "{\n"
        "  \"policies\": {\n"
        "    \"DisablePrivateBrowsing\": true,\n"
        "    \"DisableDeveloperTools\": true,\n"
        "    \"DisableFirefoxStudies\": true,\n"
        "    \"DNSOverHTTPS\": { \"Enabled\": false, \"Locked\": true },\n"
        "    \"SearchEngines\": { \"PreventInstalls\": false },\n"
        "    \"SanitizeOnShutdown\": false,\n"
        "    \"SupportMenu\": { \"Title\": \"CoreVeto Classic (%s)\", \"URL\": \"https://blockerlab.com/windows/coreveto/\" },\n"
        "    \"ExtensionSettings\": {\n"
        "      \"%s\": {\n"
        "        \"installation_mode\": \"%s\",\n"
        "        \"install_url\": \"%s\"\n"
        "      }\n"
        "    }\n"
        "  }\n"
        "}\n",
        yt_hdr,
        COREVETO_EXT_GECKO_ID,
        p->force_coreveto_extension ? "force_installed" : "allowed",
        COREVETO_EXT_GECKO_URL);
    if (jlen <= 0) return;

    for (size_t i = 0; i < sizeof(GECKO_EXES) / sizeof(GECKO_EXES[0]); i++) {
        if (GetFileAttributesW(GECKO_EXES[i]) == INVALID_FILE_ATTRIBUTES) continue;
        wchar_t dir[MAX_PATH], dist[MAX_PATH], pol[MAX_PATH];
        wcsncpy(dir, GECKO_EXES[i], MAX_PATH - 1);
        dir[MAX_PATH - 1] = L'\0';
        wchar_t *slash = wcsrchr(dir, L'\\');
        if (!slash) continue;
        *slash = L'\0';
        _snwprintf(dist, MAX_PATH, L"%ls\\distribution", dir);
        cv_ensure_dir_w(dist);
        _snwprintf(pol, MAX_PATH, L"%ls\\policies.json", dist);
        SetFileAttributesW(pol, FILE_ATTRIBUTE_NORMAL);
        if (cv_write_file_atomic_w(pol, json, (size_t)jlen)) {
            SetFileAttributesW(pol, FILE_ATTRIBUTE_READONLY);
        }
    }
}

int cv_browser_policies_apply(const cv_policy_t *policy) {
    if (!policy || !policy->browser_hardening_enabled) return cv_browser_policies_remove();
    for (size_t i = 0; i < sizeof(CHROMIUM_KEYS) / sizeof(CHROMIUM_KEYS[0]); i++) {
        apply_chromium_key(CHROMIUM_KEYS[i], wcsstr(CHROMIUM_KEYS[i], L"Edge") != NULL, policy);
    }
    apply_gecko_policies(policy);
    return 1;
}

int cv_browser_policies_remove(void) {
    for (size_t i = 0; i < sizeof(CHROMIUM_KEYS) / sizeof(CHROMIUM_KEYS[0]); i++) {
        HKEY hk = NULL;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, CHROMIUM_KEYS[i], 0, KEY_SET_VALUE, &hk) == ERROR_SUCCESS) {
            RegDeleteValueW(hk, L"IncognitoModeAvailability");
            RegDeleteValueW(hk, L"InPrivateModeAvailability");
            RegDeleteValueW(hk, L"BrowserGuestModeEnabled");
            RegDeleteValueW(hk, L"AllowDeletingBrowserHistory");
            RegDeleteValueW(hk, L"DeveloperToolsAvailability");
            RegDeleteValueW(hk, L"DnsOverHttpsMode");
            RegDeleteValueW(hk, L"ForceGoogleSafeSearch");
            RegDeleteValueW(hk, L"ForceYouTubeRestrict");
            RegCloseKey(hk);
        }
        wchar_t sub[256];
        _snwprintf(sub, 256, L"%ls\\ExtensionInstallForcelist", CHROMIUM_KEYS[i]);
        RegDeleteKeyW(HKEY_LOCAL_MACHINE, sub);
        _snwprintf(sub, 256, L"%ls\\URLBlocklist", CHROMIUM_KEYS[i]);
        RegDeleteKeyW(HKEY_LOCAL_MACHINE, sub);
    }
    for (size_t i = 0; i < sizeof(GECKO_EXES) / sizeof(GECKO_EXES[0]); i++) {
        wchar_t dir[MAX_PATH], pol[MAX_PATH];
        wcsncpy(dir, GECKO_EXES[i], MAX_PATH - 1);
        dir[MAX_PATH - 1] = L'\0';
        wchar_t *slash = wcsrchr(dir, L'\\');
        if (!slash) continue;
        *slash = L'\0';
        _snwprintf(pol, MAX_PATH, L"%ls\\distribution\\policies.json", dir);
        SetFileAttributesW(pol, FILE_ATTRIBUTE_NORMAL);
        DeleteFileW(pol);
    }
    return 1;
}
