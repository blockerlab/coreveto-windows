/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#include "extension_watchdog.h"
#include "classic_common.h"
#include "platform_compat.h"
#include <tlhelp32.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CV_WATCHDOG_GRACE_MS 60000ULL
#define CV_MAX_TRACKED 10

typedef struct tracked_win_browser {
    char key[32];
    uint64_t first_seen_ms;
    int seen;
} tracked_win_browser_t;

static tracked_win_browser_t g_tracked[CV_MAX_TRACKED];

static uint64_t record_first_seen(const char *key, uint64_t now_ms) {
    int free_idx = -1;
    for (int i = 0; i < CV_MAX_TRACKED; i++) {
        if (g_tracked[i].key[0] && strcmp(g_tracked[i].key, key) == 0) {
            g_tracked[i].seen = 1;
            return g_tracked[i].first_seen_ms;
        }
        if (free_idx < 0 && !g_tracked[i].key[0]) free_idx = i;
    }
    if (free_idx >= 0) {
        snprintf(g_tracked[free_idx].key, sizeof(g_tracked[free_idx].key), "%s", key);
        g_tracked[free_idx].first_seen_ms = now_ms;
        g_tracked[free_idx].seen = 1;
    }
    return now_ms;
}

static int browser_proc_running(const char *exe_lower) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W pe;
    memset(&pe, 0, sizeof(pe));
    pe.dwSize = sizeof(pe);
    int found = 0;
    if (Process32FirstW(snap, &pe)) {
        do {
            char nm[MAX_PATH];
            cv_wide_to_utf8(pe.szExeFile, nm, sizeof(nm));
            for (char *c = nm; *c; c++) if (*c >= 'A' && *c <= 'Z') *c = (char)(*c + 32);
            if (strcmp(nm, exe_lower) == 0) { found = 1; break; }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return found;
}

static int terminate_browser_proc(const char *exe_lower) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W pe;
    memset(&pe, 0, sizeof(pe));
    pe.dwSize = sizeof(pe);
    int killed = 0;
    if (Process32FirstW(snap, &pe)) {
        do {
            char nm[MAX_PATH];
            cv_wide_to_utf8(pe.szExeFile, nm, sizeof(nm));
            for (char *c = nm; *c; c++) if (*c >= 'A' && *c <= 'Z') *c = (char)(*c + 32);
            if (strcmp(nm, exe_lower) == 0) {
                HANDLE hp = OpenProcess(PROCESS_TERMINATE, FALSE, pe.th32ProcessID);
                if (hp) {
                    if (TerminateProcess(hp, 1)) killed++;
                    CloseHandle(hp);
                }
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return killed;
}

static int check_chromium_data_dir(const wchar_t *data_dir, const char *ext_id) {
    static const wchar_t *const PROFS[] = {
        L"Default", L"Profile 1", L"Profile 2", L"Profile 3", L"Profile 4", L"Profile 5"
    };
    static const wchar_t *const FILES[] = { L"Secure Preferences", L"Preferences" };
    for (size_t i = 0; i < sizeof(PROFS) / sizeof(PROFS[0]); i++) {
        for (size_t j = 0; j < sizeof(FILES) / sizeof(FILES[0]); j++) {
            wchar_t path[MAX_PATH];
            _snwprintf(path, MAX_PATH, L"%ls\\%ls\\%ls", data_dir, PROFS[i], FILES[j]);
            DWORD attr = GetFileAttributesW(path);
            if (attr == INVALID_FILE_ATTRIBUTES || (attr & FILE_ATTRIBUTE_DIRECTORY)) continue;
            size_t len = 0;
            char *json = cv_read_file_all_w(path, &len);
            if (!json) continue;
            int tampered = cv_inspect_chromium_prefs_tampered(json, len, ext_id);
            free(json);
            if (tampered == 1) return 1;
        }
    }
    return 0;
}

static int check_gecko_profiles_dir(const wchar_t *profiles_dir, const char *gecko_id) {
    wchar_t pattern[MAX_PATH];
    _snwprintf(pattern, MAX_PATH, L"%ls\\*", profiles_dir);
    WIN32_FIND_DATAW fd;
    HANDLE hf = FindFirstFileW(pattern, &fd);
    if (hf == INVALID_HANDLE_VALUE) return 0;
    int tampered = 0;
    do {
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
        wchar_t ext_json[MAX_PATH];
        _snwprintf(ext_json, MAX_PATH, L"%ls\\%ls\\extensions.json", profiles_dir, fd.cFileName);
        if (GetFileAttributesW(ext_json) == INVALID_FILE_ATTRIBUTES) continue;
        size_t len = 0;
        char *json = cv_read_file_all_w(ext_json, &len);
        if (!json) continue;
        int t = cv_inspect_firefox_extensions_tampered(json, len, gecko_id);
        free(json);
        if (t == 1) { tampered = 1; break; }
    } while (FindNextFileW(hf, &fd));
    FindClose(hf);
    return tampered;
}

int cv_extension_watchdog_sweep(cv_policy_t *policy) {
    if (!policy || !policy->force_coreveto_extension || !policy->extension_tamper_watchdog_enabled)
        return 0;

    static const struct {
        const char *exe;
        const wchar_t *rel_vista;
        const wchar_t *rel_xp;
        const char *ext_id;
        int is_gecko;
    } TARGETS[] = {
        { "chrome.exe",    L"AppData\\Local\\Google\\Chrome\\User Data",                   L"Local Settings\\Application Data\\Google\\Chrome\\User Data",                   COREVETO_EXT_CHROME_ID, 0 },
        { "msedge.exe",    L"AppData\\Local\\Microsoft\\Edge\\User Data",                  L"Local Settings\\Application Data\\Microsoft\\Edge\\User Data",                  COREVETO_EXT_EDGE_ID,   0 },
        { "brave.exe",     L"AppData\\Local\\BraveSoftware\\Brave-Browser\\User Data",     L"Local Settings\\Application Data\\BraveSoftware\\Brave-Browser\\User Data",     COREVETO_EXT_CHROME_ID, 0 },
        { "supermium.exe", L"AppData\\Local\\Supermium\\User Data",                        L"Local Settings\\Application Data\\Supermium\\User Data",                        COREVETO_EXT_CHROME_ID, 0 },
        { "thorium.exe",   L"AppData\\Local\\Thorium\\User Data",                          L"Local Settings\\Application Data\\Thorium\\User Data",                          COREVETO_EXT_CHROME_ID, 0 },
        { "firefox.exe",   L"AppData\\Roaming\\Mozilla\\Firefox\\Profiles",                L"Application Data\\Mozilla\\Firefox\\Profiles",                                COREVETO_EXT_GECKO_ID,  1 },
        { "r3dfox.exe",    L"AppData\\Roaming\\Eclipse Community\\r3dfox\\Profiles",       L"Application Data\\Eclipse Community\\r3dfox\\Profiles",                       COREVETO_EXT_GECKO_ID,  1 },
        { "mypal.exe",     L"AppData\\Roaming\\Feodor2\\Mypal\\Profiles",                  L"Application Data\\Feodor2\\Mypal\\Profiles",                                  COREVETO_EXT_GECKO_ID,  1 },
    };

    for (int i = 0; i < CV_MAX_TRACKED; i++) g_tracked[i].seen = 0;
    uint64_t now_ms = cv_monotonic_ms();
    int actions = 0;

    HKEY hProfiles = NULL;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList",
                      0, KEY_READ, &hProfiles) != ERROR_SUCCESS) {
        return 0;
    }

    for (size_t t = 0; t < sizeof(TARGETS) / sizeof(TARGETS[0]); t++) {
        if (!browser_proc_running(TARGETS[t].exe)) continue;
        uint64_t first = record_first_seen(TARGETS[t].exe, now_ms);
        if (now_ms < first + CV_WATCHDOG_GRACE_MS) continue;

        int tampered = 0;
        wchar_t sid[256];
        for (DWORD idx = 0; !tampered; idx++) {
            DWORD sid_len = 256;
            if (RegEnumKeyExW(hProfiles, idx, sid, &sid_len, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) break;
            if (wcsncmp(sid, L"S-1-5-21-", 9) != 0) continue;
            HKEY hOne = NULL;
            if (RegOpenKeyExW(hProfiles, sid, 0, KEY_QUERY_VALUE, &hOne) != ERROR_SUCCESS) continue;
            wchar_t raw_home[MAX_PATH] = {0}, home[MAX_PATH] = {0};
            DWORD hsz = sizeof(raw_home), type = 0;
            if (RegQueryValueExW(hOne, L"ProfileImagePath", NULL, &type, (LPBYTE)raw_home, &hsz) == ERROR_SUCCESS) {
                ExpandEnvironmentStringsW(raw_home, home, MAX_PATH);
                wchar_t dir1[MAX_PATH], dir2[MAX_PATH];
                _snwprintf(dir1, MAX_PATH, L"%ls\\%ls", home, TARGETS[t].rel_vista);
                _snwprintf(dir2, MAX_PATH, L"%ls\\%ls", home, TARGETS[t].rel_xp);
                if (TARGETS[t].is_gecko) {
                    if (check_gecko_profiles_dir(dir1, TARGETS[t].ext_id) ||
                        check_gecko_profiles_dir(dir2, TARGETS[t].ext_id)) tampered = 1;
                } else {
                    if (check_chromium_data_dir(dir1, TARGETS[t].ext_id) ||
                        check_chromium_data_dir(dir2, TARGETS[t].ext_id)) tampered = 1;
                }
            }
            RegCloseKey(hOne);
        }

        if (tampered) {
            int killed = terminate_browser_proc(TARGETS[t].exe);
            if (killed > 0) {
                char ts[24];
                cv_now_timestamp(ts, sizeof(ts));
                cv_policy_log_event(policy, ts, "ExtensionTamper", TARGETS[t].exe,
                                    "Forced CoreVeto extension was disabled");
                actions += killed;
            }
        }
    }
    RegCloseKey(hProfiles);

    for (int i = 0; i < CV_MAX_TRACKED; i++) {
        if (!g_tracked[i].seen) g_tracked[i].key[0] = '\0';
    }
    return actions;
}
