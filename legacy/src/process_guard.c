/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#include "process_guard.h"
#include "platform_compat.h"
#include <tlhelp32.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

static const char *const PROTECTED_PROCS[] = {
    "system", "idle", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe",
    "services.exe", "lsass.exe", "svchost.exe", "explorer.exe", "dwm.exe",
    "conhost.exe", "spoolsv.exe", "corevetoclassic.exe", "coreguard.app.exe",
    "coreguard.service.exe", "coreguard.agent.exe"
};

static const char *const VPN_PROCS[] = {
    "nordvpn.exe", "protonvpn.exe", "expressvpn.exe", "mullvad.exe",
    "mullvadvpn.exe", "wireguard.exe", "openvpn.exe", "openvpn-gui.exe",
    "surfshark.exe", "windscribe.exe", "psiphon3.exe", "proxifier.exe",
    "tor.exe", "yogadns.exe", "simplednscrypt.exe", "cloudflarewarp.exe",
    "tailscaled.exe", "hotspotshield.exe"
};

static const char *const UNMANAGED_BROWSERS[] = {
    "opera.exe", "vivaldi.exe", "torbrowser.exe", "palemoon.exe",
    "waterfox.exe", "librewolf.exe", "basilisk.exe", "seamonkey.exe",
    "k-meleon.exe", "maxthon.exe", "yandex.exe", "duckduckgo.exe"
};

static int match_list(const char *lower_name, const char *const *list, size_t count) {
    for (size_t i = 0; i < count; i++) {
        if (strcmp(lower_name, list[i]) == 0) return 1;
    }
    return 0;
}

int cv_process_guard_sweep(cv_policy_t *policy) {
    if (!policy) return 0;
    int has_block_sets = 0;
    for (int b = 0; b < CV_MAX_BLOCK_SETS; b++) {
        if (policy->block_sets[b].active && policy->block_sets[b].enabled && policy->block_sets[b].apps[0]) {
            has_block_sets = 1;
            break;
        }
    }
    if (!policy->block_vpns_enabled && !policy->block_unmanaged_browsers && !has_block_sets) return 0;

    time_t now_t = time(NULL);
    struct tm *ltm = localtime(&now_t);
    int cur_min = ltm ? (ltm->tm_hour * 60 + ltm->tm_min) : 0;
    int cur_day_key = ltm ? ((ltm->tm_year + 1900) * 10000 + (ltm->tm_mon + 1) * 100 + ltm->tm_mday) : 0;
    uint64_t now_ms = cv_monotonic_ms();

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;

    PROCESSENTRY32W pe;
    memset(&pe, 0, sizeof(pe));
    pe.dwSize = sizeof(pe);
    int killed = 0;
    DWORD self_pid = GetCurrentProcessId();

    if (Process32FirstW(snap, &pe)) {
        do {
            if (pe.th32ProcessID <= 4 || pe.th32ProcessID == self_pid) continue;
            char name[MAX_PATH];
            cv_wide_to_utf8(pe.szExeFile, name, sizeof(name));
            for (char *c = name; *c; c++) {
                if (*c >= 'A' && *c <= 'Z') *c = (char)(*c + 32);
            }
            if (match_list(name, PROTECTED_PROCS, sizeof(PROTECTED_PROCS) / sizeof(PROTECTED_PROCS[0])))
                continue;

            const char *reason = NULL;
            if (policy->block_vpns_enabled &&
                match_list(name, VPN_PROCS, sizeof(VPN_PROCS) / sizeof(VPN_PROCS[0]))) {
                reason = "Blocked VPN or DNS-bypass app";
            } else if (policy->block_unmanaged_browsers &&
                       match_list(name, UNMANAGED_BROWSERS, sizeof(UNMANAGED_BROWSERS) / sizeof(UNMANAGED_BROWSERS[0]))) {
                reason = "Blocked unmanaged browser";
            } else if (has_block_sets &&
                       cv_policy_app_in_active_block_sets(policy, name, cur_min, cur_day_key, now_ms, 3)) {
                reason = "Blocked by active Block Set / budget";
            }

            if (reason) {
                HANDLE hp = OpenProcess(PROCESS_TERMINATE, FALSE, pe.th32ProcessID);
                if (hp) {
                    if (TerminateProcess(hp, 1)) {
                        char ts[24];
                        cv_now_timestamp(ts, sizeof(ts));
                        cv_policy_log_event(policy, ts, "AppBlocked", name, reason);
                        killed++;
                    }
                    CloseHandle(hp);
                }
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return killed;
}
