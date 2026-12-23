/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#include "ui_win32.h"
#include "browser_policy.h"
#include "classic_common.h"
#include "dns_server.h"
#include "firewall_legacy.h"
#include "hosts_manager.h"
#include "legacy_prereqs.h"
#include "platform_compat.h"
#include "policy.h"
#include "service_host.h"
#include "window_guard.h"
#include <commctrl.h>
#include <shellapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WM_TRAY_ICON (WM_APP + 1)
#define ID_TRAY_OPEN 2001
#define ID_TRAY_EXIT 2002
#define ID_TIMER_GUARD 3001

#define IDC_TAB 100
#define IDC_OVERVIEW_TEXT 101
#define IDC_BTN_FOCUS 102
#define IDC_BTN_FAMILY 103
#define IDC_BTN_STRICT 104
#define IDC_BTN_UPDATE 105
#define IDC_CHK_DNS 201
#define IDC_COMBO_DOH 202
#define IDC_CHK_FW 203
#define IDC_CHK_SS 204
#define IDC_COMBO_YT 205
#define IDC_BTN_SYNC 206
#define IDC_CHK_BR 301
#define IDC_CHK_EXT 302
#define IDC_EDIT_BLOCK_DOM 303
#define IDC_EDIT_ALLOW_DOM 304
#define IDC_CHK_VPN 401
#define IDC_CHK_UNMAN 402
#define IDC_CHK_KW 403
#define IDC_EDIT_KW 404
#define IDC_CHK_DACL 501
#define IDC_CHK_SAFEBOOT 502
#define IDC_COMBO_STD_CD 503
#define IDC_COMBO_CRIT_CD 504
#define IDC_EDIT_PASS 505
#define IDC_EDIT_OVERRIDE 506
#define IDC_LIST_PENDING 507
#define IDC_BTN_CONFIRM 508
#define IDC_BTN_CANCEL 509
#define IDC_BTN_UNINST 510
#define IDC_BTN_SAVE 520
#define IDC_EDIT_DIAG 601
#define IDC_BTN_PREREQS 602
#define IDC_BTN_REFRESH_DIAG 603

static const int STD_COOLDOWN_MINS[] = { 0, 15, 30, 60, 240 };
static const int CRIT_COOLDOWN_MINS[] = { 0, 30, 60, 240, 1440 };

static HWND g_hwnd = NULL, g_tab = NULL;
static HWND g_tab_ctrls[6][20];
static int g_tab_counts[6];
static uint32_t g_pending_ids[CV_MAX_PENDING_CHANGES];
static int g_pending_id_count = 0;
static cv_policy_t g_ui_policy;
static cv_blocklist_t g_ui_bl;
static cv_keyword_matcher_t g_ui_kw;
static NOTIFYICONDATAW g_nid;
static HFONT g_font = NULL;

static void add_ctrl(int tab, HWND h) {
    if (h && g_font) SendMessageW(h, WM_SETFONT, (WPARAM)g_font, TRUE);
    if (tab >= 0 && tab < 6 && g_tab_counts[tab] < 20) g_tab_ctrls[tab][g_tab_counts[tab]++] = h;
}

static void show_tab(int sel) {
    for (int t = 0; t < 6; t++) {
        for (int i = 0; i < g_tab_counts[t]; i++) {
            ShowWindow(g_tab_ctrls[t][i], t == sel ? SW_SHOW : SW_HIDE);
        }
    }
}

static int find_combo_idx(const int *arr, size_t n, int val) {
    for (size_t i = 0; i < n; i++) if (arr[i] == val) return (int)i;
    return 0;
}

static void refresh_pending_list(void) {
    HWND hList = GetDlgItem(g_hwnd, IDC_LIST_PENDING);
    if (!hList) return;
    SendMessageW(hList, LB_RESETCONTENT, 0, 0);
    g_pending_id_count = 0;
    uint64_t now = cv_monotonic_ms();
    cv_policy_prune_expired(&g_ui_policy, now);
    for (int i = 0; i < CV_MAX_PENDING_CHANGES; i++) {
        if (!g_ui_policy.pending[i].active) continue;
        const cv_pending_change_t *pc = &g_ui_policy.pending[i];
        char line[256];
        wchar_t wline[256];
        if (now >= pc->ready_at_mono_ms) {
            snprintf(line, sizeof(line), "[READY] #%u %s", pc->id, pc->description);
        } else {
            unsigned long mins = (unsigned long)((pc->ready_at_mono_ms - now + 59999ULL) / 60000ULL);
            snprintf(line, sizeof(line), "[%lum left] #%u %s", mins, pc->id, pc->description);
        }
        cv_utf8_to_wide(line, wline, 256);
        SendMessageW(hList, LB_ADDSTRING, 0, (LPARAM)wline);
        g_pending_ids[g_pending_id_count++] = pc->id;
    }
    if (g_pending_id_count == 0) {
        SendMessageW(hList, LB_ADDSTRING, 0, (LPARAM)L"(No pending cooldown changes)");
    }
}

static void refresh_overview_text(void) {
    const cv_os_capabilities_t *caps = cv_get_os_caps();
    wchar_t wbuf[1024];
    char buf[1024];
    snprintf(buf, sizeof(buf),
        "CoreVeto Classic v%s (Zero-Dependency Edition)\r\n"
        "Detected OS: %s\r\n"
        "Firewall Backend: %s\r\n"
        "Service Status (%s): %s\r\n"
        "Local DNS Lock: %s | Browser Hardening: %s\r\n"
        "CoreVeto Extension Force-Install: %s\r\n"
        "Standard Cooldown: %d min | Critical Cooldown: %d min\r\n\r\n"
        "Weakening changes respect your cooldown delays (or Emergency Override Passcode).\r\n"
        "Open Legacy Readiness to install Mozilla Root CAs & Win 7/8 TLS 1.2 keys offline.",
        COREVETO_CLASSIC_VERSION,
        caps->label,
        cv_firewall_backend_name(),
        COREVETO_SERVICE_NAME,
        cv_service_is_running() ? "Running" : "Stopped / Not Installed",
        g_ui_policy.dns_enabled ? "Enabled" : "Off",
        g_ui_policy.browser_hardening_enabled ? "Enabled" : "Off",
        g_ui_policy.force_coreveto_extension ? "Enabled" : "Off",
        g_ui_policy.standard_cooldown_minutes,
        g_ui_policy.critical_cooldown_minutes);
    cv_utf8_to_wide(buf, wbuf, 1024);
    SetDlgItemTextW(g_hwnd, IDC_OVERVIEW_TEXT, wbuf);
}

static void refresh_diag_text(void) {
    char buf[2048];
    wchar_t wbuf[2048];
    cv_run_readiness_diagnostics(buf, sizeof(buf));
    size_t len = strlen(buf);
    if (g_ui_policy.log_count > 0 && len + 64 < sizeof(buf)) {
        len += (size_t)snprintf(buf + len, sizeof(buf) - len, "\r\nRecent Activity Log:\r\n");
        for (size_t i = g_ui_policy.log_count; i > 0 && len + 160 < sizeof(buf); i--) {
            const cv_activity_entry_t *e = &g_ui_policy.log[i - 1];
            len += (size_t)snprintf(buf + len, sizeof(buf) - len, "  [%s] %s: %s (%s)\r\n",
                                    e->timestamp, e->kind, e->target, e->reason);
        }
    }
    cv_utf8_to_wide(buf, wbuf, 2048);
    SetDlgItemTextW(g_hwnd, IDC_EDIT_DIAG, wbuf);
}

static void sync_controls_from_policy(void) {
    CheckDlgButton(g_hwnd, IDC_CHK_DNS, g_ui_policy.dns_enabled ? BST_CHECKED : BST_UNCHECKED);
    CheckDlgButton(g_hwnd, IDC_CHK_FW, g_ui_policy.firewall_lock_enabled ? BST_CHECKED : BST_UNCHECKED);
    CheckDlgButton(g_hwnd, IDC_CHK_SS, g_ui_policy.safe_search_enabled ? BST_CHECKED : BST_UNCHECKED);
    CheckDlgButton(g_hwnd, IDC_CHK_BR, g_ui_policy.browser_hardening_enabled ? BST_CHECKED : BST_UNCHECKED);
    CheckDlgButton(g_hwnd, IDC_CHK_EXT, g_ui_policy.force_coreveto_extension ? BST_CHECKED : BST_UNCHECKED);
    CheckDlgButton(g_hwnd, IDC_CHK_VPN, g_ui_policy.block_vpns_enabled ? BST_CHECKED : BST_UNCHECKED);
    CheckDlgButton(g_hwnd, IDC_CHK_UNMAN, g_ui_policy.block_unmanaged_browsers ? BST_CHECKED : BST_UNCHECKED);
    CheckDlgButton(g_hwnd, IDC_CHK_KW, g_ui_policy.keyword_guard_enabled ? BST_CHECKED : BST_UNCHECKED);
    CheckDlgButton(g_hwnd, IDC_CHK_DACL, g_ui_policy.service_dacl_locked ? BST_CHECKED : BST_UNCHECKED);
    CheckDlgButton(g_hwnd, IDC_CHK_SAFEBOOT, g_ui_policy.safemode_locked ? BST_CHECKED : BST_UNCHECKED);

    SendDlgItemMessageW(g_hwnd, IDC_COMBO_YT, CB_SETCURSEL, (WPARAM)g_ui_policy.youtube_restricted_mode, 0);
    SendDlgItemMessageW(g_hwnd, IDC_COMBO_STD_CD, CB_SETCURSEL,
                        (WPARAM)find_combo_idx(STD_COOLDOWN_MINS, 5, g_ui_policy.standard_cooldown_minutes), 0);
    SendDlgItemMessageW(g_hwnd, IDC_COMBO_CRIT_CD, CB_SETCURSEL,
                        (WPARAM)find_combo_idx(CRIT_COOLDOWN_MINS, 5, g_ui_policy.critical_cooldown_minutes), 0);

    int doh_idx = 0;
    for (size_t i = 0; i < COREVETO_DOH_PROVIDER_COUNT; i++) {
        if (strcmp(COREVETO_DOH_PROVIDERS[i].id, g_ui_policy.doh_provider_id) == 0) { doh_idx = (int)i; break; }
    }
    SendDlgItemMessageW(g_hwnd, IDC_COMBO_DOH, CB_SETCURSEL, (WPARAM)doh_idx, 0);

    wchar_t wbuf[2048];
    cv_utf8_to_wide(g_ui_policy.custom_blocked_domains, wbuf, 2048); SetDlgItemTextW(g_hwnd, IDC_EDIT_BLOCK_DOM, wbuf);
    cv_utf8_to_wide(g_ui_policy.custom_allowed_domains, wbuf, 1024); SetDlgItemTextW(g_hwnd, IDC_EDIT_ALLOW_DOM, wbuf);
    cv_utf8_to_wide(g_ui_policy.custom_blocked_keywords, wbuf, 1024); SetDlgItemTextW(g_hwnd, IDC_EDIT_KW, wbuf);
    refresh_pending_list();
    refresh_overview_text();
    refresh_diag_text();
}

static int check_override_passcode(void) {
    wchar_t wov[128] = {0};
    GetDlgItemTextW(g_hwnd, IDC_EDIT_OVERRIDE, wov, 128);
    if (!wov[0]) return 0;
    char ov[128];
    cv_wide_to_utf8(wov, ov, sizeof(ov));
    int ok = cv_policy_verify_passcode(&g_ui_policy, ov);
    if (ok) SetDlgItemTextW(g_hwnd, IDC_EDIT_OVERRIDE, L"");
    return ok;
}

static void submit_bool_toggle(const char *key, const char *desc, int cur, int want, cv_severity_t sev, int override_ok, uint64_t now, int *applied, int *queued) {
    if (cur == want) return;
    int is_tightening = (want > cur);
    char vbuf[8];
    snprintf(vbuf, sizeof(vbuf), "%d", want ? 1 : 0);
    if (is_tightening || override_ok) {
        cv_policy_apply_change_now(&g_ui_policy, key, vbuf);
        (*applied)++;
    } else {
        int rc = cv_policy_request_change(&g_ui_policy, key, desc, vbuf, sev, 0, now);
        if (rc == 1) (*applied)++;
        else if (rc == 2) (*queued)++;
    }
}

static void apply_policy_to_os(void) {
    cv_state_save(&g_ui_policy);
    cv_load_all_rules(&g_ui_policy, &g_ui_bl, &g_ui_kw);
    cv_hosts_apply(&g_ui_policy, &g_ui_bl);
    cv_browser_policies_apply(&g_ui_policy);
    cv_firewall_apply(&g_ui_policy);
    cv_service_apply_hardening(&g_ui_policy);
}

static void save_and_apply_from_ui(void) {
    wchar_t wbuf[2048];
    uint64_t now = cv_monotonic_ms();
    int override_ok = check_override_passcode();
    int applied = 0, queued = 0;

    submit_bool_toggle("dns_enabled", "Disable Local DNS Lock", g_ui_policy.dns_enabled,
                       IsDlgButtonChecked(g_hwnd, IDC_CHK_DNS) == BST_CHECKED, CV_SEV_STANDARD, override_ok, now, &applied, &queued);
    submit_bool_toggle("firewall_lock_enabled", "Disable Firewall Lock", g_ui_policy.firewall_lock_enabled,
                       IsDlgButtonChecked(g_hwnd, IDC_CHK_FW) == BST_CHECKED, CV_SEV_CRITICAL, override_ok, now, &applied, &queued);
    submit_bool_toggle("safe_search_enabled", "Disable SafeSearch", g_ui_policy.safe_search_enabled,
                       IsDlgButtonChecked(g_hwnd, IDC_CHK_SS) == BST_CHECKED, CV_SEV_STANDARD, override_ok, now, &applied, &queued);
    submit_bool_toggle("browser_hardening_enabled", "Disable Browser Hardening", g_ui_policy.browser_hardening_enabled,
                       IsDlgButtonChecked(g_hwnd, IDC_CHK_BR) == BST_CHECKED, CV_SEV_STANDARD, override_ok, now, &applied, &queued);
    submit_bool_toggle("force_coreveto_extension", "Disable CoreVeto Extension", g_ui_policy.force_coreveto_extension,
                       IsDlgButtonChecked(g_hwnd, IDC_CHK_EXT) == BST_CHECKED, CV_SEV_STANDARD, override_ok, now, &applied, &queued);
    submit_bool_toggle("block_vpns_enabled", "Disable VPN App Blocking", g_ui_policy.block_vpns_enabled,
                       IsDlgButtonChecked(g_hwnd, IDC_CHK_VPN) == BST_CHECKED, CV_SEV_STANDARD, override_ok, now, &applied, &queued);
    submit_bool_toggle("block_unmanaged_browsers", "Disable Unmanaged Browser Block", g_ui_policy.block_unmanaged_browsers,
                       IsDlgButtonChecked(g_hwnd, IDC_CHK_UNMAN) == BST_CHECKED, CV_SEV_STANDARD, override_ok, now, &applied, &queued);
    submit_bool_toggle("keyword_guard_enabled", "Disable Keyword Guard", g_ui_policy.keyword_guard_enabled,
                       IsDlgButtonChecked(g_hwnd, IDC_CHK_KW) == BST_CHECKED, CV_SEV_STANDARD, override_ok, now, &applied, &queued);
    submit_bool_toggle("service_dacl_locked", "Unlock Service Permissions", g_ui_policy.service_dacl_locked,
                       IsDlgButtonChecked(g_hwnd, IDC_CHK_DACL) == BST_CHECKED, CV_SEV_CRITICAL, override_ok, now, &applied, &queued);
    submit_bool_toggle("safemode_locked", "Disable Safe Mode Survival", g_ui_policy.safemode_locked,
                       IsDlgButtonChecked(g_hwnd, IDC_CHK_SAFEBOOT) == BST_CHECKED, CV_SEV_CRITICAL, override_ok, now, &applied, &queued);

    int doh_sel = (int)SendDlgItemMessageW(g_hwnd, IDC_COMBO_DOH, CB_GETCURSEL, 0, 0);
    if (doh_sel >= 0 && (size_t)doh_sel < COREVETO_DOH_PROVIDER_COUNT) {
        snprintf(g_ui_policy.doh_provider_id, sizeof(g_ui_policy.doh_provider_id), "%s", COREVETO_DOH_PROVIDERS[doh_sel].id);
    }
    int yt_sel = (int)SendDlgItemMessageW(g_hwnd, IDC_COMBO_YT, CB_GETCURSEL, 0, 0);
    if (yt_sel >= 0 && yt_sel <= 2 && yt_sel != g_ui_policy.youtube_restricted_mode) {
        char vbuf[8]; snprintf(vbuf, sizeof(vbuf), "%d", yt_sel);
        if (yt_sel > g_ui_policy.youtube_restricted_mode || override_ok) {
            cv_policy_apply_change_now(&g_ui_policy, "youtube_restricted_mode", vbuf);
            applied++;
        } else {
            int rc = cv_policy_request_change(&g_ui_policy, "youtube_restricted_mode", "Lower YouTube Restricted Mode", vbuf, CV_SEV_STANDARD, 0, now);
            if (rc == 1) applied++; else if (rc == 2) queued++;
        }
    }

    int std_sel = (int)SendDlgItemMessageW(g_hwnd, IDC_COMBO_STD_CD, CB_GETCURSEL, 0, 0);
    if (std_sel >= 0 && std_sel < 5 && STD_COOLDOWN_MINS[std_sel] != g_ui_policy.standard_cooldown_minutes) {
        char vbuf[16]; snprintf(vbuf, sizeof(vbuf), "%d", STD_COOLDOWN_MINS[std_sel]);
        if (STD_COOLDOWN_MINS[std_sel] > g_ui_policy.standard_cooldown_minutes || override_ok) {
            cv_policy_apply_change_now(&g_ui_policy, "standard_cooldown_minutes", vbuf);
            applied++;
        } else {
            int rc = cv_policy_request_change(&g_ui_policy, "standard_cooldown_minutes", "Lower Standard Cooldown", vbuf, CV_SEV_STANDARD, 0, now);
            if (rc == 1) applied++; else if (rc == 2) queued++;
        }
    }
    int crit_sel = (int)SendDlgItemMessageW(g_hwnd, IDC_COMBO_CRIT_CD, CB_GETCURSEL, 0, 0);
    if (crit_sel >= 0 && crit_sel < 5 && CRIT_COOLDOWN_MINS[crit_sel] != g_ui_policy.critical_cooldown_minutes) {
        char vbuf[16]; snprintf(vbuf, sizeof(vbuf), "%d", CRIT_COOLDOWN_MINS[crit_sel]);
        if (CRIT_COOLDOWN_MINS[crit_sel] > g_ui_policy.critical_cooldown_minutes || override_ok) {
            cv_policy_apply_change_now(&g_ui_policy, "critical_cooldown_minutes", vbuf);
            applied++;
        } else {
            int rc = cv_policy_request_change(&g_ui_policy, "critical_cooldown_minutes", "Lower Critical Cooldown", vbuf, CV_SEV_CRITICAL, 0, now);
            if (rc == 1) applied++; else if (rc == 2) queued++;
        }
    }

    GetDlgItemTextW(g_hwnd, IDC_EDIT_BLOCK_DOM, wbuf, 2048); cv_wide_to_utf8(wbuf, g_ui_policy.custom_blocked_domains, sizeof(g_ui_policy.custom_blocked_domains));
    GetDlgItemTextW(g_hwnd, IDC_EDIT_ALLOW_DOM, wbuf, 1024); cv_wide_to_utf8(wbuf, g_ui_policy.custom_allowed_domains, sizeof(g_ui_policy.custom_allowed_domains));
    GetDlgItemTextW(g_hwnd, IDC_EDIT_KW, wbuf, 1024); cv_wide_to_utf8(wbuf, g_ui_policy.custom_blocked_keywords, sizeof(g_ui_policy.custom_blocked_keywords));

    wchar_t wpass[128] = {0};
    GetDlgItemTextW(g_hwnd, IDC_EDIT_PASS, wpass, 128);
    if (wpass[0]) {
        char pass[128];
        uint8_t salt[16];
        cv_wide_to_utf8(wpass, pass, sizeof(pass));
        cv_random_bytes(salt, sizeof(salt));
        cv_policy_set_passcode(&g_ui_policy, pass, salt);
        SetDlgItemTextW(g_hwnd, IDC_EDIT_PASS, L"");
        applied++;
    }

    apply_policy_to_os();
    sync_controls_from_policy();

    char msg[256];
    wchar_t wmsg[256];
    if (queued > 0) {
        snprintf(msg, sizeof(msg), "Saved. %d tightening/allowed change(s) applied immediately; %d weakening change(s) queued under Cooldown & Locks.", applied, queued);
    } else if (override_ok) {
        snprintf(msg, sizeof(msg), "Override passcode accepted. %d change(s) applied immediately.", applied);
    } else {
        snprintf(msg, sizeof(msg), "Settings saved and applied.");
    }
    cv_utf8_to_wide(msg, wmsg, 256);
    MessageBoxW(g_hwnd, wmsg, L"CoreVeto Classic", MB_OK | MB_ICONINFORMATION);
}

static void create_controls(HWND hwnd, HINSTANCE hInst) {
    g_font = CreateFontW(-13, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                         OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, DEFAULT_QUALITY, DEFAULT_PITCH, L"Tahoma");

    g_tab = CreateWindowExW(0, WC_TABCONTROLW, L"", WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS,
                            10, 10, 624, 376, hwnd, (HMENU)IDC_TAB, hInst, NULL);
    SendMessageW(g_tab, WM_SETFONT, (WPARAM)g_font, TRUE);

    const wchar_t *tabs[] = {
        L"Overview", L"DNS & Firewall", L"Browsers & Web",
        L"Apps & Keywords", L"Cooldown & Locks", L"Legacy Readiness"
    };
    for (int i = 0; i < 6; i++) {
        TCITEMW tie;
        memset(&tie, 0, sizeof(tie));
        tie.mask = TCIF_TEXT;
        tie.pszText = (LPWSTR)tabs[i];
        SendMessageW(g_tab, TCM_INSERTITEMW, i, (LPARAM)&tie);
    }

    /* Tab 0: Overview */
    add_ctrl(0, CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | ES_MULTILINE | ES_READONLY | WS_VSCROLL,
                26, 48, 592, 190, hwnd, (HMENU)IDC_OVERVIEW_TEXT, hInst, NULL));
    add_ctrl(0, CreateWindowExW(0, L"BUTTON", L"Apply Focus Profile", WS_CHILD, 26, 255, 140, 32, hwnd, (HMENU)IDC_BTN_FOCUS, hInst, NULL));
    add_ctrl(0, CreateWindowExW(0, L"BUTTON", L"Apply Family Profile", WS_CHILD, 176, 255, 140, 32, hwnd, (HMENU)IDC_BTN_FAMILY, hInst, NULL));
    add_ctrl(0, CreateWindowExW(0, L"BUTTON", L"Apply Strict Profile", WS_CHILD, 326, 255, 140, 32, hwnd, (HMENU)IDC_BTN_STRICT, hInst, NULL));
    add_ctrl(0, CreateWindowExW(0, L"BUTTON", L"Check for Updates", WS_CHILD, 476, 255, 142, 32, hwnd, (HMENU)IDC_BTN_UPDATE, hInst, NULL));

    /* Tab 1: DNS & Firewall */
    add_ctrl(1, CreateWindowExW(0, L"BUTTON", L"Enable Local Encrypted DNS Proxy (127.0.0.1:53 -> DoH)", WS_CHILD | BS_AUTOCHECKBOX, 26, 52, 460, 24, hwnd, (HMENU)IDC_CHK_DNS, hInst, NULL));
    add_ctrl(1, CreateWindowExW(0, L"STATIC", L"Encrypted DNS Provider:", WS_CHILD, 26, 88, 160, 20, hwnd, NULL, hInst, NULL));
    HWND cbDoh = CreateWindowExW(0, L"COMBOBOX", L"", WS_CHILD | CBS_DROPDOWNLIST | WS_VSCROLL, 190, 84, 300, 180, hwnd, (HMENU)IDC_COMBO_DOH, hInst, NULL);
    for (size_t i = 0; i < COREVETO_DOH_PROVIDER_COUNT; i++) {
        wchar_t wn[96]; cv_utf8_to_wide(COREVETO_DOH_PROVIDERS[i].display_name, wn, 96);
        SendMessageW(cbDoh, CB_ADDSTRING, 0, (LPARAM)wn);
    }
    add_ctrl(1, cbDoh);
    add_ctrl(1, CreateWindowExW(0, L"BUTTON", L"Lock Outbound Port 53/853 & DoH Bypass IPs (WFP on Vista+, IPSec on XP)", WS_CHILD | BS_AUTOCHECKBOX, 26, 122, 560, 24, hwnd, (HMENU)IDC_CHK_FW, hInst, NULL));
    add_ctrl(1, CreateWindowExW(0, L"BUTTON", L"Force SafeSearch (Google, Bing, DuckDuckGo, Brave)", WS_CHILD | BS_AUTOCHECKBOX, 26, 156, 460, 24, hwnd, (HMENU)IDC_CHK_SS, hInst, NULL));
    add_ctrl(1, CreateWindowExW(0, L"STATIC", L"YouTube Restricted Mode:", WS_CHILD, 26, 192, 160, 20, hwnd, NULL, hInst, NULL));
    HWND cbYt = CreateWindowExW(0, L"COMBOBOX", L"", WS_CHILD | CBS_DROPDOWNLIST, 190, 188, 220, 120, hwnd, (HMENU)IDC_COMBO_YT, hInst, NULL);
    SendMessageW(cbYt, CB_ADDSTRING, 0, (LPARAM)L"Off");
    SendMessageW(cbYt, CB_ADDSTRING, 0, (LPARAM)L"Moderate");
    SendMessageW(cbYt, CB_ADDSTRING, 0, (LPARAM)L"Strict");
    add_ctrl(1, cbYt);
    add_ctrl(1, CreateWindowExW(0, L"BUTTON", L"Sync 14 Blocker Lab Lists Now", WS_CHILD, 26, 236, 220, 32, hwnd, (HMENU)IDC_BTN_SYNC, hInst, NULL));

    /* Tab 2: Browsers & Web */
    add_ctrl(2, CreateWindowExW(0, L"BUTTON", L"Harden Chrome, Edge, Brave, Supermium, Thorium, Firefox, r3dfox & Mypal", WS_CHILD | BS_AUTOCHECKBOX, 26, 52, 580, 24, hwnd, (HMENU)IDC_CHK_BR, hInst, NULL));
    add_ctrl(2, CreateWindowExW(0, L"BUTTON", L"Force-Install Official CoreVeto Browser Extension (Chrome/Edge/Firefox)", WS_CHILD | BS_AUTOCHECKBOX, 26, 82, 580, 24, hwnd, (HMENU)IDC_CHK_EXT, hInst, NULL));
    add_ctrl(2, CreateWindowExW(0, L"STATIC", L"Custom Blocked Domains (comma-separated):", WS_CHILD, 26, 118, 400, 20, hwnd, NULL, hInst, NULL));
    add_ctrl(2, CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | ES_MULTILINE | WS_VSCROLL, 26, 140, 580, 80, hwnd, (HMENU)IDC_EDIT_BLOCK_DOM, hInst, NULL));
    add_ctrl(2, CreateWindowExW(0, L"STATIC", L"Custom Allowed Domains (comma-separated):", WS_CHILD, 26, 232, 400, 20, hwnd, NULL, hInst, NULL));
    add_ctrl(2, CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | ES_MULTILINE | WS_VSCROLL, 26, 254, 580, 80, hwnd, (HMENU)IDC_EDIT_ALLOW_DOM, hInst, NULL));

    /* Tab 3: Apps & Keywords */
    add_ctrl(3, CreateWindowExW(0, L"BUTTON", L"Block VPN & DNS-Proxy Bypass Apps", WS_CHILD | BS_AUTOCHECKBOX, 26, 52, 400, 24, hwnd, (HMENU)IDC_CHK_VPN, hInst, NULL));
    add_ctrl(3, CreateWindowExW(0, L"BUTTON", L"Block Unmanaged Browsers (Opera, Vivaldi, Tor, LibreWolf, etc.)", WS_CHILD | BS_AUTOCHECKBOX, 26, 82, 520, 24, hwnd, (HMENU)IDC_CHK_UNMAN, hInst, NULL));
    add_ctrl(3, CreateWindowExW(0, L"BUTTON", L"Enable Window Title & Address-Bar Keyword Guard", WS_CHILD | BS_AUTOCHECKBOX, 26, 112, 460, 24, hwnd, (HMENU)IDC_CHK_KW, hInst, NULL));
    add_ctrl(3, CreateWindowExW(0, L"STATIC", L"Custom Blocked Keywords (comma-separated):", WS_CHILD, 26, 150, 400, 20, hwnd, NULL, hInst, NULL));
    add_ctrl(3, CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | ES_MULTILINE | WS_VSCROLL, 26, 174, 580, 120, hwnd, (HMENU)IDC_EDIT_KW, hInst, NULL));

    /* Tab 4: Cooldown & Locks */
    add_ctrl(4, CreateWindowExW(0, L"BUTTON", L"Protect CoreGuardService Permissions (SYSTEM-only stop/delete lock)", WS_CHILD | BS_AUTOCHECKBOX, 26, 44, 540, 22, hwnd, (HMENU)IDC_CHK_DACL, hInst, NULL));
    add_ctrl(4, CreateWindowExW(0, L"BUTTON", L"Keep CoreVeto Active in Safe Mode (SafeBoot Minimal & Network)", WS_CHILD | BS_AUTOCHECKBOX, 26, 70, 540, 22, hwnd, (HMENU)IDC_CHK_SAFEBOOT, hInst, NULL));
    add_ctrl(4, CreateWindowExW(0, L"STATIC", L"Standard Cooldown:", WS_CHILD, 26, 102, 130, 20, hwnd, NULL, hInst, NULL));
    HWND cbStd = CreateWindowExW(0, L"COMBOBOX", L"", WS_CHILD | CBS_DROPDOWNLIST, 160, 98, 120, 140, hwnd, (HMENU)IDC_COMBO_STD_CD, hInst, NULL);
    const wchar_t *stdLabels[] = { L"0 min", L"15 min", L"30 min", L"60 min", L"4 hours" };
    for (int i = 0; i < 5; i++) SendMessageW(cbStd, CB_ADDSTRING, 0, (LPARAM)stdLabels[i]);
    add_ctrl(4, cbStd);

    add_ctrl(4, CreateWindowExW(0, L"STATIC", L"Critical Cooldown:", WS_CHILD, 310, 102, 120, 20, hwnd, NULL, hInst, NULL));
    HWND cbCrit = CreateWindowExW(0, L"COMBOBOX", L"", WS_CHILD | CBS_DROPDOWNLIST, 434, 98, 120, 140, hwnd, (HMENU)IDC_COMBO_CRIT_CD, hInst, NULL);
    const wchar_t *critLabels[] = { L"0 min", L"30 min", L"60 min", L"4 hours", L"24 hours" };
    for (int i = 0; i < 5; i++) SendMessageW(cbCrit, CB_ADDSTRING, 0, (LPARAM)critLabels[i]);
    add_ctrl(4, cbCrit);

    add_ctrl(4, CreateWindowExW(0, L"STATIC", L"Set New Passcode:", WS_CHILD, 26, 134, 130, 20, hwnd, NULL, hInst, NULL));
    add_ctrl(4, CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | ES_PASSWORD, 160, 130, 130, 24, hwnd, (HMENU)IDC_EDIT_PASS, hInst, NULL));
    add_ctrl(4, CreateWindowExW(0, L"STATIC", L"Override Passcode:", WS_CHILD, 310, 134, 120, 20, hwnd, NULL, hInst, NULL));
    add_ctrl(4, CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | ES_PASSWORD, 434, 130, 130, 24, hwnd, (HMENU)IDC_EDIT_OVERRIDE, hInst, NULL));

    add_ctrl(4, CreateWindowExW(0, L"STATIC", L"Pending Cooldown Queue:", WS_CHILD, 26, 166, 260, 18, hwnd, NULL, hInst, NULL));
    add_ctrl(4, CreateWindowExW(WS_EX_CLIENTEDGE, L"LISTBOX", L"", WS_CHILD | WS_VSCROLL | LBS_NOTIFY, 26, 188, 590, 128, hwnd, (HMENU)IDC_LIST_PENDING, hInst, NULL));
    add_ctrl(4, CreateWindowExW(0, L"BUTTON", L"Confirm Ready", WS_CHILD, 26, 324, 130, 30, hwnd, (HMENU)IDC_BTN_CONFIRM, hInst, NULL));
    add_ctrl(4, CreateWindowExW(0, L"BUTTON", L"Cancel Selected", WS_CHILD, 166, 324, 130, 30, hwnd, (HMENU)IDC_BTN_CANCEL, hInst, NULL));
    add_ctrl(4, CreateWindowExW(0, L"BUTTON", L"Request Uninstall", WS_CHILD, 436, 324, 180, 30, hwnd, (HMENU)IDC_BTN_UNINST, hInst, NULL));

    /* Tab 5: Legacy Readiness & Activity Log */
    add_ctrl(5, CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | ES_MULTILINE | ES_READONLY | WS_VSCROLL, 26, 48, 592, 260, hwnd, (HMENU)IDC_EDIT_DIAG, hInst, NULL));
    add_ctrl(5, CreateWindowExW(0, L"BUTTON", L"Install Root CAs & Enable TLS 1.2 Now", WS_CHILD, 26, 322, 280, 32, hwnd, (HMENU)IDC_BTN_PREREQS, hInst, NULL));
    add_ctrl(5, CreateWindowExW(0, L"BUTTON", L"Refresh Diagnostics", WS_CHILD, 320, 322, 160, 32, hwnd, (HMENU)IDC_BTN_REFRESH_DIAG, hInst, NULL));

    HWND btnSave = CreateWindowExW(0, L"BUTTON", L"Save & Apply", WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON,
                                   494, 394, 140, 32, hwnd, (HMENU)IDC_BTN_SAVE, hInst, NULL);
    SendMessageW(btnSave, WM_SETFONT, (WPARAM)g_font, TRUE);

    show_tab(0);
}

static LRESULT CALLBACK wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE:
        create_controls(hwnd, ((LPCREATESTRUCTW)lp)->hInstance);
        sync_controls_from_policy();
        SetTimer(hwnd, ID_TIMER_GUARD, 3000, NULL);
        return 0;
    case WM_TIMER:
        if (wp == ID_TIMER_GUARD) {
            if (g_ui_policy.keyword_guard_enabled) cv_window_guard_check(&g_ui_policy, &g_ui_kw);
            refresh_pending_list();
        }
        return 0;
    case WM_NOTIFY: {
        NMHDR *nm = (NMHDR *)lp;
        if (nm && nm->idFrom == IDC_TAB && nm->code == TCN_SELCHANGE) {
            int sel = (int)SendMessageW(g_tab, TCM_GETCURSEL, 0, 0);
            show_tab(sel);
            if (sel == 4) refresh_pending_list();
            if (sel == 5) refresh_diag_text();
        }
        return 0;
    }
    case WM_COMMAND: {
        int id = LOWORD(wp);
        char msgbuf[1024];
        wchar_t wmsg[1024];
        if (id == IDC_BTN_SAVE) { save_and_apply_from_ui(); return 0; }
        if (id == IDC_BTN_FOCUS) { cv_policy_apply_starter_profile(&g_ui_policy, "focus"); sync_controls_from_policy(); return 0; }
        if (id == IDC_BTN_FAMILY) { cv_policy_apply_starter_profile(&g_ui_policy, "family"); sync_controls_from_policy(); return 0; }
        if (id == IDC_BTN_STRICT) { cv_policy_apply_starter_profile(&g_ui_policy, "strict"); sync_controls_from_policy(); return 0; }
        if (id == IDC_BTN_SYNC) {
            cv_sync_remote_lists(msgbuf, sizeof(msgbuf));
            cv_load_all_rules(&g_ui_policy, &g_ui_bl, &g_ui_kw);
            cv_hosts_apply(&g_ui_policy, &g_ui_bl);
            cv_utf8_to_wide(msgbuf, wmsg, 1024);
            MessageBoxW(hwnd, wmsg, L"CoreVeto Classic — Blocklist Sync", MB_OK | MB_ICONINFORMATION);
            return 0;
        }
        if (id == IDC_BTN_UPDATE) {
            cv_check_latest_release(msgbuf, sizeof(msgbuf));
            cv_utf8_to_wide(msgbuf, wmsg, 1024);
            MessageBoxW(hwnd, wmsg, L"CoreVeto Classic — Update Check", MB_OK | MB_ICONINFORMATION);
            return 0;
        }
        if (id == IDC_BTN_PREREQS) {
            cv_install_all_legacy_prereqs(msgbuf, sizeof(msgbuf));
            cv_utf8_to_wide(msgbuf, wmsg, 1024);
            MessageBoxW(hwnd, wmsg, L"CoreVeto Classic — Legacy Setup", MB_OK | MB_ICONINFORMATION);
            refresh_diag_text();
            return 0;
        }
        if (id == IDC_BTN_REFRESH_DIAG) { refresh_diag_text(); return 0; }
        if (id == IDC_BTN_CONFIRM) {
            int sel = (int)SendDlgItemMessageW(hwnd, IDC_LIST_PENDING, LB_GETCURSEL, 0, 0);
            if (sel >= 0 && sel < g_pending_id_count) {
                if (cv_policy_confirm_change(&g_ui_policy, g_pending_ids[sel], cv_monotonic_ms())) {
                    apply_policy_to_os();
                    sync_controls_from_policy();
                    if (g_ui_policy.uninstall_authorized) {
                        MessageBoxW(hwnd, L"Uninstall is now authorized. Click Request Uninstall again to remove CoreVeto Classic.",
                                    L"CoreVeto Classic", MB_OK | MB_ICONINFORMATION);
                    }
                } else {
                    MessageBoxW(hwnd, L"That change is still waiting for its cooldown delay.", L"CoreVeto Classic", MB_OK | MB_ICONWARNING);
                }
            }
            return 0;
        }
        if (id == IDC_BTN_CANCEL) {
            int sel = (int)SendDlgItemMessageW(hwnd, IDC_LIST_PENDING, LB_GETCURSEL, 0, 0);
            if (sel >= 0 && sel < g_pending_id_count) {
                cv_policy_cancel_change(&g_ui_policy, g_pending_ids[sel]);
                cv_state_save(&g_ui_policy);
                refresh_pending_list();
            }
            return 0;
        }
        if (id == IDC_BTN_UNINST) {
            int override_ok = check_override_passcode();
            if (!g_ui_policy.service_dacl_locked || g_ui_policy.uninstall_authorized || override_ok || g_ui_policy.critical_cooldown_minutes <= 0) {
                if (MessageBoxW(hwnd, L"Remove CoreVeto Classic service, firewall lock, hosts entries, and browser policies?",
                                L"CoreVeto Classic", MB_YESNO | MB_ICONWARNING) == IDYES) {
                    g_ui_policy.uninstall_authorized = 1;
                    cv_sync_uninstall_registry(&g_ui_policy);
                    cv_state_save(&g_ui_policy);
                    cv_service_uninstall();
                    MessageBoxW(hwnd, L"CoreVeto Classic uninstalled.", L"CoreVeto Classic", MB_OK);
                    DestroyWindow(hwnd);
                }
            } else {
                cv_policy_request_change(&g_ui_policy, "uninstall_authorized", "Authorize CoreVeto Uninstall", "1",
                                         CV_SEV_CRITICAL, 0, cv_monotonic_ms());
                cv_state_save(&g_ui_policy);
                refresh_pending_list();
                MessageBoxW(hwnd, L"Uninstall request queued under Critical cooldown.\r\nReturn to Cooldown & Locks when ready to confirm (or enter your Override Passcode).",
                            L"CoreVeto Classic", MB_OK | MB_ICONINFORMATION);
            }
            return 0;
        }
        if (id == ID_TRAY_OPEN) { ShowWindow(hwnd, SW_SHOW); SetForegroundWindow(hwnd); return 0; }
        if (id == ID_TRAY_EXIT) { DestroyWindow(hwnd); return 0; }
        break;
    }
    case WM_TRAY_ICON:
        if (lp == WM_LBUTTONUP) { ShowWindow(hwnd, SW_SHOW); SetForegroundWindow(hwnd); }
        else if (lp == WM_RBUTTONUP) {
            POINT pt; GetCursorPos(&pt);
            HMENU m = CreatePopupMenu();
            AppendMenuW(m, MF_STRING, ID_TRAY_OPEN, L"Open CoreVeto Classic");
            AppendMenuW(m, MF_STRING, ID_TRAY_EXIT, L"Close Window");
            SetForegroundWindow(hwnd);
            TrackPopupMenu(m, TPM_BOTTOMALIGN | TPM_LEFTALIGN, pt.x, pt.y, 0, hwnd, NULL);
            DestroyMenu(m);
        }
        return 0;
    case WM_CLOSE:
        ShowWindow(hwnd, SW_HIDE);
        return 0;
    case WM_DESTROY:
        Shell_NotifyIconW(NIM_DELETE, &g_nid);
        if (g_font) DeleteObject(g_font);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

int cv_ui_run(HINSTANCE hInst, int nCmdShow) {
    INITCOMMONCONTROLSEX icc;
    icc.dwSize = sizeof(icc);
    icc.dwICC = ICC_TAB_CLASSES | ICC_STANDARD_CLASSES;
    InitCommonControlsEx(&icc);

    cv_blocklist_init(&g_ui_bl);
    cv_kw_init(&g_ui_kw);
    cv_state_load(&g_ui_policy);
    cv_load_all_rules(&g_ui_policy, &g_ui_bl, &g_ui_kw);

    WNDCLASSEXW wc;
    memset(&wc, 0, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = wnd_proc;
    wc.hInstance = hInst;
    wc.hCursor = LoadCursorW(NULL, MAKEINTRESOURCEW(32512));
    wc.hIcon = LoadIconW(hInst, MAKEINTRESOURCEW(101));
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    wc.lpszClassName = L"CoreVetoClassicMain";
    RegisterClassExW(&wc);

    g_hwnd = CreateWindowExW(0, L"CoreVetoClassicMain", L"CoreVeto Classic for Windows (XP / Vista / 7 / 8)",
                             WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
                             CW_USEDEFAULT, CW_USEDEFAULT, 650, 472, NULL, NULL, hInst, NULL);
    if (!g_hwnd) return 1;

    memset(&g_nid, 0, sizeof(g_nid));
    g_nid.cbSize = sizeof(g_nid);
    g_nid.hWnd = g_hwnd;
    g_nid.uID = 1;
    g_nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
    g_nid.uCallbackMessage = WM_TRAY_ICON;
    g_nid.hIcon = LoadIconW(hInst, MAKEINTRESOURCEW(101));
    wcsncpy(g_nid.szTip, L"CoreVeto Classic", 127);
    Shell_NotifyIconW(NIM_ADD, &g_nid);

    ShowWindow(g_hwnd, nCmdShow);
    UpdateWindow(g_hwnd);

    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    cv_blocklist_free(&g_ui_bl);
    cv_kw_free(&g_ui_kw);
    return (int)msg.wParam;
}
