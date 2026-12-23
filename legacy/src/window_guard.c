/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#include "window_guard.h"
#include "platform_compat.h"
#include <stdio.h>
#include <string.h>

typedef struct scan_ctx {
    const cv_keyword_matcher_t *kw;
    int matched;
    char term[128];
} scan_ctx_t;

static BOOL CALLBACK enum_child_proc(HWND hwnd, LPARAM lparam) {
    scan_ctx_t *ctx = (scan_ctx_t *)lparam;
    wchar_t cls[64] = {0}, wtext[512] = {0};
    GetClassNameW(hwnd, cls, 64);
    /* Scan classic Edit / ComboBox / Chrome address-bar text across XP–8.1 */
    if (_wcsicmp(cls, L"Edit") == 0 || _wcsicmp(cls, L"ComboBox") == 0 ||
        wcsstr(cls, L"Chrome_") != NULL || wcsstr(cls, L"Mozilla") != NULL) {
        if (GetWindowTextW(hwnd, wtext, 512) > 0) {
            char utf8[1024];
            cv_wide_to_utf8(wtext, utf8, sizeof(utf8));
            if (cv_kw_match(ctx->kw, utf8, ctx->term, sizeof(ctx->term))) {
                ctx->matched = 1;
                return FALSE;
            }
        }
    }
    return TRUE;
}

static void send_ctrl_w(void) {
    INPUT in[4];
    memset(in, 0, sizeof(in));
    in[0].type = INPUT_KEYBOARD; in[0].ki.wVk = VK_CONTROL;
    in[1].type = INPUT_KEYBOARD; in[1].ki.wVk = 'W';
    in[2].type = INPUT_KEYBOARD; in[2].ki.wVk = 'W'; in[2].ki.dwFlags = KEYEVENTF_KEYUP;
    in[3].type = INPUT_KEYBOARD; in[3].ki.wVk = VK_CONTROL; in[3].ki.dwFlags = KEYEVENTF_KEYUP;
    SendInput(4, in, sizeof(INPUT));
}

int cv_window_guard_check(cv_policy_t *policy, const cv_keyword_matcher_t *kw) {
    if (!policy || !policy->keyword_guard_enabled || !kw) return 0;
    HWND fg = GetForegroundWindow();
    if (!fg) return 0;

    DWORD pid = 0;
    GetWindowThreadProcessId(fg, &pid);
    if (pid == GetCurrentProcessId()) return 0;

    wchar_t wtitle[512] = {0};
    char title[1024] = {0};
    GetWindowTextW(fg, wtitle, 512);
    cv_wide_to_utf8(wtitle, title, sizeof(title));

    scan_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.kw = kw;

    if (title[0] && cv_kw_match(kw, title, ctx.term, sizeof(ctx.term))) {
        ctx.matched = 1;
    } else {
        EnumChildWindows(fg, enum_child_proc, (LPARAM)&ctx);
    }

    if (ctx.matched) {
        char ts[24];
        cv_now_timestamp(ts, sizeof(ts));
        cv_policy_log_event(policy, ts, "KeywordGuard", ctx.term, "Closed tab/window matching blocked term");
        send_ctrl_w();
        return 1;
    }
    return 0;
}
