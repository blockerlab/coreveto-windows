/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#include "frozen_screen.h"
#include "platform_compat.h"
#include "service_host.h"
#include <stdio.h>
#include <time.h>

#define IDC_FRZ_PASS 9101
#define IDC_FRZ_UNLOCK 9102
#define IDC_FRZ_STATUS 9103

static HWND g_frz_hwnd = NULL;
static HWND g_frz_status = NULL;
static HWND g_frz_pass = NULL;
static HHOOK g_kb_hook = NULL;
static HFONT g_frz_font_hdr = NULL;
static HFONT g_frz_font_body = NULL;
static cv_policy_t *g_frz_policy = NULL;

static LRESULT CALLBACK kb_hook_proc(int code, WPARAM wp, LPARAM lp) {
    if (code == HC_ACTION && g_frz_hwnd) {
        const KBDLLHOOKSTRUCT *kb = (const KBDLLHOOKSTRUCT *)lp;
        int alt = (kb->flags & LLKHF_ALTDOWN) != 0;
        int ctrl = (GetAsyncKeyState(VK_CONTROL) & 0x8000) != 0;
        if (kb->vkCode == VK_LWIN || kb->vkCode == VK_RWIN ||
            (alt && kb->vkCode == VK_TAB) ||
            (alt && kb->vkCode == VK_F4) ||
            (alt && kb->vkCode == VK_ESCAPE) ||
            (ctrl && kb->vkCode == VK_ESCAPE)) {
            return 1;
        }
    }
    return CallNextHookEx(g_kb_hook, code, wp, lp);
}

static LRESULT CALLBACK frz_wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_COMMAND:
        if (LOWORD(wp) == IDC_FRZ_UNLOCK && g_frz_policy && g_frz_pass) {
            wchar_t wpw[128] = {0};
            char pw[128] = {0};
            GetWindowTextW(g_frz_pass, wpw, 128);
            cv_wide_to_utf8(wpw, pw, sizeof(pw));
            if (cv_policy_unlock_frozen(g_frz_policy, pw)) {
                cv_state_save(g_frz_policy);
                SetWindowTextW(g_frz_pass, L"");
                cv_frozen_screen_destroy();
            } else {
                SetWindowTextW(g_frz_status, L"Incorrect Override Passcode. Lock remains active.");
            }
            return 0;
        }
        break;
    case WM_CLOSE:
        return 0; /* Refuse close while frozen */
    case WM_CTLCOLORSTATIC: {
        HDC hdc = (HDC)wp;
        SetTextColor(hdc, RGB(230, 236, 246));
        SetBkMode(hdc, TRANSPARENT);
        return (LRESULT)GetStockObject(NULL_BRUSH);
    }
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

int cv_frozen_screen_is_active(void) {
    return g_frz_hwnd != NULL;
}

void cv_frozen_screen_destroy(void) {
    if (g_kb_hook) { UnhookWindowsHookEx(g_kb_hook); g_kb_hook = NULL; }
    if (g_frz_hwnd) { DestroyWindow(g_frz_hwnd); g_frz_hwnd = NULL; }
    g_frz_status = NULL;
    g_frz_pass = NULL;
    if (g_frz_font_hdr) { DeleteObject(g_frz_font_hdr); g_frz_font_hdr = NULL; }
    if (g_frz_font_body) { DeleteObject(g_frz_font_body); g_frz_font_body = NULL; }
}

void cv_frozen_screen_tick(HINSTANCE hInst, cv_policy_t *policy) {
    if (!policy) return;
    g_frz_policy = policy;

    time_t now_t = time(NULL);
    struct tm *ltm = localtime(&now_t);
    int cur_min = ltm ? (ltm->tm_hour * 60 + ltm->tm_min) : 0;
    uint64_t rem = 0;
    char reason[128] = {0};
    int frozen = cv_policy_is_frozen_now(policy, (uint64_t)now_t, cur_min, &rem, reason, sizeof(reason));
    if (!frozen) {
        if (g_frz_hwnd) cv_frozen_screen_destroy();
        return;
    }

    char status[256];
    wchar_t wstatus[256];
    unsigned long rm = (unsigned long)(rem / 60ULL);
    unsigned long rs = (unsigned long)(rem % 60ULL);
    snprintf(status, sizeof(status), "%s\r\nTime remaining: %02lu:%02lu",
             reason[0] ? reason : "CoreVeto Frozen Screen Lock", rm, rs);
    cv_utf8_to_wide(status, wstatus, 256);

    if (!g_frz_hwnd) {
        static int registered = 0;
        if (!registered) {
            WNDCLASSEXW wc;
            memset(&wc, 0, sizeof(wc));
            wc.cbSize = sizeof(wc);
            wc.lpfnWndProc = frz_wnd_proc;
            wc.hInstance = hInst;
            wc.hCursor = LoadCursorW(NULL, MAKEINTRESOURCEW(32512));
            wc.hbrBackground = CreateSolidBrush(RGB(14, 20, 32));
            wc.lpszClassName = L"CoreVetoFrozenOverlay";
            RegisterClassExW(&wc);
            registered = 1;
        }
        int vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
        int vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
        int vw = GetSystemMetrics(SM_CXVIRTUALSCREEN);
        int vh = GetSystemMetrics(SM_CYVIRTUALSCREEN);
        if (vw <= 0) vw = GetSystemMetrics(SM_CXSCREEN);
        if (vh <= 0) vh = GetSystemMetrics(SM_CYSCREEN);

        g_frz_hwnd = CreateWindowExW(WS_EX_TOPMOST | WS_EX_TOOLWINDOW,
                                     L"CoreVetoFrozenOverlay", L"CoreVeto Frozen Screen",
                                     WS_POPUP | WS_VISIBLE,
                                     vx, vy, vw, vh, NULL, NULL, hInst, NULL);
        if (!g_frz_hwnd) return;

        g_frz_font_hdr = CreateFontW(-28, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                     OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, DEFAULT_QUALITY, DEFAULT_PITCH, L"Tahoma");
        g_frz_font_body = CreateFontW(-16, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                      OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, DEFAULT_QUALITY, DEFAULT_PITCH, L"Tahoma");

        int cx = vw / 2;
        int cy = vh / 2;
        HWND hdr = CreateWindowExW(0, L"STATIC", L"CoreVeto — Frozen Screen Lock",
                                   WS_CHILD | WS_VISIBLE | SS_CENTER,
                                   cx - 260, cy - 90, 520, 40, g_frz_hwnd, NULL, hInst, NULL);
        SendMessageW(hdr, WM_SETFONT, (WPARAM)g_frz_font_hdr, TRUE);

        g_frz_status = CreateWindowExW(0, L"STATIC", wstatus,
                                       WS_CHILD | WS_VISIBLE | SS_CENTER,
                                       cx - 260, cy - 36, 520, 50, g_frz_hwnd, (HMENU)IDC_FRZ_STATUS, hInst, NULL);
        SendMessageW(g_frz_status, WM_SETFONT, (WPARAM)g_frz_font_body, TRUE);

        g_frz_pass = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                                     WS_CHILD | WS_VISIBLE | ES_PASSWORD,
                                     cx - 120, cy + 28, 150, 26, g_frz_hwnd, (HMENU)IDC_FRZ_PASS, hInst, NULL);
        SendMessageW(g_frz_pass, WM_SETFONT, (WPARAM)g_frz_font_body, TRUE);

        HWND btn = CreateWindowExW(0, L"BUTTON", L"Unlock",
                                   WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON,
                                   cx + 40, cy + 27, 84, 28, g_frz_hwnd, (HMENU)IDC_FRZ_UNLOCK, hInst, NULL);
        SendMessageW(btn, WM_SETFONT, (WPARAM)g_frz_font_body, TRUE);

        g_kb_hook = SetWindowsHookExW(WH_KEYBOARD_LL, kb_hook_proc, hInst, 0);
        SetForegroundWindow(g_frz_hwnd);
    } else if (g_frz_status) {
        SetWindowTextW(g_frz_status, wstatus);
        SetWindowPos(g_frz_hwnd, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    }
}
