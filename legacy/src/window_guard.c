/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#include "window_guard.h"
#include "context_brain.h"
#include "platform_compat.h"
#include <objbase.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

typedef struct scan_ctx {
    const cv_keyword_matcher_t *kw;
    int matched;
    char term[128];
} scan_ctx_t;

/* Dynamically probe UIAutomationCore.dll on Win7+ (zero static import — XP safe!) */
static const GUID CV_CLSID_CUIAutomation =
    { 0xff48dba4, 0x60ef, 0x4201, { 0xaa, 0x87, 0x54, 0x10, 0x3e, 0xef, 0x59, 0x4e } };
static const GUID CV_IID_IUIAutomation =
    { 0x30cbe57d, 0xd9d0, 0x452a, { 0xab, 0x13, 0x7a, 0xc5, 0xac, 0x48, 0x25, 0xee } };

typedef HRESULT (STDMETHODCALLTYPE *PFN_UIA_GetFocusedElement)(void *self, void **elem);
typedef HRESULT (STDMETHODCALLTYPE *PFN_UIA_ElemGetName)(void *self, BSTR *name);
typedef ULONG   (STDMETHODCALLTYPE *PFN_ComRelease)(void *self);

static int uia_check_focused_element(const cv_keyword_matcher_t *kw, char *term_out, size_t term_cap) {
    if (!cv_get_os_caps()->has_uia) return 0;
    static int uia_probed = 0;
    static int uia_available = 0;
    if (!uia_probed) {
        uia_probed = 1;
        HMODULE hMod = LoadLibraryW(L"UIAutomationCore.dll");
        if (hMod) { uia_available = 1; FreeLibrary(hMod); }
    }
    if (!uia_available) return 0;

    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    int did_init = SUCCEEDED(hr);
    int matched = 0;
    void *uia = NULL;
    if (SUCCEEDED(CoCreateInstance(&CV_CLSID_CUIAutomation, NULL, CLSCTX_INPROC_SERVER, &CV_IID_IUIAutomation, &uia)) && uia) {
        void **vt = *(void ***)uia;
        /* IUIAutomation::GetFocusedElement is vtable slot 8 (QI, AddRef, Release, CompareElements, CompareRuntimeIds, GetRootElement, ElementFromHandle, ElementFromPoint, GetFocusedElement) */
        PFN_UIA_GetFocusedElement pGetFocused = (PFN_UIA_GetFocusedElement)vt[8];
        void *elem = NULL;
        if (pGetFocused && SUCCEEDED(pGetFocused(uia, &elem)) && elem) {
            void **evt = *(void ***)elem;
            /* IUIAutomationElement::get_CurrentName is vtable slot 23 */
            PFN_UIA_ElemGetName pGetName = (PFN_UIA_ElemGetName)evt[23];
            BSTR bname = NULL;
            if (pGetName && SUCCEEDED(pGetName(elem, &bname)) && bname) {
                char utf8[1024];
                cv_wide_to_utf8(bname, utf8, sizeof(utf8));
                SysFreeString(bname);
                if (cv_kw_match(kw, utf8, term_out, term_cap)) matched = 1;
            }
            ((PFN_ComRelease)evt[2])(elem);
        }
        ((PFN_ComRelease)vt[2])(uia);
    }
    if (did_init) CoUninitialize();
    return matched;
}

static BOOL CALLBACK enum_child_proc(HWND hwnd, LPARAM lparam) {
    scan_ctx_t *ctx = (scan_ctx_t *)lparam;
    wchar_t cls[64] = {0}, wtext[512] = {0};
    GetClassNameW(hwnd, cls, 64);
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
        if (!ctx.matched && uia_check_focused_element(kw, ctx.term, sizeof(ctx.term))) {
            ctx.matched = 1;
        }
    }
    char owner_utf8[512] = {0};
    if (pid != 0) {
        wchar_t proc_w[MAX_PATH] = {0};
        if (cv_get_process_path_w(pid, proc_w, sizeof(proc_w) / sizeof(proc_w[0]))) {
            const wchar_t *slash = wcsrchr(proc_w, L'\\');
            const wchar_t *fslash = wcsrchr(proc_w, L'/');
            const wchar_t *base = proc_w;
            if (slash && slash + 1 > base) base = slash + 1;
            if (fslash && fslash + 1 > base) base = fslash + 1;
            cv_wide_to_utf8(base, owner_utf8, sizeof(owner_utf8));
        }
    }

    if (ctx.matched && cv_context_brain_should_allow(owner_utf8, title, "", ctx.term)) {
        ctx.matched = 0;
    }
    if (!ctx.matched && title[0] && cv_context_brain_evaluate_proactive(owner_utf8, title, "")) {
        ctx.matched = 1;
        snprintf(ctx.term, sizeof(ctx.term), "Smart Shield: explicit content detected");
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
