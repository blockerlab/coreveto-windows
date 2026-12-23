/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#include "classic_common.h"
#include "legacy_prereqs.h"
#include "platform_compat.h"
#include "service_host.h"
#include "tls_client.h"
#include "ui_win32.h"
#include "window_guard.h"
#include <winsock2.h>
#include <stdio.h>
#include <string.h>

static void log_cli_report(const char *report) {
    wchar_t dir[MAX_PATH], fp[MAX_PATH];
    if (cv_get_data_dir_w(dir, MAX_PATH)) {
        _snwprintf(fp, MAX_PATH, L"%ls\\classic-diagnostics.txt", dir);
        cv_write_file_atomic_w(fp, report, strlen(report));
    }
}

int WINAPI WinMain(HINSTANCE hInst, HINSTANCE hPrev, LPSTR lpCmdLine, int nCmdShow) {
    (void)hPrev;
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    cv_platform_init();
    cv_tls_global_init();

    if (lpCmdLine && strstr(lpCmdLine, "--service")) {
        int ok = cv_service_run_scm();
        WSACleanup();
        return ok ? 0 : 1;
    }
    if (lpCmdLine && strstr(lpCmdLine, "--install-legacy-prereqs")) {
        char report[1024];
        int ok = cv_install_all_legacy_prereqs(report, sizeof(report));
        log_cli_report(report);
        WSACleanup();
        return ok ? 0 : 1;
    }
    if (lpCmdLine && strstr(lpCmdLine, "--install-service")) {
        int ok = cv_service_install(1);
        WSACleanup();
        return ok ? 0 : 1;
    }
    if (lpCmdLine && strstr(lpCmdLine, "--ensure-running")) {
        int ok = cv_service_ensure_running();
        WSACleanup();
        return ok ? 0 : 1;
    }
    if (lpCmdLine && strstr(lpCmdLine, "--can-uninstall")) {
        int ok = cv_can_uninstall();
        WSACleanup();
        return ok ? 0 : 1;
    }
    if (lpCmdLine && strstr(lpCmdLine, "--uninstall-service")) {
        int ok = cv_service_uninstall();
        WSACleanup();
        return ok ? 0 : 1;
    }
    if (lpCmdLine && strstr(lpCmdLine, "--sync-lists")) {
        char msg[512];
        int ok = cv_sync_remote_lists(msg, sizeof(msg));
        log_cli_report(msg);
        WSACleanup();
        return ok ? 0 : 1;
    }
    if (lpCmdLine && strstr(lpCmdLine, "--diagnostics")) {
        char report[2048];
        cv_run_readiness_diagnostics(report, sizeof(report));
        log_cli_report(report);
        wchar_t wmsg[2048];
        cv_utf8_to_wide(report, wmsg, 2048);
        MessageBoxW(NULL, wmsg, L"CoreVeto Classic — Legacy System Readiness", MB_OK | MB_ICONINFORMATION);
        WSACleanup();
        return 0;
    }
    if (lpCmdLine && strstr(lpCmdLine, "--agent")) {
        cv_policy_t p;
        cv_keyword_matcher_t kw;
        cv_blocklist_t bl;
        cv_blocklist_init(&bl);
        cv_kw_init(&kw);
        cv_state_load(&p);
        cv_load_all_rules(&p, &bl, &kw);
        for (;;) {
            cv_window_guard_check(&p, &kw);
            Sleep(2500);
        }
    }

    int rc = cv_ui_run(hInst, nCmdShow);
    WSACleanup();
    return rc;
}
