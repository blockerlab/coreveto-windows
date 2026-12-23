/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#include "service_host.h"
#include "browser_policy.h"
#include "classic_common.h"
#include "dns_server.h"
#include "ed25519_verify.h"
#include "extension_watchdog.h"
#include "firewall_legacy.h"
#include "hosts_manager.h"
#include "platform_compat.h"
#include "process_guard.h"
#include "tls_client.h"
#include <winsock2.h>
#include <sddl.h>
#include <shellapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static SERVICE_STATUS_HANDLE g_svc_handle = NULL;
static HANDLE g_stop_event = NULL;
static cv_policy_t g_svc_policy;
static cv_blocklist_t g_svc_bl;
static cv_keyword_matcher_t g_svc_kw;

int cv_state_load(cv_policy_t *p) {
    wchar_t path[MAX_PATH];
    cv_policy_set_defaults(p);
    if (!cv_get_state_path_w(path, MAX_PATH)) return 0;
    size_t len = 0;
    char *raw = cv_read_file_all_w(path, &len);
    if (!raw) return 0;
    int ok = cv_policy_deserialize(p, raw, len);
    free(raw);
    return ok;
}

int cv_state_save(const cv_policy_t *p) {
    wchar_t path[MAX_PATH];
    if (!cv_get_state_path_w(path, MAX_PATH)) return 0;
    char buf[16384];
    int n = cv_policy_serialize(p, buf, sizeof(buf));
    if (n <= 0) return 0;
    int ok = cv_write_file_atomic_w(path, buf, (size_t)n);
    if (ok) cv_apply_admin_system_acl_w(path, 1);
    return ok;
}

static void load_csv_domains(cv_blocklist_t *bl, const char *csv, int is_allow) {
    if (!csv || !csv[0]) return;
    char tmp[2048];
    snprintf(tmp, sizeof(tmp), "%s", csv);
    char *tok = strtok(tmp, ",;\r\n ");
    while (tok) {
        cv_blocklist_add_domain(bl, tok, is_allow);
        tok = strtok(NULL, ",;\r\n ");
    }
}

static void load_csv_keywords(cv_keyword_matcher_t *kw, const char *csv) {
    if (!csv || !csv[0]) return;
    char tmp[1024];
    snprintf(tmp, sizeof(tmp), "%s", csv);
    char *tok = strtok(tmp, ",;\r\n");
    while (tok) {
        while (*tok == ' ') tok++;
        cv_kw_add_keyword(kw, tok);
        tok = strtok(NULL, ",;\r\n");
    }
}

void cv_load_all_rules(const cv_policy_t *p, cv_blocklist_t *bl, cv_keyword_matcher_t *kw) {
    cv_blocklist_clear_rules(bl);
    cv_kw_clear(kw);
    bl->block_doh_bypass_domains = p->dns_enabled;

    wchar_t ldir[MAX_PATH];
    if (p->remote_lists_enabled && cv_get_lists_dir_w(ldir, MAX_PATH)) {
        for (size_t i = 0; i < COREVETO_REMOTE_DOMAIN_LIST_COUNT; i++) {
            wchar_t wname[128], fp[MAX_PATH];
            cv_utf8_to_wide(COREVETO_REMOTE_DOMAIN_LISTS[i], wname, 128);
            _snwprintf(fp, MAX_PATH, L"%ls\\%ls", ldir, wname);
            size_t len = 0;
            char *txt = cv_read_file_all_w(fp, &len);
            if (txt) { cv_blocklist_load_text(bl, txt, len, 0); free(txt); }
        }
        for (size_t i = 0; i < COREVETO_REMOTE_KEYWORD_LIST_COUNT; i++) {
            wchar_t wname[128], fp[MAX_PATH];
            cv_utf8_to_wide(COREVETO_REMOTE_KEYWORD_LISTS[i], wname, 128);
            _snwprintf(fp, MAX_PATH, L"%ls\\%ls", ldir, wname);
            size_t len = 0;
            char *txt = cv_read_file_all_w(fp, &len);
            if (txt) { cv_kw_load_lines(kw, txt, len, 0); free(txt); }
        }
        for (size_t i = 0; i < COREVETO_REMOTE_SUBSTRING_LIST_COUNT; i++) {
            wchar_t wname[128], fp[MAX_PATH];
            cv_utf8_to_wide(COREVETO_REMOTE_SUBSTRING_LISTS[i], wname, 128);
            _snwprintf(fp, MAX_PATH, L"%ls\\%ls", ldir, wname);
            size_t len = 0;
            char *txt = cv_read_file_all_w(fp, &len);
            if (txt) { cv_kw_load_lines(kw, txt, len, 1); free(txt); }
        }
    }
    load_csv_domains(bl, p->custom_blocked_domains, 0);
    load_csv_domains(bl, p->custom_allowed_domains, 1);
    load_csv_keywords(kw, p->custom_blocked_keywords);
}

static int fetch_and_save(const char *host, const char *path, const wchar_t *dest) {
    uint8_t *body = NULL;
    size_t blen = 0;
    int code = cv_https_request("GET", host, host, "443", path, NULL, NULL, 0, &body, &blen, 4 * 1024 * 1024, 15000);
    int ok = (code == 200 && body && blen > 0 && cv_write_file_atomic_w(dest, body, blen));
    free(body);
    return ok;
}

int cv_sync_remote_lists(char *status_buf, size_t status_cap) {
    wchar_t ldir[MAX_PATH];
    if (!cv_get_lists_dir_w(ldir, MAX_PATH)) return 0;
    int ok_count = 0, total = 0;
    for (size_t i = 0; i < COREVETO_REMOTE_DOMAIN_LIST_COUNT; i++) {
        char urlpath[256];
        wchar_t wname[128], dest[MAX_PATH];
        snprintf(urlpath, sizeof(urlpath), "%s%s", COREVETO_REMOTE_LISTS_BASE_PATH, COREVETO_REMOTE_DOMAIN_LISTS[i]);
        cv_utf8_to_wide(COREVETO_REMOTE_DOMAIN_LISTS[i], wname, 128);
        _snwprintf(dest, MAX_PATH, L"%ls\\%ls", ldir, wname);
        total++;
        if (fetch_and_save(COREVETO_REMOTE_LISTS_HOST, urlpath, dest)) ok_count++;
    }
    for (size_t i = 0; i < COREVETO_REMOTE_KEYWORD_LIST_COUNT; i++) {
        char urlpath[256];
        wchar_t wname[128], dest[MAX_PATH];
        snprintf(urlpath, sizeof(urlpath), "%s%s", COREVETO_REMOTE_LISTS_BASE_PATH, COREVETO_REMOTE_KEYWORD_LISTS[i]);
        cv_utf8_to_wide(COREVETO_REMOTE_KEYWORD_LISTS[i], wname, 128);
        _snwprintf(dest, MAX_PATH, L"%ls\\%ls", ldir, wname);
        total++;
        if (fetch_and_save(COREVETO_REMOTE_LISTS_HOST, urlpath, dest)) ok_count++;
    }
    for (size_t i = 0; i < COREVETO_REMOTE_SUBSTRING_LIST_COUNT; i++) {
        char urlpath[256];
        wchar_t wname[128], dest[MAX_PATH];
        snprintf(urlpath, sizeof(urlpath), "%s%s", COREVETO_REMOTE_LISTS_BASE_PATH, COREVETO_REMOTE_SUBSTRING_LISTS[i]);
        cv_utf8_to_wide(COREVETO_REMOTE_SUBSTRING_LISTS[i], wname, 128);
        _snwprintf(dest, MAX_PATH, L"%ls\\%ls", ldir, wname);
        total++;
        if (fetch_and_save(COREVETO_REMOTE_LISTS_HOST, urlpath, dest)) ok_count++;
    }
    if (status_buf && status_cap) {
        snprintf(status_buf, status_cap, "Synced %d/%d Blocker Lab filter lists via mbedTLS 3.6.", ok_count, total);
    }
    return ok_count > 0;
}

int cv_check_latest_release(char *status_buf, size_t status_cap) {
    uint8_t *body = NULL;
    size_t blen = 0;
    int code = cv_https_request("GET", COREVETO_GITLAB_API_HOST, COREVETO_GITLAB_API_HOST, "443",
                                COREVETO_GITLAB_LATEST_PATH, NULL, NULL, 0, &body, &blen, 512 * 1024, 10000);
    if (code != 200 || !body) {
        free(body);
        if (status_buf) snprintf(status_buf, status_cap, "Update check failed (HTTP %d).", code);
        return 0;
    }
    const char *tag = strstr((const char *)body, "\"tag_name\"");
    char tag_val[32] = "unknown";
    if (tag) {
        const char *q = strchr(tag + 10, '"');
        if (q) {
            q++;
            size_t i = 0;
            while (q[i] && q[i] != '"' && i + 1 < sizeof(tag_val)) { tag_val[i] = q[i]; i++; }
            tag_val[i] = '\0';
        }
    }
    free(body);

    /* Fetch and cryptographically verify ReleaseSignature.json with pinned Ed25519 key */
    if (strcmp(tag_val, "unknown") == 0) {
        if (status_buf) snprintf(status_buf, status_cap, "Could not parse latest release tag.");
        return 0;
    }
    char sig_path[256];
    snprintf(sig_path, sizeof(sig_path), "/blockerlab/coreguard-windows/-/releases/%s/downloads/ReleaseSignature.json", tag_val);
    uint8_t *sig_body = NULL;
    size_t sig_len = 0;
    int scode = cv_https_request("GET", COREVETO_GITLAB_API_HOST, COREVETO_GITLAB_API_HOST, "443",
                                 sig_path, NULL, NULL, 0, &sig_body, &sig_len, 128 * 1024, 10000);
    if (scode != 200 || !sig_body || sig_len == 0) {
        free(sig_body);
        if (status_buf) snprintf(status_buf, status_cap,
            "Latest GitLab release: %s (installed v%s). ReleaseSignature.json fetch failed (HTTP %d).",
            tag_val, COREVETO_CLASSIC_VERSION, scode);
        return 0;
    }
    cv_release_info_t info;
    char err[192] = {0};
    int valid = cv_verify_release_signature_json(
        (const char *)sig_body, sig_len,
        COREVETO_RELEASE_PUBKEY_B64, COREVETO_RELEASE_KEY_ID,
        COREVETO_CLASSIC_VERSION, 0, &info, err, sizeof(err));
    free(sig_body);

    if (!valid) {
        if (status_buf) snprintf(status_buf, status_cap,
            "Release %s REJECTED by Ed25519 verifier: %s", tag_val, err[0] ? err : "invalid signature");
        return 0;
    }

    cv_semver_t cur, inc;
    int newer = (cv_semver_parse(COREVETO_CLASSIC_VERSION, &cur) && cv_semver_parse(info.version, &inc) &&
                 cv_semver_compare(inc, cur) > 0);
    if (status_buf) {
        if (newer) {
            snprintf(status_buf, status_cap,
                "Update available: CoreVeto v%s (build #%d, Ed25519 VERIFIED). Visit GitLab Releases to download.",
                info.version, info.build_number);
        } else {
            snprintf(status_buf, status_cap,
                "Up to date: CoreVeto Classic v%s is verified against latest release v%s (build #%d, Ed25519 VERIFIED).",
                COREVETO_CLASSIC_VERSION, info.version, info.build_number);
        }
    }
    return 1;
}

int cv_download_and_launch_verified_update(char *status_buf, size_t status_cap) {
    uint8_t *body = NULL;
    size_t blen = 0;
    int code = cv_https_request("GET", COREVETO_GITLAB_API_HOST, COREVETO_GITLAB_API_HOST, "443",
                                COREVETO_GITLAB_LATEST_PATH, NULL, NULL, 0, &body, &blen, 512 * 1024, 10000);
    if (code != 200 || !body) {
        free(body);
        if (status_buf) snprintf(status_buf, status_cap, "Update check failed (HTTP %d).", code);
        return 0;
    }
    const char *tag = strstr((const char *)body, "\"tag_name\"");
    char tag_val[32] = {0};
    if (tag) {
        const char *q = strchr(tag + 10, '"');
        if (q) {
            q++;
            size_t i = 0;
            while (q[i] && q[i] != '"' && i + 1 < sizeof(tag_val)) { tag_val[i] = q[i]; i++; }
            tag_val[i] = '\0';
        }
    }
    free(body);
    if (!tag_val[0]) {
        if (status_buf) snprintf(status_buf, status_cap, "Could not parse latest release tag.");
        return 0;
    }
    const char *ver_no_v = (tag_val[0] == 'v' || tag_val[0] == 'V') ? (tag_val + 1) : tag_val;
    char sig_path[256], man_path[256], asset_name[128], asset_path[256];
#ifdef _WIN64
    snprintf(asset_name, sizeof(asset_name), "CoreVeto-Classic-win-x64-Setup-%s.exe", ver_no_v);
#else
    snprintf(asset_name, sizeof(asset_name), "CoreVeto-Classic-win-x86-Setup-%s.exe", ver_no_v);
#endif
    snprintf(sig_path, sizeof(sig_path), "/blockerlab/coreguard-windows/-/releases/%s/downloads/ReleaseSignature.json", tag_val);
    snprintf(man_path, sizeof(man_path), "/blockerlab/coreguard-windows/-/releases/%s/downloads/ReleaseManifest.json", tag_val);
    snprintf(asset_path, sizeof(asset_path), "/blockerlab/coreguard-windows/-/releases/%s/downloads/%s", tag_val, asset_name);

    uint8_t *sig = NULL; size_t sig_len = 0;
    int sc = cv_https_request("GET", COREVETO_GITLAB_API_HOST, COREVETO_GITLAB_API_HOST, "443",
                              sig_path, NULL, NULL, 0, &sig, &sig_len, 128 * 1024, 10000);
    if (sc != 200 || !sig || sig_len == 0) {
        free(sig);
        if (status_buf) snprintf(status_buf, status_cap, "ReleaseSignature.json fetch failed (HTTP %d).", sc);
        return 0;
    }
    cv_release_info_t info;
    char err[192] = {0};
    int valid = cv_verify_release_signature_json(
        (const char *)sig, sig_len, COREVETO_RELEASE_PUBKEY_B64, COREVETO_RELEASE_KEY_ID,
        COREVETO_CLASSIC_VERSION, 0, &info, err, sizeof(err));
    free(sig);
    if (!valid) {
        if (status_buf) snprintf(status_buf, status_cap, "Release %s REJECTED by Ed25519 verifier: %s", tag_val, err);
        return 0;
    }

    uint8_t *manifest = NULL; size_t mlen = 0;
    int mc = cv_https_request("GET", COREVETO_GITLAB_API_HOST, COREVETO_GITLAB_API_HOST, "443",
                              man_path, NULL, NULL, 0, &manifest, &mlen, 256 * 1024, 10000);
    if (mc != 200 || !manifest || mlen == 0) {
        free(manifest);
        if (status_buf) snprintf(status_buf, status_cap,
            "Release %s verified, but ReleaseManifest.json unavailable (HTTP %d).", tag_val, mc);
        return 0;
    }

    uint8_t *exe_bytes = NULL; size_t elen = 0;
    int ec = cv_https_request("GET", COREVETO_GITLAB_API_HOST, COREVETO_GITLAB_API_HOST, "443",
                              asset_path, NULL, NULL, 0, &exe_bytes, &elen, 16 * 1024 * 1024, 45000);
    if (ec != 200 || !exe_bytes || elen < 4096) {
        free(manifest); free(exe_bytes);
        if (status_buf) snprintf(status_buf, status_cap, "Failed to download %s (HTTP %d).", asset_name, ec);
        return 0;
    }

    int hash_ok = cv_verify_manifest_artifact_sha256((const char *)manifest, asset_name, exe_bytes, elen);
    free(manifest);
    if (!hash_ok) {
        free(exe_bytes);
        if (status_buf) snprintf(status_buf, status_cap,
            "SECURITY REJECT: %s SHA-256 did not match signed ReleaseManifest.json!", asset_name);
        return 0;
    }

    wchar_t tmpdir[MAX_PATH], dest[MAX_PATH], wasset[128];
    if (!GetTempPathW(MAX_PATH, tmpdir)) wcscpy(tmpdir, L"C:\\Windows\\Temp\\");
    cv_utf8_to_wide(asset_name, wasset, 128);
    _snwprintf(dest, MAX_PATH, L"%ls%ls", tmpdir, wasset);
    int saved = cv_write_file_atomic_w(dest, exe_bytes, elen);
    free(exe_bytes);
    if (!saved) {
        if (status_buf) snprintf(status_buf, status_cap, "Failed to save verified installer to temp folder.");
        return 0;
    }
    ShellExecuteW(NULL, L"open", dest, NULL, NULL, SW_SHOWNORMAL);
    if (status_buf) snprintf(status_buf, status_cap,
        "Verified update %s (Ed25519 + SHA-256 OK). Launching installer...", asset_name);
    return 1;
}

static void register_safeboot(int enable) {
    const wchar_t *const keys[] = {
        L"SYSTEM\\CurrentControlSet\\Control\\SafeBoot\\Minimal\\" COREVETO_SERVICE_NAME_W,
        L"SYSTEM\\CurrentControlSet\\Control\\SafeBoot\\Network\\" COREVETO_SERVICE_NAME_W,
    };
    for (size_t i = 0; i < 2; i++) {
        if (enable) {
            HKEY hk = NULL;
            if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, keys[i], 0, NULL, 0, KEY_SET_VALUE, NULL, &hk, NULL) == ERROR_SUCCESS) {
                const wchar_t *val = L"Service";
                RegSetValueExW(hk, NULL, 0, REG_SZ, (const BYTE *)val, (DWORD)((wcslen(val) + 1) * sizeof(wchar_t)));
                RegCloseKey(hk);
            }
        } else {
            RegDeleteKeyW(HKEY_LOCAL_MACHINE, keys[i]);
        }
    }
}

void cv_sync_uninstall_registry(const cv_policy_t *p) {
    HKEY hk = NULL;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\CoreGuard", 0, NULL, 0, KEY_SET_VALUE, NULL, &hk, NULL) == ERROR_SUCCESS) {
        DWORD auth = (p && p->uninstall_authorized) ? 1 : 0;
        RegSetValueExW(hk, L"UninstallAuthorized", 0, REG_DWORD, (const BYTE *)&auth, sizeof(auth));
        RegCloseKey(hk);
    }
}

int cv_can_uninstall(void) {
    cv_policy_t p;
    cv_state_load(&p);
    if (!p.service_dacl_locked || p.uninstall_authorized) return 1;
    HKEY hk = NULL;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\CoreGuard", 0, KEY_QUERY_VALUE, &hk) == ERROR_SUCCESS) {
        DWORD val = 0, sz = sizeof(val), type = 0;
        LONG r = RegQueryValueExW(hk, L"UninstallAuthorized", NULL, &type, (LPBYTE)&val, &sz);
        RegCloseKey(hk);
        if (r == ERROR_SUCCESS && type == REG_DWORD && val == 1) return 1;
    }
    return 0;
}

int cv_service_apply_hardening(const cv_policy_t *p) {
    cv_sync_uninstall_registry(p);
    register_safeboot(p->safemode_locked && !p->uninstall_authorized);
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    if (!scm) return 0;
    SC_HANDLE svc = OpenServiceW(scm, COREVETO_SERVICE_NAME_W, WRITE_DAC | READ_CONTROL);
    if (svc) {
        /* Lock service stop/delete behind SYSTEM (SY = S-1-5-18) when hardened, else restore BA (S-1-5-32-544) */
        const wchar_t *sddl = (p->service_dacl_locked && !p->uninstall_authorized)
            ? L"D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCLCSWLOCRRC;;;BA)(A;;CCLCSWLOCRRC;;;BU)"
            : L"D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;BU)";
        PSECURITY_DESCRIPTOR sd = NULL;
        if (ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sd, NULL)) {
            SetServiceObjectSecurity(svc, DACL_SECURITY_INFORMATION, sd);
            LocalFree(sd);
        }
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return 1;
}

int cv_service_install(int start_now) {
    wchar_t exe[MAX_PATH], binpath[MAX_PATH + 32];
    if (!cv_get_self_exe_path_w(exe, MAX_PATH)) return 0;
    _snwprintf(binpath, MAX_PATH + 32, L"\"%ls\" --service", exe);

    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CREATE_SERVICE);
    if (!scm) return 0;
    SC_HANDLE svc = CreateServiceW(
        scm, COREVETO_SERVICE_NAME_W, COREVETO_SERVICE_DISPLAY_W,
        SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START,
        SERVICE_ERROR_NORMAL, binpath, NULL, NULL, NULL, NULL, NULL);
    if (!svc && GetLastError() == ERROR_SERVICE_EXISTS) {
        svc = OpenServiceW(scm, COREVETO_SERVICE_NAME_W, SERVICE_ALL_ACCESS);
        if (svc) {
            ChangeServiceConfigW(svc, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START,
                                 SERVICE_ERROR_NORMAL, binpath, NULL, NULL, NULL, NULL, NULL,
                                 COREVETO_SERVICE_DISPLAY_W);
        }
    }
    if (!svc) { CloseServiceHandle(scm); return 0; }

    SERVICE_DESCRIPTIONW desc;
    desc.lpDescription = (LPWSTR)COREVETO_SERVICE_DESC_W;
    ChangeServiceConfig2W(svc, SERVICE_CONFIG_DESCRIPTION, &desc);

    SC_ACTION actions[3] = {
        { SC_ACTION_RESTART, 1000 },
        { SC_ACTION_RESTART, 1000 },
        { SC_ACTION_RESTART, 5000 }
    };
    SERVICE_FAILURE_ACTIONSW fa;
    memset(&fa, 0, sizeof(fa));
    fa.dwResetPeriod = 86400;
    fa.cActions = 3;
    fa.lpsaActions = actions;
    ChangeServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS, &fa);

    if (start_now) StartServiceW(svc, 0, NULL);
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return 1;
}

int cv_service_ensure_running(void) {
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (!scm) return 0;
    SC_HANDLE svc = OpenServiceW(scm, COREVETO_SERVICE_NAME_W, SERVICE_QUERY_STATUS | SERVICE_START);
    if (!svc) { CloseServiceHandle(scm); return 0; }
    SERVICE_STATUS ss;
    int ok = 0;
    if (QueryServiceStatus(svc, &ss)) {
        if (ss.dwCurrentState == SERVICE_RUNNING || ss.dwCurrentState == SERVICE_START_PENDING) {
            ok = 1;
        } else {
            ok = StartServiceW(svc, 0, NULL) ? 1 : 0;
        }
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return ok;
}

int cv_service_uninstall(void) {
    if (!cv_can_uninstall()) {
        return 0; /* Locked by anti-tamper cooldown / passcode */
    }
    cv_policy_t p;
    cv_state_load(&p);
    p.uninstall_authorized = 1;
    p.service_dacl_locked = 0;
    p.safemode_locked = 0;
    cv_service_apply_hardening(&p);
    cv_firewall_remove();
    cv_hosts_remove();
    cv_browser_policies_remove();
    cv_dns_restore_interfaces_dhcp();

    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    if (!scm) return 0;
    SC_HANDLE svc = OpenServiceW(scm, COREVETO_SERVICE_NAME_W, SERVICE_STOP | DELETE | SERVICE_QUERY_STATUS);
    if (svc) {
        SERVICE_STATUS ss;
        ControlService(svc, SERVICE_CONTROL_STOP, &ss);
        Sleep(800);
        DeleteService(svc);
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return 1;
}

int cv_service_is_running(void) {
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (!scm) return 0;
    SC_HANDLE svc = OpenServiceW(scm, COREVETO_SERVICE_NAME_W, SERVICE_QUERY_STATUS);
    if (!svc) { CloseServiceHandle(scm); return 0; }
    SERVICE_STATUS ss;
    int running = QueryServiceStatus(svc, &ss) && (ss.dwCurrentState == SERVICE_RUNNING);
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return running;
}

static void report_status(DWORD state) {
    if (!g_svc_handle) return;
    SERVICE_STATUS ss;
    memset(&ss, 0, sizeof(ss));
    ss.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    ss.dwCurrentState = state;
    ss.dwControlsAccepted = (state == SERVICE_RUNNING) ? (SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN) : 0;
    SetServiceStatus(g_svc_handle, &ss);
}

static void WINAPI svc_ctrl_handler(DWORD ctrl) {
    if (ctrl == SERVICE_CONTROL_STOP || ctrl == SERVICE_CONTROL_SHUTDOWN) {
        if (g_svc_policy.service_dacl_locked && !g_svc_policy.uninstall_authorized && ctrl == SERVICE_CONTROL_STOP) {
            return;
        }
        report_status(SERVICE_STOP_PENDING);
        if (g_stop_event) SetEvent(g_stop_event);
    }
}

static void WINAPI svc_main(DWORD argc, LPWSTR *argv) {
    (void)argc; (void)argv;
    g_svc_handle = RegisterServiceCtrlHandlerW(COREVETO_SERVICE_NAME_W, svc_ctrl_handler);
    if (!g_svc_handle) return;
    report_status(SERVICE_START_PENDING);
    g_stop_event = CreateEventW(NULL, TRUE, FALSE, NULL);

    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    cv_platform_init();
    cv_tls_global_init();

    cv_blocklist_init(&g_svc_bl);
    cv_kw_init(&g_svc_kw);
    cv_state_load(&g_svc_policy);
    cv_load_all_rules(&g_svc_policy, &g_svc_bl, &g_svc_kw);

    if (g_svc_policy.dns_enabled) {
        cv_dns_server_start(&g_svc_policy, &g_svc_bl);
        cv_dns_bind_interfaces_loopback();
    }
    cv_firewall_apply(&g_svc_policy);
    cv_hosts_apply(&g_svc_policy, &g_svc_bl);
    cv_browser_policies_apply(&g_svc_policy);
    cv_service_apply_hardening(&g_svc_policy);

    report_status(SERVICE_RUNNING);

    uint64_t last_reapply = cv_monotonic_ms();
    while (WaitForSingleObject(g_stop_event, 2500) == WAIT_TIMEOUT) {
        int changed = cv_process_guard_sweep(&g_svc_policy);
        changed += cv_extension_watchdog_sweep(&g_svc_policy);
        if (changed > 0) cv_state_save(&g_svc_policy);
        uint64_t now = cv_monotonic_ms();
        if (now - last_reapply >= 60000ULL) {
            cv_policy_t disk;
            cv_state_load(&disk);
            if (cv_dns_server_flush_stats(&disk)) cv_state_save(&disk);
            for (int h = 0; h < 24; h++) {
                if (g_svc_policy.hourly_blocks[h] > disk.hourly_blocks[h]) disk.hourly_blocks[h] = g_svc_policy.hourly_blocks[h];
            }
            g_svc_policy = disk;
            cv_load_all_rules(&g_svc_policy, &g_svc_bl, &g_svc_kw);
            cv_dns_server_update_policy(&g_svc_policy, &g_svc_bl);
            if (g_svc_policy.dns_enabled) {
                if (!cv_dns_server_is_running()) cv_dns_server_start(&g_svc_policy, &g_svc_bl);
                cv_dns_bind_interfaces_loopback();
            }
            cv_firewall_apply(&g_svc_policy);
            cv_browser_policies_apply(&g_svc_policy);
            last_reapply = now;
        }
    }

    cv_dns_server_stop();
    cv_blocklist_free(&g_svc_bl);
    cv_kw_free(&g_svc_kw);
    CloseHandle(g_stop_event);
    WSACleanup();
    report_status(SERVICE_STOPPED);
}

int cv_service_run_scm(void) {
    SERVICE_TABLE_ENTRYW table[] = {
        { (LPWSTR)COREVETO_SERVICE_NAME_W, svc_main },
        { NULL, NULL }
    };
    return StartServiceCtrlDispatcherW(table) ? 1 : 0;
}
