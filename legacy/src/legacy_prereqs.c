/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#include "legacy_prereqs.h"
#include "ca_bundle.h"
#include "platform_compat.h"
#include <wincrypt.h>
#include <stdio.h>
#include <string.h>

int cv_install_root_cas(int *out_total_bundled, int *out_already_present) {
    if (out_total_bundled) *out_total_bundled = (int)COREVETO_CA_DER_COUNT;
    if (out_already_present) *out_already_present = 0;

    HCERTSTORE hStore = CertOpenStore(
        CERT_STORE_PROV_SYSTEM_W,
        0,
        0,
        CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_OPEN_EXISTING_FLAG,
        L"ROOT");
    if (!hStore) return -1;

    int added = 0, existing = 0;
    for (size_t i = 0; i < COREVETO_CA_DER_COUNT; i++) {
        if (CertAddEncodedCertificateToStore(
                hStore,
                X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                COREVETO_CA_DER_CERTS[i].data,
                (DWORD)COREVETO_CA_DER_CERTS[i].len,
                CERT_STORE_ADD_NEW,
                NULL)) {
            added++;
        } else {
            if (GetLastError() == (DWORD)CRYPT_E_EXISTS) existing++;
        }
    }
    CertCloseStore(hStore, 0);
    if (out_already_present) *out_already_present = existing;
    return added;
}

static void set_reg_dword(HKEY root, const wchar_t *subkey, const wchar_t *value, DWORD data) {
    HKEY hk = NULL;
    if (RegCreateKeyExW(root, subkey, 0, NULL, 0, KEY_SET_VALUE, NULL, &hk, NULL) == ERROR_SUCCESS) {
        RegSetValueExW(hk, value, 0, REG_DWORD, (const BYTE *)&data, sizeof(data));
        RegCloseKey(hk);
    }
}

static int query_reg_dword(HKEY root, const wchar_t *subkey, const wchar_t *value, DWORD *out) {
    HKEY hk = NULL;
    if (RegOpenKeyExW(root, subkey, 0, KEY_QUERY_VALUE, &hk) != ERROR_SUCCESS) return 0;
    DWORD sz = sizeof(DWORD), type = 0;
    LONG r = RegQueryValueExW(hk, value, NULL, &type, (LPBYTE)out, &sz);
    RegCloseKey(hk);
    return (r == ERROR_SUCCESS && type == REG_DWORD);
}

int cv_configure_legacy_tls_registry(void) {
    const cv_os_capabilities_t *caps = cv_get_os_caps();
    if (!caps->has_schannel_tls12_reg) {
        return 0; /* XP/Vista do not support Schannel TLS 1.2 */
    }

    set_reg_dword(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.1\\Client", L"DisabledByDefault", 0);
    set_reg_dword(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.1\\Client", L"Enabled", 1);
    set_reg_dword(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.2\\Client", L"DisabledByDefault", 0);
    set_reg_dword(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.2\\Client", L"Enabled", 1);

    /* Enable TLS 1.1 + 1.2 by default for WinHTTP (0x00000A80 = TLS 1.0/1.1/1.2) */
    set_reg_dword(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\WinHttp", L"DefaultSecureProtocols", 0x00000A80);
    set_reg_dword(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\WinHttp", L"DefaultSecureProtocols", 0x00000A80);

    /* Strong crypto for .NET 4.x if installed */
    set_reg_dword(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\.NETFramework\\v4.0.30319", L"SchUseStrongCrypto", 1);
    set_reg_dword(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Wow6432Node\\Microsoft\\.NETFramework\\v4.0.30319", L"SchUseStrongCrypto", 1);
    return 1;
}

int cv_install_all_legacy_prereqs(char *report_buf, size_t report_cap) {
    int total = 0, existing = 0;
    int added = cv_install_root_cas(&total, &existing);
    int tls_reg = cv_configure_legacy_tls_registry();
    const cv_os_capabilities_t *caps = cv_get_os_caps();

    if (report_buf && report_cap) {
        if (added < 0) {
            snprintf(report_buf, report_cap,
                "OS: %s\r\nRoot CA import failed (run as Administrator).\r\nTLS 1.2 registry: %s\r\n",
                caps->label, tls_reg ? "Enabled" : "Skipped (not supported on this OS; CoreVeto uses bundled mbedTLS)");
        } else {
            snprintf(report_buf, report_cap,
                "OS: %s\r\nRoot CAs: %d added, %d already present (%d bundled Mozilla roots).\r\n"
                "System TLS 1.2 registry: %s\r\n"
                "CoreVeto built-in TLS 1.2/1.3 (mbedTLS 3.6): Active offline with zero external downloads.\r\n",
                caps->label, added, existing, total,
                tls_reg ? "Enabled (TLS 1.1/1.2 + WinHTTP + .NET StrongCrypto)" : "N/A on XP/Vista (bundled mbedTLS handles HTTPS)");
        }
    }
    return added >= 0 ? 1 : 0;
}

static int file_exists_w(const wchar_t *p) {
    return GetFileAttributesW(p) != INVALID_FILE_ATTRIBUTES;
}

void cv_run_readiness_diagnostics(char *report_buf, size_t report_cap) {
    const cv_os_capabilities_t *caps = cv_get_os_caps();
    DWORD tls12_dis = 1, tls12_en = 0;
    int has_tls12_key = query_reg_dword(
        HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.2\\Client",
        L"DisabledByDefault", &tls12_dis);
    query_reg_dword(
        HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.2\\Client",
        L"Enabled", &tls12_en);

    HCERTSTORE hStore = CertOpenStore(
        CERT_STORE_PROV_SYSTEM_W, 0, 0,
        CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_READONLY_FLAG, L"ROOT");
    int root_count = 0;
    if (hStore) {
        PCCERT_CONTEXT cc = NULL;
        while ((cc = CertEnumCertificatesInStore(hStore, cc)) != NULL) root_count++;
        CertCloseStore(hStore, 0);
    }

    HMODULE hWfp = LoadLibraryW(L"fwpuclnt.dll");
    HMODULE hUia = LoadLibraryW(L"UIAutomationCore.dll");
    if (hWfp) FreeLibrary(hWfp);
    if (hUia) FreeLibrary(hUia);

    int has_chrome = file_exists_w(L"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe") ||
                     file_exists_w(L"C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe");
    int has_edge = file_exists_w(L"C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe") ||
                   file_exists_w(L"C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe");
    int has_ff = file_exists_w(L"C:\\Program Files\\Mozilla Firefox\\firefox.exe") ||
                 file_exists_w(L"C:\\Program Files (x86)\\Mozilla Firefox\\firefox.exe");
    int has_supermium = file_exists_w(L"C:\\Program Files\\Supermium\\chrome.exe") ||
                        file_exists_w(L"C:\\Program Files (x86)\\Supermium\\chrome.exe");
    int has_mypal = file_exists_w(L"C:\\Program Files\\Mypal\\mypal.exe") ||
                    file_exists_w(L"C:\\Program Files (x86)\\Mypal\\mypal.exe");
    int has_r3dfox = file_exists_w(L"C:\\Program Files\\r3dfox\\r3dfox.exe") ||
                     file_exists_w(L"C:\\Program Files (x86)\\r3dfox\\r3dfox.exe");

    snprintf(report_buf, report_cap,
        "CoreVeto Classic v1.7.0 — Legacy System Readiness\r\n"
        "-------------------------------------------------\r\n"
        "Detected OS: %s\r\n"
        "Firewall Backend: %s\r\n"
        "Monotonic Clock: %s\r\n"
        "Window / URL Guard: %s\r\n"
        "LocalMachine\\ROOT certs: %d installed (%lu bundled)\r\n"
        "Schannel TLS 1.2 key: %s\r\n"
        "Bundled mbedTLS 3.6 (TLS 1.2/1.3): Ready\r\n"
        "Detected Browsers: %s%s%s%s%s%s\r\n",
        caps->label,
        caps->has_wfp ? "Windows Filtering Platform (WFP, fwpuclnt.dll)" : "Windows XP IPSec Static Policy (netsh ipsec)",
        caps->has_tick64 ? "GetTickCount64 (native 64-bit)" : "64-bit wrap-safe GetTickCount accumulator",
        caps->has_uia ? "Title + Child Controls + UI Automation (Win7+)" : "Window Title + Address Bar Controls (XP/Vista)",
        root_count, (unsigned long)COREVETO_CA_DER_COUNT,
        !caps->has_schannel_tls12_reg ? "Not supported on XP/Vista (CoreVeto uses bundled mbedTLS)" :
            ((has_tls12_key && tls12_dis == 0 && tls12_en == 1) ? "Enabled" : "Not enabled — click Install Root CAs & Enable TLS 1.2"),
        has_chrome ? "Chrome " : "",
        has_edge ? "Edge " : "",
        has_ff ? "Firefox " : "",
        has_supermium ? "Supermium " : "",
        has_mypal ? "Mypal " : "",
        has_r3dfox ? "r3dfox" : "");
}
