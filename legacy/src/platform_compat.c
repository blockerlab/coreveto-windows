/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#include "platform_compat.h"
#include <wincrypt.h>
#include <shlobj.h>
#include <sddl.h>
#include <psapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef LONG (WINAPI *PFN_RtlGetVersion)(PRTL_OSVERSIONINFOW);
typedef ULONGLONG (WINAPI *PFN_GetTickCount64)(void);
typedef BOOL (WINAPI *PFN_QueryFullProcessImageNameW)(HANDLE, DWORD, LPWSTR, PDWORD);
typedef void (WINAPI *PFN_GetNativeSystemInfo)(LPSYSTEM_INFO);
typedef BOOL (WINAPI *PFN_IsWow64Process)(HANDLE, PBOOL);

static cv_os_capabilities_t g_caps;
static int g_inited = 0;
static CRITICAL_SECTION g_tick_cs;
static DWORD g_last_tick32 = 0;
static uint64_t g_tick_high = 0;
static PFN_GetTickCount64 g_pfn_tick64 = NULL;
static PFN_QueryFullProcessImageNameW g_pfn_qfp = NULL;
static HCRYPTPROV g_crypt_prov = 0;
static CRITICAL_SECTION g_crypt_cs;

/* Hardware entropy callback required by mbedTLS with MBEDTLS_ENTROPY_HARDWARE_ALT.
 * Uses CryptoAPI CryptGenRandom (advapi32.dll) — 100% XP SP3 compatible, zero bcrypt.dll! */
int mbedtls_hardware_poll(void *data, unsigned char *output, size_t len, size_t *olen) {
    (void)data;
    if (!output || !olen) return -1;
    *olen = 0;
    if (!g_inited) cv_platform_init();
    if (!cv_random_bytes(output, len)) return -1;
    *olen = len;
    return 0;
}

void cv_platform_init(void) {
    if (g_inited) return;
    InitializeCriticalSection(&g_tick_cs);
    InitializeCriticalSection(&g_crypt_cs);
    g_last_tick32 = GetTickCount();

    memset(&g_caps, 0, sizeof(g_caps));
    RTL_OSVERSIONINFOEXW ovi;
    memset(&ovi, 0, sizeof(ovi));
    ovi.dwOSVersionInfoSize = sizeof(ovi);

    HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
    PFN_RtlGetVersion pfnRtl = hNtdll ? (PFN_RtlGetVersion)(void *)GetProcAddress(hNtdll, "RtlGetVersion") : NULL;
    if (pfnRtl) {
        pfnRtl((PRTL_OSVERSIONINFOW)&ovi);
    } else {
        ovi.dwMajorVersion = 5;
        ovi.dwMinorVersion = 1;
    }

    HMODULE hKernel = GetModuleHandleW(L"kernel32.dll");
    if (hKernel) {
        g_pfn_tick64 = (PFN_GetTickCount64)(void *)GetProcAddress(hKernel, "GetTickCount64");
        g_pfn_qfp = (PFN_QueryFullProcessImageNameW)(void *)GetProcAddress(hKernel, "QueryFullProcessImageNameW");
        PFN_GetNativeSystemInfo pfnNsi = (PFN_GetNativeSystemInfo)(void *)GetProcAddress(hKernel, "GetNativeSystemInfo");
        if (pfnNsi) {
            SYSTEM_INFO si;
            memset(&si, 0, sizeof(si));
            pfnNsi(&si);
            g_caps.is_64bit = (si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_AMD64);
        }
    }

    g_caps.major = ovi.dwMajorVersion;
    g_caps.minor = ovi.dwMinorVersion;
    g_caps.build = ovi.dwBuildNumber;
    g_caps.sp_major = ovi.wServicePackMajor;
    g_caps.has_wfp = (g_caps.major >= 6);
    g_caps.has_tick64 = (g_pfn_tick64 != NULL);
    g_caps.has_session_isolation = (g_caps.major >= 6);
    g_caps.has_uia = (g_caps.major > 6 || (g_caps.major == 6 && g_caps.minor >= 1));
    g_caps.has_schannel_tls12_reg = g_caps.has_uia;
    g_caps.is_win10_or_newer = (g_caps.major >= 10);

    const char *name = "Windows (Legacy)";
    if (g_caps.major == 5 && g_caps.minor == 1) name = "Windows XP";
    else if (g_caps.major == 5 && g_caps.minor == 2) name = g_caps.is_64bit ? "Windows XP x64 / Server 2003" : "Windows Server 2003";
    else if (g_caps.major == 6 && g_caps.minor == 0) name = "Windows Vista";
    else if (g_caps.major == 6 && g_caps.minor == 1) name = "Windows 7";
    else if (g_caps.major == 6 && g_caps.minor == 2) name = "Windows 8";
    else if (g_caps.major == 6 && g_caps.minor == 3) name = "Windows 8.1";
    else if (g_caps.major >= 10 && g_caps.build >= 22000) name = "Windows 11";
    else if (g_caps.major >= 10) name = "Windows 10";

    if (g_caps.sp_major > 0) {
        snprintf(g_caps.label, sizeof(g_caps.label), "%s SP%u (%s, build %lu)",
                 name, (unsigned)g_caps.sp_major, g_caps.is_64bit ? "64-bit" : "32-bit", (unsigned long)g_caps.build);
    } else {
        snprintf(g_caps.label, sizeof(g_caps.label), "%s (%s, build %lu)",
                 name, g_caps.is_64bit ? "64-bit" : "32-bit", (unsigned long)g_caps.build);
    }

    if (!CryptAcquireContextW(&g_crypt_prov, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT | CRYPT_SILENT)) {
        CryptAcquireContextW(&g_crypt_prov, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT);
    }
    g_inited = 1;
}

const cv_os_capabilities_t *cv_get_os_caps(void) {
    if (!g_inited) cv_platform_init();
    return &g_caps;
}

uint64_t cv_monotonic_ms(void) {
    if (!g_inited) cv_platform_init();
    if (g_pfn_tick64) return (uint64_t)g_pfn_tick64();
    EnterCriticalSection(&g_tick_cs);
    DWORD now = GetTickCount();
    if (now < g_last_tick32) g_tick_high += (1ULL << 32);
    g_last_tick32 = now;
    uint64_t res = g_tick_high | (uint64_t)now;
    LeaveCriticalSection(&g_tick_cs);
    return res;
}

void cv_now_timestamp(char *out, size_t cap) {
    SYSTEMTIME st;
    GetLocalTime(&st);
    snprintf(out, cap, "%04u-%02u-%02u %02u:%02u:%02u",
             st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
}

int cv_random_bytes(uint8_t *out, size_t len) {
    int ok = 0;
    if (!g_inited) cv_platform_init();
    EnterCriticalSection(&g_crypt_cs);
    if (g_crypt_prov && CryptGenRandom(g_crypt_prov, (DWORD)len, out)) ok = 1;
    LeaveCriticalSection(&g_crypt_cs);
    return ok;
}

int cv_ensure_dir_w(const wchar_t *path) {
    if (CreateDirectoryW(path, NULL)) return 1;
    return GetLastError() == ERROR_ALREADY_EXISTS;
}

int cv_get_data_dir_w(wchar_t *out, size_t cap) {
    wchar_t base[MAX_PATH];
    if (FAILED(SHGetFolderPathW(NULL, CSIDL_COMMON_APPDATA, NULL, SHGFP_TYPE_CURRENT, base))) {
        return 0;
    }
    int n = _snwprintf(out, cap, L"%ls\\CoreGuard", base);
    if (n <= 0 || (size_t)n >= cap) return 0;
    cv_ensure_dir_w(out);
    return 1;
}

int cv_get_state_path_w(wchar_t *out, size_t cap) {
    wchar_t dir[MAX_PATH];
    if (!cv_get_data_dir_w(dir, MAX_PATH)) return 0;
    int n = _snwprintf(out, cap, L"%ls\\classic-state.ini", dir);
    return (n > 0 && (size_t)n < cap);
}

int cv_get_lists_dir_w(wchar_t *out, size_t cap) {
    wchar_t dir[MAX_PATH];
    if (!cv_get_data_dir_w(dir, MAX_PATH)) return 0;
    int n = _snwprintf(out, cap, L"%ls\\remote-lists", dir);
    if (n <= 0 || (size_t)n >= cap) return 0;
    cv_ensure_dir_w(out);
    return 1;
}

int cv_get_hosts_path_w(wchar_t *out, size_t cap) {
    wchar_t win_dir[MAX_PATH];
    BOOL is_wow64 = FALSE;
    HMODULE hKernel = GetModuleHandleW(L"kernel32.dll");
    PFN_IsWow64Process pfnWow = hKernel ? (PFN_IsWow64Process)(void *)GetProcAddress(hKernel, "IsWow64Process") : NULL;
    if (pfnWow) pfnWow(GetCurrentProcess(), &is_wow64);

    if (is_wow64 && GetWindowsDirectoryW(win_dir, MAX_PATH) > 0) {
        int n = _snwprintf(out, cap, L"%ls\\Sysnative\\drivers\\etc\\hosts", win_dir);
        if (n > 0 && (size_t)n < cap && GetFileAttributesW(out) != INVALID_FILE_ATTRIBUTES) return 1;
    }
    if (GetSystemDirectoryW(win_dir, MAX_PATH) == 0) return 0;
    int n = _snwprintf(out, cap, L"%ls\\drivers\\etc\\hosts", win_dir);
    return (n > 0 && (size_t)n < cap);
}

int cv_get_self_exe_path_w(wchar_t *out, size_t cap) {
    DWORD n = GetModuleFileNameW(NULL, out, (DWORD)cap);
    return (n > 0 && n < cap);
}

int cv_apply_admin_system_acl_w(const wchar_t *path, int lock_read_only_for_users) {
    /* Pure SID SDDL: SYSTEM (SY = S-1-5-18), BUILTIN\Administrators (BA = S-1-5-32-544), Users (BU = S-1-5-32-545) */
    const wchar_t *sddl = lock_read_only_for_users
        ? L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FR;;;BU)"
        : L"D:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;BU)";
    PSECURITY_DESCRIPTOR sd = NULL;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sd, NULL)) {
        return 0;
    }
    BOOL ok = SetFileSecurityW(path, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, sd);
    LocalFree(sd);
    return ok ? 1 : 0;
}

int cv_get_process_path_w(DWORD pid, wchar_t *out, size_t cap) {
    HANDLE h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!h && g_pfn_qfp) {
        h = OpenProcess(0x1000 /* PROCESS_QUERY_LIMITED_INFORMATION */, FALSE, pid);
    }
    if (!h) return 0;
    int ok = 0;
    if (g_pfn_qfp) {
        DWORD len = (DWORD)cap;
        if (g_pfn_qfp(h, 0, out, &len)) ok = 1;
    }
    if (!ok) {
        DWORD n = GetModuleFileNameExW(h, NULL, out, (DWORD)cap);
        if (n > 0 && n < cap) ok = 1;
    }
    CloseHandle(h);
    return ok;
}

int cv_run_hidden_cmd_w(const wchar_t *cmdline, DWORD timeout_ms) {
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    wchar_t buf[1024];
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    _snwprintf(buf, 1024, L"%ls", cmdline);
    buf[1023] = L'\0';
    if (!CreateProcessW(NULL, buf, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        return -1;
    }
    DWORD wait = WaitForSingleObject(pi.hProcess, timeout_ms);
    DWORD exit_code = 1;
    if (wait == WAIT_OBJECT_0) {
        GetExitCodeProcess(pi.hProcess, &exit_code);
    } else {
        TerminateProcess(pi.hProcess, 1);
        exit_code = (DWORD)-1;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return (int)exit_code;
}

int cv_utf8_to_wide(const char *src, wchar_t *dst, int dst_cap) {
    if (!src || !dst || dst_cap <= 0) return 0;
    int n = MultiByteToWideChar(CP_UTF8, 0, src, -1, dst, dst_cap);
    if (n <= 0) { dst[0] = L'\0'; return 0; }
    return n;
}

int cv_wide_to_utf8(const wchar_t *src, char *dst, int dst_cap) {
    if (!src || !dst || dst_cap <= 0) return 0;
    int n = WideCharToMultiByte(CP_UTF8, 0, src, -1, dst, dst_cap, NULL, NULL);
    if (n <= 0) { dst[0] = '\0'; return 0; }
    return n;
}

char *cv_read_file_all_w(const wchar_t *path, size_t *out_len) {
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return NULL;
    DWORD sz = GetFileSize(h, NULL);
    if (sz == INVALID_FILE_SIZE || sz > 32 * 1024 * 1024) { CloseHandle(h); return NULL; }
    char *buf = (char *)malloc((size_t)sz + 1);
    if (!buf) { CloseHandle(h); return NULL; }
    DWORD rd = 0;
    BOOL ok = (sz == 0) ? TRUE : ReadFile(h, buf, sz, &rd, NULL);
    CloseHandle(h);
    if (!ok) { free(buf); return NULL; }
    buf[rd] = '\0';
    if (out_len) *out_len = (size_t)rd;
    return buf;
}

int cv_write_file_atomic_w(const wchar_t *path, const void *data, size_t len) {
    wchar_t tmp[MAX_PATH + 16];
    _snwprintf(tmp, MAX_PATH + 16, L"%ls.tmp", path);
    HANDLE h = CreateFileW(tmp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    DWORD wr = 0;
    BOOL ok = (len == 0) ? TRUE : WriteFile(h, data, (DWORD)len, &wr, NULL);
    FlushFileBuffers(h);
    CloseHandle(h);
    if (!ok || wr != (DWORD)len) {
        DeleteFileW(tmp);
        return 0;
    }
    SetFileAttributesW(path, FILE_ATTRIBUTE_NORMAL);
    if (!MoveFileExW(tmp, path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DeleteFileW(tmp);
        return 0;
    }
    return 1;
}
