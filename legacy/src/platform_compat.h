/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef COREVETO_PLATFORM_COMPAT_H
#define COREVETO_PLATFORM_COMPAT_H

#ifndef _WINSOCKAPI_
#include <winsock2.h>
#endif
#include <windows.h>
#include <stddef.h>
#include <stdint.h>

typedef struct cv_os_capabilities {
    DWORD major;
    DWORD minor;
    DWORD build;
    WORD sp_major;
    int is_64bit;
    int has_wfp;                /* Vista+ (6.0+) fwpuclnt.dll */
    int has_tick64;             /* Vista+ (6.0+) GetTickCount64 */
    int has_session_isolation;  /* Vista+ (6.0+) Session 0/1 split */
    int has_uia;                /* Win7+ (6.1+) UIAutomationCore.dll */
    int has_schannel_tls12_reg; /* Win7+ (6.1+) Schannel TLS 1.2 registry keys */
    int is_win10_or_newer;
    char label[96];
} cv_os_capabilities_t;

void cv_platform_init(void);
const cv_os_capabilities_t *cv_get_os_caps(void);

/* Wrap-safe monotonic milliseconds (uses GetTickCount64 on Vista+, 64-bit rollover on XP). */
uint64_t cv_monotonic_ms(void);

/* Current local timestamp YYYY-MM-DD HH:MM:SS. */
void cv_now_timestamp(char *out, size_t cap);

/* Resolves ...\CoreGuard using SHGetFolderPathW(CSIDL_COMMON_APPDATA). */
int cv_get_data_dir_w(wchar_t *out, size_t cap);
int cv_ensure_dir_w(const wchar_t *path);
int cv_get_state_path_w(wchar_t *out, size_t cap);
int cv_get_lists_dir_w(wchar_t *out, size_t cap);
int cv_get_hosts_path_w(wchar_t *out, size_t cap);
int cv_get_self_exe_path_w(wchar_t *out, size_t cap);

/* Applies SYSTEM (S-1-5-18) + BUILTIN\Administrators (S-1-5-32-544) protected ACL to file/dir. */
int cv_apply_admin_system_acl_w(const wchar_t *path, int lock_read_only_for_users);

/* Safe process full path lookup (QueryFullProcessImageNameW on Vista+, GetModuleFileNameExW on XP). */
int cv_get_process_path_w(DWORD pid, wchar_t *out, size_t cap);

/* Run hidden child command with timeout. Returns exit code or -1. */
int cv_run_hidden_cmd_w(const wchar_t *cmdline, DWORD timeout_ms);

/* UTF-8 <-> UTF-16 helpers. */
int cv_utf8_to_wide(const char *src, wchar_t *dst, int dst_cap);
int cv_wide_to_utf8(const wchar_t *src, char *dst, int dst_cap);

/* Random bytes via advapi32 CryptGenRandom (XP SP3+, zero bcrypt.dll). */
int cv_random_bytes(uint8_t *out, size_t len);

/* Read/write entire file helpers. */
char *cv_read_file_all_w(const wchar_t *path, size_t *out_len);
int cv_write_file_atomic_w(const wchar_t *path, const void *data, size_t len);

#endif /* COREVETO_PLATFORM_COMPAT_H */
