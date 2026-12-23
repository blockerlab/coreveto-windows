/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef COREVETO_LEGACY_PREREQS_H
#define COREVETO_LEGACY_PREREQS_H

#include <stddef.h>

/* Imports missing Mozilla Root CA certificates into LocalMachine\ROOT (offline, XP SP3+).
 * Returns number of newly added certificates, or -1 on store open error. */
int cv_install_root_cas(int *out_total_bundled, int *out_already_present);

/* Enables TLS 1.1 & TLS 1.2 in Windows Schannel / WinHTTP / .NET registry keys on Win 7/8/8.1.
 * Safe no-op on XP/Vista. Returns 1 on success. */
int cv_configure_legacy_tls_registry(void);

/* Runs both Root CA install and TLS 1.2 registry setup, logging a summary into report_buf. */
int cv_install_all_legacy_prereqs(char *report_buf, size_t report_cap);

/* Collects OS version, Root CA count, TLS 1.2 reg state, WFP/UIA availability, and browsers. */
void cv_run_readiness_diagnostics(char *report_buf, size_t report_cap);

#endif /* COREVETO_LEGACY_PREREQS_H */
