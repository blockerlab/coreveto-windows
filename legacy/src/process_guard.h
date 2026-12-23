/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef COREVETO_PROCESS_GUARD_H
#define COREVETO_PROCESS_GUARD_H

#include "policy.h"

/* Scans running processes via CreateToolhelp32Snapshot and closes blocked VPNs /
 * unmanaged browsers while strictly protecting Windows OS and CoreVeto processes.
 * Returns number of terminated processes. */
int cv_process_guard_sweep(cv_policy_t *policy);

#endif /* COREVETO_PROCESS_GUARD_H */
