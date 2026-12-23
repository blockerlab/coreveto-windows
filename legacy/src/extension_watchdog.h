/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef COREVETO_EXTENSION_WATCHDOG_H
#define COREVETO_EXTENSION_WATCHDOG_H

#include "policy.h"

/* Enumerates Windows user profiles via HKLM\...\ProfileList (XP SP3+ safe) and checks
 * Chrome, Edge, Brave, Supermium, Thorium, Firefox, r3dfox, and Mypal for disabled
 * forced CoreVeto extension. Enforces a 60s launch grace before closing browser. */
int cv_extension_watchdog_sweep(cv_policy_t *policy);

#endif /* COREVETO_EXTENSION_WATCHDOG_H */
