/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef COREVETO_BROWSER_POLICY_H
#define COREVETO_BROWSER_POLICY_H

#include "policy.h"

/* Applies HKLM Chromium policies (Chrome, Edge, Brave, Supermium, Thorium)
 * and read-only distribution\policies.json for Firefox, r3dfox, and Mypal 68. */
int cv_browser_policies_apply(const cv_policy_t *policy);
int cv_browser_policies_remove(void);

#endif /* COREVETO_BROWSER_POLICY_H */
