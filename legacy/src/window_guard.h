/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef COREVETO_WINDOW_GUARD_H
#define COREVETO_WINDOW_GUARD_H

#include "policy.h"
#include "keyword_match.h"

/* Inspects foreground window title & child edit/address-bar controls (XP SP3+)
 * and closes offending browser tabs/windows matching blocked keywords. */
int cv_window_guard_check(cv_policy_t *policy, const cv_keyword_matcher_t *kw);

#endif /* COREVETO_WINDOW_GUARD_H */
