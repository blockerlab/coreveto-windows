/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef COREVETO_FROZEN_SCREEN_H
#define COREVETO_FROZEN_SCREEN_H

#include "policy.h"
#include <windows.h>

/* Evaluates policy frozen screen demand (manual freeze or active scheduled lock block set).
 * Displays or updates an XP-safe topmost borderless overlay with WH_KEYBOARD_LL guard
 * and optional Override Passcode unlock. */
void cv_frozen_screen_tick(HINSTANCE hInst, cv_policy_t *policy);
void cv_frozen_screen_destroy(void);
int cv_frozen_screen_is_active(void);

#endif /* COREVETO_FROZEN_SCREEN_H */
