/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef COREVETO_FIREWALL_LEGACY_H
#define COREVETO_FIREWALL_LEGACY_H

#include "policy.h"

/* Automatically chooses WFP (Vista/7/8/8.1, dynamically loaded fwpuclnt.dll)
 * or IPSec Static Policy (Windows XP SP3 via netsh ipsec static). */
int cv_firewall_apply(const cv_policy_t *policy);
int cv_firewall_remove(void);
const char *cv_firewall_backend_name(void);

#endif /* COREVETO_FIREWALL_LEGACY_H */
