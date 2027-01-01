/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Pure C11 Tier 1 Context Brain for CoreVeto Classic (OS X 10.9+ / Windows XP SP3+).
 * Zero external dependencies, zero heap allocations.
 */
#ifndef COREVETO_CONTEXT_BRAIN_H
#define COREVETO_CONTEXT_BRAIN_H

#ifdef __cplusplus
extern "C" {
#endif

int cv_context_brain_should_allow(
    const char *app_or_owner,
    const char *window_title,
    const char *url_or_empty,
    const char *matched_keyword
);

int cv_context_brain_evaluate_proactive(
    const char *app_or_owner,
    const char *window_title,
    const char *url_or_empty
);

#ifdef __cplusplus
}
#endif

#endif /* COREVETO_CONTEXT_BRAIN_H */
