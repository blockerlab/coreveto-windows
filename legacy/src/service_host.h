/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef COREVETO_SERVICE_HOST_H
#define COREVETO_SERVICE_HOST_H

#include "policy.h"
#include "blocklist.h"
#include "keyword_match.h"

int cv_state_load(cv_policy_t *p);
int cv_state_save(const cv_policy_t *p);
void cv_load_all_rules(const cv_policy_t *p, cv_blocklist_t *bl, cv_keyword_matcher_t *kw);
int cv_sync_remote_lists(char *status_buf, size_t status_cap);
int cv_check_latest_release(char *status_buf, size_t status_cap);
int cv_download_and_launch_verified_update(char *status_buf, size_t status_cap);

int cv_service_install(int start_now);
int cv_service_ensure_running(void);
int cv_service_uninstall(void);
int cv_service_is_running(void);
int cv_can_uninstall(void);
void cv_sync_uninstall_registry(const cv_policy_t *p);
int cv_service_apply_hardening(const cv_policy_t *p);
int cv_service_run_scm(void);

#endif /* COREVETO_SERVICE_HOST_H */
