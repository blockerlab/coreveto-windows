/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef COREVETO_DNS_SERVER_H
#define COREVETO_DNS_SERVER_H

#include "policy.h"
#include "blocklist.h"

int cv_dns_server_start(const cv_policy_t *policy, const cv_blocklist_t *bl);
void cv_dns_server_update_policy(const cv_policy_t *policy, const cv_blocklist_t *bl);
int cv_dns_server_flush_stats(cv_policy_t *dst);
void cv_dns_server_stop(void);
int cv_dns_server_is_running(void);

/* Binds active network adapter DNS settings to 127.0.0.1 and flushes DNS cache. */
void cv_dns_bind_interfaces_loopback(void);
void cv_dns_restore_interfaces_dhcp(void);

#endif /* COREVETO_DNS_SERVER_H */
