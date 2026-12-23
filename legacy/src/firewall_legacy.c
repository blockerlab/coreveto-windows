/* Copyright (c) 2026 Blocker Lab and CoreVeto Contributors.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Dual-backend firewall lock:
 *   - Windows Vista/7/8/8.1: Dynamically loaded fwpuclnt.dll (WFP persistent filters).
 *   - Windows XP SP3: Built-in IPSec Static Policy ("CoreVetoDNSLock") via netsh.exe.
 */
#include "firewall_legacy.h"
#include "classic_common.h"
#include "platform_compat.h"
#include <winsock2.h>
#include <stdio.h>
#include <string.h>

/* Minimal ABI-exact WFP definitions (only used when fwpuclnt.dll is loaded on Vista+). */
static const GUID CV_PROVIDER_GUID = { 0x6f9e3c1a, 0x42b8, 0x4d1e, { 0x93, 0x05, 0x11, 0xaa, 0x77, 0xce, 0x01, 0x01 } };
static const GUID CV_SUBLAYER_GUID = { 0x6f9e3c1a, 0x42b8, 0x4d1e, { 0x93, 0x05, 0x11, 0xaa, 0x77, 0xce, 0x01, 0x02 } };
static const GUID CV_LAYER_CONNECT_V4 = { 0xc38d57d1, 0x05a7, 0x4c33, { 0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82 } };
static const GUID CV_COND_REMOTE_PORT = { 0xc35a604d, 0xd22b, 0x4e1a, { 0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b } };
static const GUID CV_COND_PROTOCOL = { 0x3971ef2b, 0x623e, 0x4f9a, { 0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0xb9, 0xa7 } };
static const GUID CV_COND_REMOTE_ADDR = { 0xb235ae9a, 0x1d64, 0x49b8, { 0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45 } };
static const GUID CV_COND_APP_ID = { 0xd78e1e87, 0x8644, 0x4ea5, { 0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71 } };

typedef struct { wchar_t *name; wchar_t *description; } CV_FWP_DISPLAY_DATA0;
typedef struct { UINT32 size; UINT8 *data; } CV_FWP_BYTE_BLOB;
typedef struct { UINT32 type; union { UINT8 uint8; UINT16 uint16; UINT32 uint32; CV_FWP_BYTE_BLOB *byteBlob; } u; } CV_FWP_VALUE0;
typedef struct { UINT32 type; union { UINT8 uint8; UINT16 uint16; UINT32 uint32; CV_FWP_BYTE_BLOB *byteBlob; } u; } CV_FWP_CONDITION_VALUE0;
typedef struct { GUID fieldKey; UINT32 matchType; CV_FWP_CONDITION_VALUE0 conditionValue; } CV_FWPM_FILTER_CONDITION0;
typedef struct { UINT32 type; union { GUID filterType; UINT64 raw; } u; } CV_FWPM_ACTION0;
typedef struct {
    GUID filterKey;
    CV_FWP_DISPLAY_DATA0 displayData;
    UINT32 flags;
    GUID *providerKey;
    CV_FWP_BYTE_BLOB providerData;
    GUID layerKey;
    GUID subLayerKey;
    CV_FWP_VALUE0 weight;
    UINT32 numFilterConditions;
    CV_FWPM_FILTER_CONDITION0 *filterCondition;
    CV_FWPM_ACTION0 action;
    UINT64 rawContext;
    GUID *reserved;
    UINT64 filterId;
    CV_FWP_VALUE0 effectiveWeight;
} CV_FWPM_FILTER0;

typedef struct {
    GUID providerKey;
    CV_FWP_DISPLAY_DATA0 displayData;
    UINT32 flags;
    CV_FWP_BYTE_BLOB providerData;
    wchar_t *serviceName;
} CV_FWPM_PROVIDER0;

typedef struct {
    GUID subLayerKey;
    CV_FWP_DISPLAY_DATA0 displayData;
    UINT32 flags;
    GUID *providerKey;
    CV_FWP_BYTE_BLOB providerData;
    UINT16 weight;
} CV_FWPM_SUBLAYER0;

#define CV_FWP_UINT8  1
#define CV_FWP_UINT16 2
#define CV_FWP_UINT32 3
#define CV_FWP_BYTE_BLOB_TYPE 9
#define CV_FWP_MATCH_EQUAL 0
#define CV_FWP_ACTION_BLOCK 0x00001001
#define CV_FWP_ACTION_PERMIT 0x00001002
#define CV_FWPM_FILTER_FLAG_PERSISTENT 0x00000001
#define CV_FWPM_PROVIDER_FLAG_PERSISTENT 0x00000001
#define CV_FWPM_SUBLAYER_FLAG_PERSISTENT 0x00000001

typedef DWORD (WINAPI *PFN_FwpmEngineOpen0)(const wchar_t*, UINT32, void*, void*, HANDLE*);
typedef DWORD (WINAPI *PFN_FwpmEngineClose0)(HANDLE);
typedef DWORD (WINAPI *PFN_FwpmProviderAdd0)(HANDLE, const CV_FWPM_PROVIDER0*, void*);
typedef DWORD (WINAPI *PFN_FwpmProviderDeleteByKey0)(HANDLE, const GUID*);
typedef DWORD (WINAPI *PFN_FwpmSubLayerAdd0)(HANDLE, const CV_FWPM_SUBLAYER0*, void*);
typedef DWORD (WINAPI *PFN_FwpmSubLayerDeleteByKey0)(HANDLE, const GUID*);
typedef DWORD (WINAPI *PFN_FwpmFilterAdd0)(HANDLE, const CV_FWPM_FILTER0*, void*, UINT64*);
typedef DWORD (WINAPI *PFN_FwpmFilterCreateEnumHandle0)(HANDLE, void*, HANDLE*);
typedef DWORD (WINAPI *PFN_FwpmFilterEnum0)(HANDLE, HANDLE, UINT32, CV_FWPM_FILTER0***, UINT32*);
typedef DWORD (WINAPI *PFN_FwpmFilterDestroyEnumHandle0)(HANDLE, HANDLE);
typedef DWORD (WINAPI *PFN_FwpmFilterDeleteById0)(HANDLE, UINT64);
typedef DWORD (WINAPI *PFN_FwpmGetAppIdFromFileName0)(const wchar_t*, CV_FWP_BYTE_BLOB**);
typedef void  (WINAPI *PFN_FwpmFreeMemory0)(void**);

const char *cv_firewall_backend_name(void) {
    return cv_get_os_caps()->has_wfp ? "Windows Filtering Platform (WFP)" : "Windows XP IPSec Policy";
}

static UINT32 parse_ipv4_host(const char *ip) {
    unsigned long net = inet_addr(ip);
    if (net == INADDR_NONE) return 0;
    return ntohl(net);
}

static void add_wfp_block_port(HANDLE eng, PFN_FwpmFilterAdd0 pAdd, UINT8 proto, UINT16 port, const wchar_t *name, UINT8 weight) {
    CV_FWPM_FILTER_CONDITION0 conds[2];
    memset(conds, 0, sizeof(conds));
    conds[0].fieldKey = CV_COND_PROTOCOL;
    conds[0].matchType = CV_FWP_MATCH_EQUAL;
    conds[0].conditionValue.type = CV_FWP_UINT8;
    conds[0].conditionValue.u.uint8 = proto;

    conds[1].fieldKey = CV_COND_REMOTE_PORT;
    conds[1].matchType = CV_FWP_MATCH_EQUAL;
    conds[1].conditionValue.type = CV_FWP_UINT16;
    conds[1].conditionValue.u.uint16 = port;

    CV_FWPM_FILTER0 f;
    memset(&f, 0, sizeof(f));
    f.displayData.name = (wchar_t *)name;
    f.flags = CV_FWPM_FILTER_FLAG_PERSISTENT;
    f.providerKey = (GUID *)&CV_PROVIDER_GUID;
    f.layerKey = CV_LAYER_CONNECT_V4;
    f.subLayerKey = CV_SUBLAYER_GUID;
    f.weight.type = CV_FWP_UINT8;
    f.weight.u.uint8 = weight;
    f.numFilterConditions = 2;
    f.filterCondition = conds;
    f.action.type = CV_FWP_ACTION_BLOCK;
    pAdd(eng, &f, NULL, NULL);
}

static void add_wfp_permit_self_or_loopback(HANDLE eng, PFN_FwpmFilterAdd0 pAdd, CV_FWP_BYTE_BLOB *self_app) {
    CV_FWPM_FILTER_CONDITION0 cond;
    CV_FWPM_FILTER0 f;

    memset(&cond, 0, sizeof(cond));
    cond.fieldKey = CV_COND_REMOTE_ADDR;
    cond.matchType = CV_FWP_MATCH_EQUAL;
    cond.conditionValue.type = CV_FWP_UINT32;
    cond.conditionValue.u.uint32 = 0x7F000001u; /* 127.0.0.1 */

    memset(&f, 0, sizeof(f));
    f.displayData.name = L"CoreVeto Classic Permit Loopback DNS";
    f.flags = CV_FWPM_FILTER_FLAG_PERSISTENT;
    f.providerKey = (GUID *)&CV_PROVIDER_GUID;
    f.layerKey = CV_LAYER_CONNECT_V4;
    f.subLayerKey = CV_SUBLAYER_GUID;
    f.weight.type = CV_FWP_UINT8;
    f.weight.u.uint8 = 15;
    f.numFilterConditions = 1;
    f.filterCondition = &cond;
    f.action.type = CV_FWP_ACTION_PERMIT;
    pAdd(eng, &f, NULL, NULL);

    if (self_app) {
        memset(&cond, 0, sizeof(cond));
        cond.fieldKey = CV_COND_APP_ID;
        cond.matchType = CV_FWP_MATCH_EQUAL;
        cond.conditionValue.type = CV_FWP_BYTE_BLOB_TYPE;
        cond.conditionValue.u.byteBlob = self_app;
        memset(&f, 0, sizeof(f));
        f.displayData.name = L"CoreVeto Classic Permit Self DoH";
        f.flags = CV_FWPM_FILTER_FLAG_PERSISTENT;
        f.providerKey = (GUID *)&CV_PROVIDER_GUID;
        f.layerKey = CV_LAYER_CONNECT_V4;
        f.subLayerKey = CV_SUBLAYER_GUID;
        f.weight.type = CV_FWP_UINT8;
        f.weight.u.uint8 = 15;
        f.numFilterConditions = 1;
        f.filterCondition = &cond;
        f.action.type = CV_FWP_ACTION_PERMIT;
        pAdd(eng, &f, NULL, NULL);
    }
}

static void add_wfp_block_ip(HANDLE eng, PFN_FwpmFilterAdd0 pAdd, UINT32 ipv4_host) {
    if (!ipv4_host) return;
    CV_FWPM_FILTER_CONDITION0 cond;
    memset(&cond, 0, sizeof(cond));
    cond.fieldKey = CV_COND_REMOTE_ADDR;
    cond.matchType = CV_FWP_MATCH_EQUAL;
    cond.conditionValue.type = CV_FWP_UINT32;
    cond.conditionValue.u.uint32 = ipv4_host;

    CV_FWPM_FILTER0 f;
    memset(&f, 0, sizeof(f));
    f.displayData.name = L"CoreVeto Classic Block DoH Bypass IP";
    f.flags = CV_FWPM_FILTER_FLAG_PERSISTENT;
    f.providerKey = (GUID *)&CV_PROVIDER_GUID;
    f.layerKey = CV_LAYER_CONNECT_V4;
    f.subLayerKey = CV_SUBLAYER_GUID;
    f.weight.type = CV_FWP_UINT8;
    f.weight.u.uint8 = 10;
    f.numFilterConditions = 1;
    f.filterCondition = &cond;
    f.action.type = CV_FWP_ACTION_BLOCK;
    pAdd(eng, &f, NULL, NULL);
}

static int wfp_remove_all(void) {
    HMODULE h = LoadLibraryW(L"fwpuclnt.dll");
    if (!h) return 0;
    PFN_FwpmEngineOpen0 pOpen = (PFN_FwpmEngineOpen0)(void *)GetProcAddress(h, "FwpmEngineOpen0");
    PFN_FwpmEngineClose0 pClose = (PFN_FwpmEngineClose0)(void *)GetProcAddress(h, "FwpmEngineClose0");
    PFN_FwpmFilterCreateEnumHandle0 pEnumCreate = (PFN_FwpmFilterCreateEnumHandle0)(void *)GetProcAddress(h, "FwpmFilterCreateEnumHandle0");
    PFN_FwpmFilterEnum0 pEnum = (PFN_FwpmFilterEnum0)(void *)GetProcAddress(h, "FwpmFilterEnum0");
    PFN_FwpmFilterDestroyEnumHandle0 pEnumDestroy = (PFN_FwpmFilterDestroyEnumHandle0)(void *)GetProcAddress(h, "FwpmFilterDestroyEnumHandle0");
    PFN_FwpmFilterDeleteById0 pDel = (PFN_FwpmFilterDeleteById0)(void *)GetProcAddress(h, "FwpmFilterDeleteById0");
    PFN_FwpmSubLayerDeleteByKey0 pDelSub = (PFN_FwpmSubLayerDeleteByKey0)(void *)GetProcAddress(h, "FwpmSubLayerDeleteByKey0");
    PFN_FwpmProviderDeleteByKey0 pDelProv = (PFN_FwpmProviderDeleteByKey0)(void *)GetProcAddress(h, "FwpmProviderDeleteByKey0");
    PFN_FwpmFreeMemory0 pFree = (PFN_FwpmFreeMemory0)(void *)GetProcAddress(h, "FwpmFreeMemory0");

    HANDLE eng = NULL;
    if (pOpen && pOpen(NULL, 10 /* RPC_C_AUTHN_WINNT */, NULL, NULL, &eng) == 0) {
        HANDLE eh = NULL;
        if (pEnumCreate && pEnum && pDel && pEnumDestroy && pFree && pEnumCreate(eng, NULL, &eh) == 0) {
            CV_FWPM_FILTER0 **arr = NULL;
            UINT32 count = 0;
            if (pEnum(eng, eh, 256, &arr, &count) == 0 && arr) {
                for (UINT32 i = 0; i < count; i++) {
                    if (arr[i] && memcmp(&arr[i]->subLayerKey, &CV_SUBLAYER_GUID, sizeof(GUID)) == 0) {
                        pDel(eng, arr[i]->filterId);
                    }
                }
                pFree((void **)&arr);
            }
            pEnumDestroy(eng, eh);
        }
        if (pDelSub) pDelSub(eng, &CV_SUBLAYER_GUID);
        if (pDelProv) pDelProv(eng, &CV_PROVIDER_GUID);
        if (pClose) pClose(eng);
    }
    FreeLibrary(h);
    return 1;
}

static int wfp_apply(const cv_policy_t *policy) {
    HMODULE h = LoadLibraryW(L"fwpuclnt.dll");
    if (!h) return 0;
    PFN_FwpmEngineOpen0 pOpen = (PFN_FwpmEngineOpen0)(void *)GetProcAddress(h, "FwpmEngineOpen0");
    PFN_FwpmEngineClose0 pClose = (PFN_FwpmEngineClose0)(void *)GetProcAddress(h, "FwpmEngineClose0");
    PFN_FwpmProviderAdd0 pAddProv = (PFN_FwpmProviderAdd0)(void *)GetProcAddress(h, "FwpmProviderAdd0");
    PFN_FwpmSubLayerAdd0 pAddSub = (PFN_FwpmSubLayerAdd0)(void *)GetProcAddress(h, "FwpmSubLayerAdd0");
    PFN_FwpmFilterAdd0 pAddFilter = (PFN_FwpmFilterAdd0)(void *)GetProcAddress(h, "FwpmFilterAdd0");
    PFN_FwpmGetAppIdFromFileName0 pAppId = (PFN_FwpmGetAppIdFromFileName0)(void *)GetProcAddress(h, "FwpmGetAppIdFromFileName0");
    PFN_FwpmFreeMemory0 pFree = (PFN_FwpmFreeMemory0)(void *)GetProcAddress(h, "FwpmFreeMemory0");

    if (!pOpen || !pClose || !pAddProv || !pAddSub || !pAddFilter) {
        FreeLibrary(h);
        return 0;
    }

    wfp_remove_all();
    HANDLE eng = NULL;
    if (pOpen(NULL, 10, NULL, NULL, &eng) != 0) {
        FreeLibrary(h);
        return 0;
    }

    CV_FWPM_PROVIDER0 prov;
    memset(&prov, 0, sizeof(prov));
    prov.providerKey = CV_PROVIDER_GUID;
    prov.displayData.name = L"CoreVeto Classic";
    prov.flags = CV_FWPM_PROVIDER_FLAG_PERSISTENT;
    pAddProv(eng, &prov, NULL);

    CV_FWPM_SUBLAYER0 sub;
    memset(&sub, 0, sizeof(sub));
    sub.subLayerKey = CV_SUBLAYER_GUID;
    sub.displayData.name = L"CoreVeto Classic DNS Lock";
    sub.flags = CV_FWPM_SUBLAYER_FLAG_PERSISTENT;
    sub.providerKey = (GUID *)&CV_PROVIDER_GUID;
    sub.weight = 0x8000;
    pAddSub(eng, &sub, NULL);

    wchar_t self_exe[MAX_PATH];
    CV_FWP_BYTE_BLOB *self_blob = NULL;
    if (pAppId && cv_get_self_exe_path_w(self_exe, MAX_PATH)) {
        pAppId(self_exe, &self_blob);
    }
    add_wfp_permit_self_or_loopback(eng, pAddFilter, self_blob);
    add_wfp_block_port(eng, pAddFilter, IPPROTO_UDP, 53,  L"CoreVeto Block Outbound UDP 53", 10);
    add_wfp_block_port(eng, pAddFilter, IPPROTO_TCP, 53,  L"CoreVeto Block Outbound TCP 53", 10);
    add_wfp_block_port(eng, pAddFilter, IPPROTO_TCP, 853, L"CoreVeto Block Outbound DoT 853", 10);
    add_wfp_block_port(eng, pAddFilter, IPPROTO_UDP, 443, L"CoreVeto Block Outbound QUIC 443", 10);

    for (size_t i = 0; i < COREVETO_CORE_DOH_BYPASS_IP_COUNT; i++) {
        add_wfp_block_ip(eng, pAddFilter, parse_ipv4_host(COREVETO_CORE_DOH_BYPASS_IPS[i]));
    }

    /* Per-app offline sandboxing on Windows Vista / 7 / 8 / 8.1 via FwpmGetAppIdFromFileName0 */
    if (pAppId && policy && policy->offline_sandbox_apps[0]) {
        char copy[1024];
        snprintf(copy, sizeof(copy), "%s", policy->offline_sandbox_apps);
        char *tok = strtok(copy, ",;\r\n");
        while (tok) {
            while (*tok == ' ' || *tok == '\t') tok++;
            size_t tl = strlen(tok);
            while (tl > 0 && (tok[tl - 1] == ' ' || tok[tl - 1] == '\t')) tok[--tl] = '\0';
            if (tok[0]) {
                wchar_t wpath[MAX_PATH];
                cv_utf8_to_wide(tok, wpath, MAX_PATH);
                CV_FWP_BYTE_BLOB *app_blob = NULL;
                if (pAppId(wpath, &app_blob) == 0 && app_blob) {
                    CV_FWPM_FILTER_CONDITION0 cond;
                    memset(&cond, 0, sizeof(cond));
                    cond.fieldKey = CV_COND_APP_ID;
                    cond.matchType = CV_FWP_MATCH_EQUAL;
                    cond.conditionValue.type = CV_FWP_BYTE_BLOB_TYPE;
                    cond.conditionValue.u.byteBlob = app_blob;

                    CV_FWPM_FILTER0 f;
                    memset(&f, 0, sizeof(f));
                    f.displayData.name = L"CoreVeto Classic Offline App Sandbox";
                    f.flags = CV_FWPM_FILTER_FLAG_PERSISTENT;
                    f.providerKey = (GUID *)&CV_PROVIDER_GUID;
                    f.layerKey = CV_LAYER_CONNECT_V4;
                    f.subLayerKey = CV_SUBLAYER_GUID;
                    f.weight.type = CV_FWP_UINT8;
                    f.weight.u.uint8 = 12;
                    f.numFilterConditions = 1;
                    f.filterCondition = &cond;
                    f.action.type = CV_FWP_ACTION_BLOCK;
                    pAddFilter(eng, &f, NULL, NULL);
                    if (pFree) pFree((void **)&app_blob);
                }
            }
            tok = strtok(NULL, ",;\r\n");
        }
    }

    if (self_blob && pFree) pFree((void **)&self_blob);
    pClose(eng);
    FreeLibrary(h);
    return 1;
}

static int xp_ipsec_apply(void) {
    /* Windows XP SP3 native IPSec static policy blocking outbound 53, 853 & DoH bypass IPs */
    cv_run_hidden_cmd_w(L"netsh ipsec static delete policy name=CoreVetoDNSLock", 8000);
    cv_run_hidden_cmd_w(L"netsh ipsec static add policy name=CoreVetoDNSLock description=\"CoreVeto Classic DNS lock\"", 8000);
    cv_run_hidden_cmd_w(L"netsh ipsec static add filteraction name=CoreVetoBlock action=block", 8000);
    cv_run_hidden_cmd_w(L"netsh ipsec static add filteraction name=CoreVetoPermit action=permit", 8000);
    cv_run_hidden_cmd_w(L"netsh ipsec static add filterlist name=CoreVetoPermitList", 8000);
    cv_run_hidden_cmd_w(L"netsh ipsec static add filterlist name=CoreVetoBlockList", 8000);
    cv_run_hidden_cmd_w(L"netsh ipsec static add filter filterlist=CoreVetoPermitList srcaddr=me dstaddr=127.0.0.1 protocol=any mirrored=yes", 8000);
    cv_run_hidden_cmd_w(L"netsh ipsec static add filter filterlist=CoreVetoBlockList srcaddr=me dstaddr=any protocol=UDP dstport=53 mirrored=no", 8000);
    cv_run_hidden_cmd_w(L"netsh ipsec static add filter filterlist=CoreVetoBlockList srcaddr=me dstaddr=any protocol=TCP dstport=53 mirrored=no", 8000);
    cv_run_hidden_cmd_w(L"netsh ipsec static add filter filterlist=CoreVetoBlockList srcaddr=me dstaddr=any protocol=TCP dstport=853 mirrored=no", 8000);
    cv_run_hidden_cmd_w(L"netsh ipsec static add filter filterlist=CoreVetoBlockList srcaddr=me dstaddr=any protocol=UDP dstport=443 mirrored=no", 8000);
    for (size_t i = 0; i < COREVETO_CORE_DOH_BYPASS_IP_COUNT; i++) {
        wchar_t cmd[256], wip[64];
        cv_utf8_to_wide(COREVETO_CORE_DOH_BYPASS_IPS[i], wip, 64);
        _snwprintf(cmd, 256, L"netsh ipsec static add filter filterlist=CoreVetoBlockList srcaddr=me dstaddr=%ls protocol=TCP dstport=443 mirrored=no", wip);
        cv_run_hidden_cmd_w(cmd, 8000);
    }
    cv_run_hidden_cmd_w(L"netsh ipsec static add rule name=AllowLoopback policy=CoreVetoDNSLock filterlist=CoreVetoPermitList filteraction=CoreVetoPermit", 8000);
    cv_run_hidden_cmd_w(L"netsh ipsec static add rule name=BlockPlainDNS policy=CoreVetoDNSLock filterlist=CoreVetoBlockList filteraction=CoreVetoBlock", 8000);
    cv_run_hidden_cmd_w(L"netsh ipsec static set policy name=CoreVetoDNSLock assign=y", 8000);
    return 1;
}

static int xp_ipsec_remove(void) {
    cv_run_hidden_cmd_w(L"netsh ipsec static set policy name=CoreVetoDNSLock assign=n", 8000);
    cv_run_hidden_cmd_w(L"netsh ipsec static delete policy name=CoreVetoDNSLock", 8000);
    return 1;
}

int cv_firewall_apply(const cv_policy_t *policy) {
    if (!policy || !policy->firewall_lock_enabled) return cv_firewall_remove();
    return cv_get_os_caps()->has_wfp ? wfp_apply(policy) : xp_ipsec_apply();
}

int cv_firewall_remove(void) {
    return cv_get_os_caps()->has_wfp ? wfp_remove_all() : xp_ipsec_remove();
}
