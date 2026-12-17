// AIProxy kill-switch filters: persistent WFP filters, independent of Windows Firewall rule
// categories, so they keep working while a third-party firewall (Kaspersky "Сетевой экран")
// owns the FIREWALL category. Modelled on Codex's PackageGuard.cpp.
//
//   AIProxyUserGuard.exe install [user]          - user part: block ONE local user except loopback (admin)
//   AIProxyUserGuard.exe check   [user]          - verify user part (exit 0 = OK)
//   AIProxyUserGuard.exe remove  [user]          - delete user part
//   AIProxyUserGuard.exe cowork-install <exe>    - Cowork part: block ONE executable (cowork-svc.exe,
//                                                  LocalSystem) except loopback; replaces an older path
//   AIProxyUserGuard.exe cowork-check   <exe>    - verify Cowork part is installed for exactly this path
//   AIProxyUserGuard.exe cowork-remove           - delete Cowork part
//
// Why Cowork needs its own part: the Cowork VM has no HCN NIC. Its network is a gVisor user-mode
// stack inside cowork-svc.exe (hvsock port 1024), so all VM traffic leaves the host as sockets of
// cowork-svc.exe running as SYSTEM - the per-user filters never see it. cowork-svc hands the VM the
// IE proxy of the user who started Claude and rewrites a loopback proxy to its host-NAT IP, so with
// "127.0.0.1:2080" set for that user the VM reaches Throne through host loopback, which stays allowed.
//
// Each part has its own provider and sublayer. Per layer (ALE_AUTH_CONNECT_V4/V6, RECV_ACCEPT_V4/V6):
//   weight 15  PERMIT  <match> AND FWP_CONDITION_FLAG_IS_LOOPBACK
//   weight  1  BLOCK   <match>
// <match> = ALE_USER_ID with SD "O:SYG:SYD:(A;;CC;;;SID)"  |  ALE_APP_ID == FwpmGetAppIdFromFileName0(exe)
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <fwpmu.h>
#include <sddl.h>
#include <cstdio>
#include <cstring>
#include <cwchar>
#pragma comment(lib, "fwpuclnt.lib")
#pragma comment(lib, "advapi32.lib")

struct Scope {
    GUID provider;          // filter/sublayer keys are derived from it (last byte = index)
    const wchar_t* title;
    UINT16 weight;
};
// User part: keys, names and weight must stay exactly as installed on 2026-12-10.
static const Scope kUser = {{0x5b0c6d2e, 0x7a41, 0x4f3e, {0x9c, 0x1d, 0xaa, 0x1e, 0x0b, 0x1a, 0x00, 0x00}},
                            L"AIProxy user killswitch", 0xfffb};
static const Scope kCowork = {{0x5b0c6d2e, 0x7a41, 0x4f3e, {0x9c, 0x1d, 0xaa, 0x1e, 0x0b, 0x1a, 0x01, 0x00}},
                              L"AIProxy cowork killswitch", 0xfffa};
enum class Mode { Install, Check, Remove };

static GUID Key(const Scope& s, unsigned index) { GUID g = s.provider; g.Data4[7] = static_cast<BYTE>(index); return g; }

template<typename T> struct WfpObject {
    T* p = nullptr;
    ~WfpObject() { if (p) FwpmFreeMemory0(reinterpret_cast<void**>(&p)); }
};

static DWORD Provider(HANDLE engine, const Scope& s, Mode mode) {
    WfpObject<FWPM_PROVIDER0> cur;
    DWORD rc = FwpmProviderGetByKey0(engine, &s.provider, &cur.p);
    if (rc == FWP_E_PROVIDER_NOT_FOUND && mode == Mode::Install) {
        FWPM_PROVIDER0 row = {};
        row.providerKey = s.provider;
        row.displayData.name = const_cast<PWSTR>(s.title);
        row.flags = FWPM_PROVIDER_FLAG_PERSISTENT;
        return FwpmProviderAdd0(engine, &row, nullptr);
    }
    if (rc) return rc;
    auto& p = *cur.p;
    if (p.displayData.name && !wcscmp(p.displayData.name, s.title) && p.flags == FWPM_PROVIDER_FLAG_PERSISTENT) return ERROR_SUCCESS;
    wprintf(L"Provider differs: flags=0x%08lx\n", p.flags);
    return ERROR_INVALID_OWNER;
}

static DWORD Sublayer(HANDLE engine, const Scope& s, Mode mode) {
    GUID key = Key(s, 1);
    WfpObject<FWPM_SUBLAYER0> cur;
    DWORD rc = FwpmSubLayerGetByKey0(engine, &key, &cur.p);
    if (rc == FWP_E_SUBLAYER_NOT_FOUND && mode == Mode::Install) {
        FWPM_SUBLAYER0 row = {};
        row.subLayerKey = key;
        row.providerKey = const_cast<GUID*>(&s.provider);
        row.displayData.name = const_cast<PWSTR>(s.title);
        row.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
        row.weight = s.weight;
        return FwpmSubLayerAdd0(engine, &row, nullptr);
    }
    if (rc) return rc;
    auto& l = *cur.p;
    if (l.providerKey && *l.providerKey == s.provider && l.flags == FWPM_SUBLAYER_FLAG_PERSISTENT) {
        if (l.weight != s.weight) wprintf(L"Note: sublayer weight 0x%04x (requested 0x%04x)\n", l.weight, s.weight);
        return ERROR_SUCCESS;
    }
    wprintf(L"Sublayer differs: flags=0x%04x weight=0x%04x\n", l.flags, l.weight);
    return ERROR_INVALID_OWNER;
}

static bool SameSd(const FWP_BYTE_BLOB* a, const FWP_BYTE_BLOB* b) {
    if (!a || !b || !a->data || !b->data) return false;
    const SECURITY_INFORMATION si = OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    LPWSTR sa = nullptr, sb = nullptr;
    bool same = ConvertSecurityDescriptorToStringSecurityDescriptorW(a->data, SDDL_REVISION_1, si, &sa, nullptr) &&
                ConvertSecurityDescriptorToStringSecurityDescriptorW(b->data, SDDL_REVISION_1, si, &sb, nullptr) &&
                !wcscmp(sa, sb);
    if (sa) LocalFree(sa);
    if (sb) LocalFree(sb);
    return same;
}

static bool SameBlob(const FWP_BYTE_BLOB* a, const FWP_BYTE_BLOB* b) {
    return a && b && a->size == b->size && a->data && b->data && !memcmp(a->data, b->data, a->size);
}

static bool SameCondition(const FWPM_FILTER_CONDITION0& a, const FWPM_FILTER_CONDITION0& b) {
    const auto& v = a.conditionValue;
    const auto& w = b.conditionValue;
    if (a.fieldKey != b.fieldKey || a.matchType != b.matchType || v.type != w.type) return false;
    switch (v.type) {
        case FWP_UINT32: return v.uint32 == w.uint32;
        case FWP_SECURITY_DESCRIPTOR_TYPE: return SameSd(v.sd, w.sd);
        case FWP_BYTE_BLOB_TYPE: return SameBlob(v.byteBlob, w.byteBlob);
        default: return false;
    }
}

// Install: add if missing, replace if different (e.g. Cowork path changed after a Claude update).
// Check:   must exist and match.  Remove: delete if it exists and belongs to this scope.
static DWORD Filter(HANDLE engine, const Scope& s, FWPM_FILTER0& want, Mode mode) {
    WfpObject<FWPM_FILTER0> cur;
    DWORD rc = FwpmFilterGetByKey0(engine, &want.filterKey, &cur.p);
    if (rc == FWP_E_FILTER_NOT_FOUND) {
        if (mode == Mode::Install) return FwpmFilterAdd0(engine, &want, nullptr, nullptr);
        if (mode == Mode::Remove) return ERROR_SUCCESS;
    }
    if (rc) return rc;
    auto& f = *cur.p;
    bool ours = f.providerKey && *f.providerKey == s.provider;
    if (mode == Mode::Remove) {
        if (!ours) { wprintf(L"Filter %u belongs to another provider\n", static_cast<unsigned>(want.filterKey.Data4[7])); return ERROR_INVALID_OWNER; }
        return FwpmFilterDeleteByKey0(engine, &f.filterKey);
    }
    bool ok = ours && f.subLayerKey == want.subLayerKey && f.layerKey == want.layerKey &&
              f.action.type == want.action.type &&
              (f.flags & FWPM_FILTER_FLAG_PERSISTENT) && !(f.flags & FWPM_FILTER_FLAG_DISABLED) &&
              f.numFilterConditions == want.numFilterConditions;
    for (UINT32 i = 0; ok && i < want.numFilterConditions; ++i) {
        bool found = false;
        for (UINT32 j = 0; j < f.numFilterConditions && !found; ++j)
            found = SameCondition(f.filterCondition[j], want.filterCondition[i]);
        ok = found;
    }
    if (ok) return ERROR_SUCCESS;
    if (mode == Mode::Install && ours) {
        wprintf(L"Filter %u differs - replacing\n", static_cast<unsigned>(want.filterKey.Data4[7]));
        if ((rc = FwpmFilterDeleteByKey0(engine, &f.filterKey)) != 0) return rc;
        return FwpmFilterAdd0(engine, &want, nullptr, nullptr);
    }
    wprintf(L"Filter %u differs from expected\n", static_cast<unsigned>(want.filterKey.Data4[7]));
    return ERROR_INVALID_DATA;
}

// match: the condition that selects the traffic (user SD or app id); loopback permit + block per layer.
static DWORD Apply(HANDLE engine, const Scope& s, const FWPM_FILTER_CONDITION0& match, Mode mode) {
    DWORD rc = Provider(engine, s, mode);
    if (rc == FWP_E_PROVIDER_NOT_FOUND && mode == Mode::Remove) return ERROR_SUCCESS;
    if (rc) return rc;
    rc = Sublayer(engine, s, mode);
    if (rc == FWP_E_SUBLAYER_NOT_FOUND && mode == Mode::Remove) return FwpmProviderDeleteByKey0(engine, &s.provider);
    if (rc) return rc;
    const GUID* const layers[] = {&FWPM_LAYER_ALE_AUTH_CONNECT_V4, &FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                                  &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6};
    unsigned index = 2;
    for (const GUID* layer : layers) {
        FWPM_FILTER_CONDITION0 c[2] = {};
        c[0] = match;
        c[1].fieldKey = FWPM_CONDITION_FLAGS;
        c[1].matchType = FWP_MATCH_FLAGS_ALL_SET;
        c[1].conditionValue.type = FWP_UINT32;
        c[1].conditionValue.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;

        FWPM_FILTER0 f = {};
        f.displayData.name = const_cast<PWSTR>(s.title);
        f.layerKey = *layer;
        f.subLayerKey = Key(s, 1);
        f.providerKey = const_cast<GUID*>(&s.provider);
        f.flags = FWPM_FILTER_FLAG_PERSISTENT;
        f.filterCondition = c;

        // 1) loopback: permit (soft) - Throne on 127.0.0.1 must stay reachable
        f.filterKey = Key(s, index++);
        f.action.type = FWP_ACTION_PERMIT;
        f.weight.type = FWP_UINT8;
        f.weight.uint8 = 15;
        f.numFilterConditions = 2;
        if ((rc = Filter(engine, s, f, mode)) != 0) return rc;

        // 2) everything else: block
        f.filterKey = Key(s, index++);
        f.action.type = FWP_ACTION_BLOCK;
        f.weight.uint8 = 1;
        f.numFilterConditions = 1;
        if ((rc = Filter(engine, s, f, mode)) != 0) return rc;
    }
    if (mode == Mode::Remove) {
        GUID key = Key(s, 1);
        rc = FwpmSubLayerDeleteByKey0(engine, &key);
        if (!rc) rc = FwpmProviderDeleteByKey0(engine, &s.provider);
    }
    return rc;
}

static DWORD Run(const Scope& s, const FWPM_FILTER_CONDITION0& match, Mode mode) {
    const wchar_t* step = L"FwpmEngineOpen0";
    HANDLE engine = nullptr;
    DWORD rc = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, nullptr, &engine);
    if (!rc) {
        step = L"FwpmTransactionBegin0";
        rc = FwpmTransactionBegin0(engine, mode == Mode::Check ? FWPM_TXN_READ_ONLY : 0);
        if (!rc) {
            step = L"Apply";
            rc = Apply(engine, s, match, mode);
            if (rc) FwpmTransactionAbort0(engine);
            else { step = L"FwpmTransactionCommit0"; rc = FwpmTransactionCommit0(engine); }
        }
        DWORD closed = FwpmEngineClose0(engine);
        if (!rc) rc = closed;
    }
    if (rc) wprintf(L"failed at: %ls\n", step);
    return rc;
}

static int Usage() {
    wprintf(L"usage: AIProxyUserGuard.exe install|check|remove [user]\n"
            L"       AIProxyUserGuard.exe cowork-install|cowork-check <full path to cowork-svc.exe>\n"
            L"       AIProxyUserGuard.exe cowork-remove\n");
    return ERROR_INVALID_PARAMETER;
}

static int UserPart(Mode mode, const wchar_t* verb, const wchar_t* user) {
    // Resolve the LOCAL account only ("COMPUTER\name"; LookupAccountName does not accept ".\name"),
    // refuse groups/well-known/domain accounts.
    wchar_t computer[MAX_COMPUTERNAME_LENGTH + 1];
    DWORD computerLen = ARRAYSIZE(computer);
    if (!GetComputerNameW(computer, &computerLen)) return static_cast<int>(GetLastError());
    wchar_t qualified[300];
    swprintf_s(qualified, L"%ls\\%ls", computer, user);
    BYTE sidBuf[SECURITY_MAX_SID_SIZE];
    DWORD sidSize = sizeof(sidBuf);
    wchar_t domain[256];
    DWORD domainSize = ARRAYSIZE(domain);
    SID_NAME_USE use;
    if (!LookupAccountNameW(nullptr, qualified, sidBuf, &sidSize, domain, &domainSize, &use)) {
        DWORD e = GetLastError(); wprintf(L"LookupAccountName(%ls) failed: %lu\n", qualified, e); return static_cast<int>(e);
    }
    if (use != SidTypeUser || _wcsicmp(domain, computer) != 0) {
        wprintf(L"%ls is not a local user account (domain=%ls, type=%d)\n", qualified, domain, static_cast<int>(use));
        return ERROR_INVALID_PARAMETER;
    }
    LPWSTR sidText = nullptr;
    if (!ConvertSidToStringSidW(sidBuf, &sidText)) return static_cast<int>(GetLastError());

    // Same DACL as the Windows Firewall LocalUser rule (CC = FWP_ACTRL_MATCH_FILTER), plus owner/group.
    wchar_t sddl[300];
    swprintf_s(sddl, L"O:SYG:SYD:(A;;CC;;;%ls)", sidText);
    PSECURITY_DESCRIPTOR psd = nullptr;
    ULONG sdSize = 0;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &psd, &sdSize)) {
        DWORD e = GetLastError(); LocalFree(sidText); return static_cast<int>(e);
    }
    FWP_BYTE_BLOB blob = {sdSize, static_cast<UINT8*>(psd)};
    FWPM_FILTER_CONDITION0 match = {};
    match.fieldKey = FWPM_CONDITION_ALE_USER_ID;
    match.matchType = FWP_MATCH_EQUAL;
    match.conditionValue.type = FWP_SECURITY_DESCRIPTOR_TYPE;
    match.conditionValue.sd = &blob;

    DWORD rc = Run(kUser, match, mode);
    wprintf(L"%ls (%ls) %ls: 0x%08lx\n", user, sidText, verb, rc);
    LocalFree(psd);
    LocalFree(sidText);
    return static_cast<int>(rc);
}

static int CoworkPart(Mode mode, const wchar_t* verb, const wchar_t* exe) {
    FWP_BYTE_BLOB* appId = nullptr;
    FWPM_FILTER_CONDITION0 match = {};
    if (mode != Mode::Remove) {
        DWORD attrs = GetFileAttributesW(exe);
        if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_DIRECTORY)) {
            DWORD e = GetLastError(); wprintf(L"cowork %ls: file not found: %ls (%lu)\n", verb, exe, e);
            return static_cast<int>(e ? e : ERROR_FILE_NOT_FOUND);
        }
        DWORD e = FwpmGetAppIdFromFileName0(exe, &appId);
        if (e) { wprintf(L"FwpmGetAppIdFromFileName0(%ls) failed: 0x%08lx\n", exe, e); return static_cast<int>(e); }
        match.fieldKey = FWPM_CONDITION_ALE_APP_ID;
        match.matchType = FWP_MATCH_EQUAL;
        match.conditionValue.type = FWP_BYTE_BLOB_TYPE;
        match.conditionValue.byteBlob = appId;
    }
    DWORD rc = Run(kCowork, match, mode);
    wprintf(L"cowork %ls (%ls): 0x%08lx\n", verb, exe ? exe : L"-", rc);
    if (appId) FwpmFreeMemory0(reinterpret_cast<void**>(&appId));
    return static_cast<int>(rc);
}

int wmain(int argc, wchar_t** argv) {
    if (argc < 2 || argc > 3) return Usage();

    // Elevation: without an elevated (full) admin token BFE denies reads and writes with plain 5.
    TOKEN_ELEVATION elevation = {};
    HANDLE token = nullptr;
    DWORD got = 0;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &got);
        CloseHandle(token);
    }
    wprintf(L"elevated: %ls\n", elevation.TokenIsElevated ? L"yes" : L"NO");

    const wchar_t* verb = argv[1];
    if (!wcscmp(verb, L"install")) return UserPart(Mode::Install, verb, argc == 3 ? argv[2] : L"aiproxy");
    if (!wcscmp(verb, L"check"))   return UserPart(Mode::Check,   verb, argc == 3 ? argv[2] : L"aiproxy");
    if (!wcscmp(verb, L"remove"))  return UserPart(Mode::Remove,  verb, argc == 3 ? argv[2] : L"aiproxy");
    if (!wcscmp(verb, L"cowork-install") && argc == 3) return CoworkPart(Mode::Install, verb, argv[2]);
    if (!wcscmp(verb, L"cowork-check")   && argc == 3) return CoworkPart(Mode::Check,   verb, argv[2]);
    if (!wcscmp(verb, L"cowork-remove")  && argc == 2) return CoworkPart(Mode::Remove,  verb, nullptr);
    return Usage();
}
