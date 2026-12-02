// JusurHook.c - Jusur's own redirector DLL, part of the Jusur product.
//
// Purpose: force every TCP connection of an injected process (the WhatsApp
// root process and its whole child tree, including msedgewebview2.exe) through
// the built-in Jusur engine (SOCKS5 on 127.0.0.1) with remote DNS resolution,
// so no traffic and no DNS query can leave via a direct route.
//
// Model:
//   * Deployed next to hook.cfg in %ProgramData%\Jusur\hook\ by Jusur.exe.
//   * Injected by Jusur.exe (its guard sweep) or born-injected via the
//     CreateProcess hooks below (children are created suspended, injected,
//     then resumed), so the whole process tree is covered by construction.
//   * DNS: external hostnames are NEVER resolved locally. getaddrinfo is
//     answered with a fake IPv4 from 198.18.0.0/15 (RFC 2544 benchmarking
//     range, unused on real networks); connect() maps the fake address back
//     to the hostname and issues a SOCKS5 CONNECT with ATYP=DOMAIN, so the
//     name is resolved by the engine on the Wi-Fi side.
//   * Failure behaviour: any proxy/handshake failure fails the connection
//     CLOSED (WSAECONNREFUSED). There is deliberately NO code path that falls
//     back to a direct connection for a non-loopback target.
//   * UDP is refused (WSAENETUNREACH): the engine has no UDP ASSOCIATE and
//     voice/video calls are a separate owner decision.
//   * IPv6 is refused (WSAEAFNOSUPPORT): product stance, see docs/ARCHITECTURE.md.
//
// Dependencies: ws2_32, kernel32, crypt32 only (plus the toolchain C runtime).
// No credential is ever logged; the plaintext password exists only inside one
// handshake call and is SecureZeroMemory'd immediately after use.

#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <wincrypt.h>
#include <dpapi.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>

#ifdef _MSC_VER
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "crypt32.lib")
#endif

#define HOOK_VERSION "JusurHook 1.0.9"

__declspec(dllexport) const char* JusurHookVersion(void) { return HOOK_VERSION; }

// ---------------------------------------------------------------------------
// Small string helpers (avoid CRT formatting in hot paths; wsprintf is in
// user32 which we deliberately do not depend on).
// ---------------------------------------------------------------------------
static int JLen(const char* s) { int n = 0; if (s) while (s[n]) n++; return n; }
static int JLenW(const WCHAR* s) { int n = 0; if (s) while (s[n]) n++; return n; }
static char JLow(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c; }
static int JEqI(const char* a, const char* b) {
    if (!a || !b) return 0;
    while (*a && *b) { if (JLow(*a) != JLow(*b)) return 0; a++; b++; }
    return *a == *b;
}
static void JCopy(char* dst, const char* src, int cap) {
    int i = 0; if (cap <= 0) return;
    if (src) while (src[i] && i < cap - 1) { dst[i] = src[i]; i++; }
    dst[i] = 0;
}
static void JAppend(char* dst, const char* src, int cap) {
    int n = JLen(dst); int i = 0;
    if (cap <= 0) return;
    if (src) while (src[i] && n + i < cap - 1) { dst[n + i] = src[i]; i++; }
    dst[n + i] = 0;
}
static void U32ToStr(unsigned long v, char* out) { // out >= 11 chars
    char tmp[12]; int i = 0, j = 0;
    if (v == 0) { out[0] = '0'; out[1] = 0; return; }
    while (v && i < 11) { tmp[i++] = (char)('0' + (v % 10)); v /= 10; }
    while (i) out[j++] = tmp[--i];
    out[j] = 0;
}
// Parses "a.b.c.d" into s_addr byte order (first octet at lowest address).
// Returns 0 on success.
static int ParseIPv4(const char* s, unsigned long* outNetOrder) {
    unsigned long parts[4]; int p = 0; unsigned long cur = 0; int digits = 0;
    if (!s) return -1;
    while (1) {
        char c = *s;
        if (c >= '0' && c <= '9') { cur = cur * 10 + (unsigned long)(c - '0'); digits++; if (cur > 255) return -1; s++; continue; }
        if (c == '.' || c == 0) {
            if (!digits || p > 3) return -1;
            parts[p++] = cur; cur = 0; digits = 0;
            if (c == 0) break;
            s++; continue;
        }
        return -1;
    }
    if (p != 4) return -1;
    *outNetOrder = parts[0] | (parts[1] << 8) | (parts[2] << 16) | (parts[3] << 24);
    return 0;
}
static int IsIPv4Literal(const char* s) { unsigned long v; return ParseIPv4(s, &v) == 0; }

// ---------------------------------------------------------------------------
// Global state
// ---------------------------------------------------------------------------
static HMODULE g_hModule = NULL;
static HANDLE  g_marker = NULL;
static DWORD   g_tls = TLS_OUT_OF_INDEXES;
static volatile LONG g_ready = 0;
static volatile LONG g_logLines = 0;

static WCHAR g_dllPathW[MAX_PATH];
static char  g_dirA[MAX_PATH];      // directory of this DLL, ANSI
static char  g_logPathA[MAX_PATH];  // <dir>\logs\hook-<pid>.log (1.0.7+: the
                                    // logs subfolder carries the AppContainer
                                    // write grant; the DLL folder does not)
static char  g_logPathLegacyA[MAX_PATH]; // <dir>\hook-<pid>.log (fallback)
static DWORD g_markerErr = 0;       // GetLastError of the marker CreateEventW
static DWORD g_cfgErr = 0;          // GetLastError of the hook.cfg read
static DWORD g_cryptoErr = 0;       // GetLastError of CryptUnprotectData

static char g_proxyHost[64];
static unsigned short g_proxyPort = 1080;
static unsigned long  g_proxyAddrNet = 0; // parsed proxy host, s_addr order
static char g_proxyUser[128];
static unsigned char* g_blob = NULL;      // DPAPI blob (ciphertext) bytes
static DWORD g_blobLen = 0;

// ---------------------------------------------------------------------------
// Logging (best effort, capped, never contains credentials)
// ---------------------------------------------------------------------------
static void HookLog(const char* msg) {
    HANDLE h; DWORD wrote = 0; char line[512]; char num[12];
    if (InterlockedIncrement(&g_logLines) > 300) return;
    JCopy(line, "pid=", sizeof(line)); U32ToStr(GetCurrentProcessId(), num);
    JAppend(line, num, sizeof(line)); JAppend(line, " ", sizeof(line));
    JAppend(line, msg, sizeof(line)); JAppend(line, "\r\n", sizeof(line));
    h = CreateFileA(g_logPathA, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                    NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        // The logs subfolder may not exist / not be writable for this
        // token (older deployment): fall back to next-to-the-DLL.
        h = CreateFileA(g_logPathLegacyA, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                        NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h == INVALID_HANDLE_VALUE) return;
    }
    WriteFile(h, line, (DWORD)JLen(line), &wrote, NULL);
    CloseHandle(h);
}

// Appends ": gle=<n>" to a message buffer (load-failure forensics).
static void AppendGle(char* dst, DWORD gle, int cap) {
    char num[12];
    JAppend(dst, " gle=", cap);
    U32ToStr(gle, num);
    JAppend(dst, num, cap);
}

// Reentrancy guard (per-thread): hook bodies run fail-open while set.
static int InHook(void) {
    if (g_tls == TLS_OUT_OF_INDEXES) return 0;
    return TlsGetValue(g_tls) != NULL;
}
static void SetInHook(int on) {
    if (g_tls != TLS_OUT_OF_INDEXES) TlsSetValue(g_tls, on ? (LPVOID)(uintptr_t)1 : NULL);
}

// ---------------------------------------------------------------------------
// Config: hook.cfg next to the DLL.
//   proxyHost=127.0.0.1
//   proxyPort=1080
//   proxyUser=<name>
//   proxyPasswordProtected=<base64 DPAPI-LocalMachine blob>
// ---------------------------------------------------------------------------
static int LoadConfig(void) {
    char path[MAX_PATH]; char buf[16384]; DWORD got = 0; HANDLE h;
    char* line; char* cur;
    JCopy(path, g_dirA, sizeof(path)); JAppend(path, "\\hook.cfg", sizeof(path));
    h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                    OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) { g_cfgErr = GetLastError(); return -1; }
    if (!ReadFile(h, buf, sizeof(buf) - 1, &got, NULL)) { g_cfgErr = GetLastError(); CloseHandle(h); return -1; }
    CloseHandle(h);
    buf[got] = 0;
    g_proxyHost[0] = 0; g_proxyUser[0] = 0;
    cur = buf;
    while (*cur) {
        char* eol; char* eq; char key[64]; char* val; int vlen;
        line = cur;
        eol = line; while (*eol && *eol != '\n') eol++;
        cur = (*eol) ? eol + 1 : eol;
        while (eol > line && (eol[-1] == '\r' || eol[-1] == ' ' || eol[-1] == '\t')) eol--;
        *eol = 0;
        eq = line; while (*eq && *eq != '=') eq++;
        if (*eq != '=') continue;
        *eq = 0;
        JCopy(key, line, sizeof(key));
        val = eq + 1; while (*val == ' ' || *val == '\t') val++;
        vlen = JLen(val);
        if (JEqI(key, "proxyHost")) JCopy(g_proxyHost, val, sizeof(g_proxyHost));
        else if (JEqI(key, "proxyPort")) { int p = atoi(val); if (p > 0 && p < 65536) g_proxyPort = (unsigned short)p; }
        else if (JEqI(key, "proxyUser")) JCopy(g_proxyUser, val, sizeof(g_proxyUser));
        else if (JEqI(key, "proxyPasswordProtected")) {
            DWORD need = 0;
            if (CryptStringToBinaryA(val, vlen, CRYPT_STRING_BASE64, NULL, &need, NULL, NULL) && need > 0) {
                g_blob = (unsigned char*)HeapAlloc(GetProcessHeap(), 0, need);
                if (g_blob) {
                    g_blobLen = need;
                    if (!CryptStringToBinaryA(val, vlen, CRYPT_STRING_BASE64, g_blob, &g_blobLen, NULL, NULL)) {
                        HeapFree(GetProcessHeap(), 0, g_blob); g_blob = NULL; g_blobLen = 0;
                    }
                }
            }
        }
    }
    if (!g_proxyHost[0]) JCopy(g_proxyHost, "127.0.0.1", sizeof(g_proxyHost));
    if (ParseIPv4(g_proxyHost, &g_proxyAddrNet) != 0) return -1;
    return 0;
}

// Decrypts the proxy password for ONE handshake. Caller zeroes `out`.
static int GetPassword(char* out, int cap) {
    DATA_BLOB in, plain;
    int n;
    if (!g_blob || !g_blobLen) { if (cap > 0) out[0] = 0; return 0; }
    in.pbData = g_blob; in.cbData = g_blobLen;
    plain.pbData = NULL; plain.cbData = 0;
    if (!CryptUnprotectData(&in, NULL, NULL, NULL, NULL, CRYPTPROTECT_LOCAL_MACHINE, &plain)) { g_cryptoErr = GetLastError(); return -1; }
    n = (int)plain.cbData; if (n > cap - 1) n = cap - 1; if (n < 0) n = 0;
    if (n > 0) memcpy(out, plain.pbData, n);
    out[n] = 0;
    if (plain.pbData) { SecureZeroMemory(plain.pbData, plain.cbData); LocalFree(plain.pbData); }
    return n;
}

// ---------------------------------------------------------------------------
// Fake-IP DNS map: hostname <-> fake IPv4 in 198.18.0.0/15.
// ---------------------------------------------------------------------------
#define MAX_HOSTS 512
typedef struct HostEnt { char host[256]; unsigned long fakeNet; } HostEnt;
static HostEnt g_hosts[MAX_HOSTS];
static int g_hostCount = 0;
static CRITICAL_SECTION g_mapCs;

static void NormalizeHost(const char* in, char* out, int cap) {
    int i = 0;
    if (in) while (in[i] && i < cap - 1) { out[i] = JLow(in[i]); i++; }
    out[i] = 0;
    if (i > 1 && out[i - 1] == '.') out[i - 1] = 0; // strip one trailing dot
}

// Returns the fake address (s_addr order) for a hostname, allocating if new.
static unsigned long MapHostToFake(const char* host) {
    char key[256]; int i; unsigned long fake;
    NormalizeHost(host, key, sizeof(key));
    EnterCriticalSection(&g_mapCs);
    for (i = 0; i < g_hostCount; i++) {
        if (JEqI(g_hosts[i].host, key)) { fake = g_hosts[i].fakeNet; LeaveCriticalSection(&g_mapCs); return fake; }
    }
    // host-order base 198.18.0.1; index cycles inside 198.18.0.0/15.
    {
        unsigned long hostOrder = 0xC6120001UL + (unsigned long)(g_hostCount % 0x1FFFE);
        fake = htonl(hostOrder);
    }
    if (g_hostCount < MAX_HOSTS) {
        JCopy(g_hosts[g_hostCount].host, key, sizeof(g_hosts[0].host));
        g_hosts[g_hostCount].fakeNet = fake;
        g_hostCount++;
    } else {
        // Table full: recycle the oldest slot (documented limit).
        JCopy(g_hosts[0].host, key, sizeof(g_hosts[0].host));
        g_hosts[0].fakeNet = fake;
    }
    LeaveCriticalSection(&g_mapCs);
    return fake;
}

// Returns 1 and copies the hostname if `fakeNet` is one of ours.
static int MapFakeToHost(unsigned long fakeNet, char* out, int cap) {
    int i, found = 0;
    EnterCriticalSection(&g_mapCs);
    for (i = 0; i < g_hostCount; i++) {
        if (g_hosts[i].fakeNet == fakeNet) { JCopy(out, g_hosts[i].host, cap); found = 1; break; }
    }
    LeaveCriticalSection(&g_mapCs);
    return found;
}

// ---------------------------------------------------------------------------
// addrinfo pool: our getaddrinfo answers are heap blocks tracked in a list so
// the hooked freeaddrinfo can recognise (and simply retain) them.
// ---------------------------------------------------------------------------
static void* g_poolHead = NULL; // each block starts with a void* next pointer
static CRITICAL_SECTION g_poolCs;

static void* PoolAlloc(DWORD size) {
    void* block = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, size + sizeof(void*));
    if (!block) return NULL;
    EnterCriticalSection(&g_poolCs);
    *(void**)block = g_poolHead; g_poolHead = block;
    LeaveCriticalSection(&g_poolCs);
    return (char*)block + sizeof(void*);
}
static int PoolOwns(void* p) {
    void* want = (char*)p - sizeof(void*);
    void* cur; int found = 0;
    EnterCriticalSection(&g_poolCs);
    cur = g_poolHead;
    while (cur) { if (cur == want) { found = 1; break; } cur = *(void**)cur; }
    LeaveCriticalSection(&g_poolCs);
    return found;
}

// ---------------------------------------------------------------------------
// Inline hook engine: steals whole instructions (ModRM-aware length decoder
// with RIP-relative / relative-branch fixups), writes an absolute jump on
// x64 (14 bytes) or a relative jump on x86 (5 bytes).
// ---------------------------------------------------------------------------
typedef struct HookDef {
    const char* name;
    void* target;
    void* detour;
    void* trampoline;
    int stolen;
    int installed;
} HookDef;

// Decodes ONE instruction at p. Returns its length, or 0 when unknown.
// *ripOff (when non-NULL) receives the offset of a RIP-relative disp32 within
// the instruction, or -1. *relKind receives 1 for a rel32 branch (offset at
// len-4), 2 for a rel8 branch (offset at len-1), 0 otherwise.
static int DecodeLen(const unsigned char* p, int* ripOff, int* relKind) {
    int i = 0; int opsize16 = 0; int rexW = 0; unsigned char op;
    if (ripOff) *ripOff = -1;
    if (relKind) *relKind = 0;
    // legacy prefixes
    while (1) {
        unsigned char c = p[i];
        if (c == 0x66) { opsize16 = 1; i++; continue; }
        if (c == 0x67 || c == 0xF0 || c == 0xF2 || c == 0xF3 ||
            c == 0x2E || c == 0x36 || c == 0x3E || c == 0x26 || c == 0x64 || c == 0x65) { i++; continue; }
        break;
    }
#if defined(_M_X64) || defined(__x86_64__)
    if (p[i] >= 0x40 && p[i] <= 0x4F) { rexW = (p[i] & 0x08) != 0; i++; }
#else
    if (p[i] >= 0x40 && p[i] <= 0x4F) return i + 1; // inc/dec reg on x86
#endif
    op = p[i++];
    // single-byte, no ModRM
    if (op >= 0x50 && op <= 0x5F) return i;
    if (op == 0x90 || op == 0xCC || op == 0xC3 || op == 0xC9) return i;
    if (op == 0x6A) return i + 1;                       // push imm8
    if (op == 0x68) return i + (opsize16 ? 2 : 4);      // push imm
    if (op == 0xEB) { if (relKind) *relKind = 2; return i + 1; }
    if (op == 0xE8 || op == 0xE9) { if (relKind) *relKind = 1; return i + 4; }
    if (op >= 0x70 && op <= 0x7F) { if (relKind) *relKind = 2; return i + 1; } // jcc rel8
    if (op >= 0xB8 && op <= 0xBF) return i + (rexW ? 8 : (opsize16 ? 2 : 4));
    if (op == 0xA8) return i + 1;
    if (op == 0xA9) return i + (opsize16 ? 2 : 4);
    if (op == 0x0F) {
        unsigned char op2 = p[i++];
        if (op2 == 0x05 || op2 == 0x0B) return i;       // syscall / ud2
        if (op2 >= 0x80 && op2 <= 0x8F) { if (relKind) *relKind = 1; return i + 4; } // jcc rel32
        if (op2 == 0x1F) { op = 0x1F; goto modrm; }     // nop /modrm
        return 0;
    }
    // ModRM opcodes
    switch (op) {
        case 0x88: case 0x89: case 0x8A: case 0x8B: case 0x85: case 0x84:
        case 0x83: case 0x81: case 0x80: case 0x8D: case 0x33: case 0x31:
        case 0x3B: case 0x39: case 0x2B: case 0x03: case 0x01: case 0x29:
        case 0xFF: case 0xFE: case 0xF6: case 0xF7: case 0xC1: case 0xC0:
        case 0x69: case 0x6B: case 0x8F: case 0xC6: case 0xC7: case 0x63:
        case 0xD1: case 0xD3: case 0x23: case 0x21: case 0x0B:
            goto modrm;
        default:
            return 0;
    }
modrm:
    {
        unsigned char m = p[i]; int mod = m >> 6; int reg = (m >> 3) & 7; int rm = m & 7;
        int disp = 0; int imm = 0; int ripRel = 0;
        i++; // consume ModRM
        if (mod != 3) {
            if (rm == 4) { // SIB
                unsigned char sib = p[i]; int base = sib & 7; i++;
                if (mod == 0 && base == 5) disp = 4;
                else if (mod == 1) disp = 1;
                else if (mod == 2) disp = 4;
            } else if (mod == 0 && rm == 5) {
#if defined(_M_X64) || defined(__x86_64__)
                disp = 4; ripRel = 1;
#else
                disp = 4; // absolute disp32 on x86
#endif
            } else if (mod == 1) disp = 1;
            else if (mod == 2) disp = 4;
        }
        if (ripRel && ripOff) *ripOff = i; // disp32 starts here
        i += disp;
        switch (op) {
            case 0x83: case 0xC0: case 0xC1: case 0x6B: case 0xC6: imm = 1; break;
            case 0x81: case 0x69: case 0xC7: imm = opsize16 ? 2 : 4; break;
            case 0xF6: imm = (reg == 0 || reg == 1) ? 1 : 0; break;
            case 0xF7: imm = (reg == 0 || reg == 1) ? (opsize16 ? 2 : 4) : 0; break;
            default: imm = 0; break;
        }
        return i + imm;
    }
}

static int InstallHook(HookDef* hd) {
    unsigned char* target = (unsigned char*)hd->target;
    unsigned char* tramp;
    int need, stolen = 0;
    DWORD oldProt = 0;
#if defined(_M_X64) || defined(__x86_64__)
    need = 14;
#else
    need = 5;
#endif
    tramp = (unsigned char*)VirtualAlloc(NULL, 128, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!tramp) return -1;
    // Copy whole instructions until the patch fits, fixing up relative refs.
    while (stolen < need) {
        int ripOff = -1, relKind = 0;
        int len = DecodeLen(target + stolen, &ripOff, &relKind);
        if (len <= 0 || stolen + len > 100) { VirtualFree(tramp, 0, MEM_RELEASE); return -1; }
        memcpy(tramp + stolen, target + stolen, len);
        if (ripOff >= 0) {
            // RIP-relative: retarget the displacement to the trampoline.
            int32_t oldDisp = *(int32_t*)(target + stolen + ripOff);
            uintptr_t dest = (uintptr_t)(target + stolen + len) + oldDisp;
            int64_t nd = (int64_t)dest - (int64_t)(uintptr_t)(tramp + stolen + len);
            if (nd < INT32_MIN || nd > INT32_MAX) { VirtualFree(tramp, 0, MEM_RELEASE); return -1; }
            *(int32_t*)(tramp + stolen + ripOff) = (int32_t)nd;
        } else if (relKind == 1) {
            int32_t oldRel = *(int32_t*)(target + stolen + len - 4);
            uintptr_t dest = (uintptr_t)(target + stolen + len) + oldRel;
            int64_t nd = (int64_t)dest - (int64_t)(uintptr_t)(tramp + stolen + len);
            if (nd < INT32_MIN || nd > INT32_MAX) { VirtualFree(tramp, 0, MEM_RELEASE); return -1; }
            *(int32_t*)(tramp + stolen + len - 4) = (int32_t)nd;
        } else if (relKind == 2) {
            int8_t oldRel = *(int8_t*)(target + stolen + len - 1);
            uintptr_t dest = (uintptr_t)(target + stolen + len) + oldRel;
            int64_t nd = (int64_t)dest - (int64_t)(uintptr_t)(tramp + stolen + len);
            if (nd < INT8_MIN || nd > INT8_MAX) { VirtualFree(tramp, 0, MEM_RELEASE); return -1; }
            *(int8_t*)(tramp + stolen + len - 1) = (int8_t)nd;
        }
        stolen += len;
    }
    // Trampoline tail: jump back to target + stolen.
#if defined(_M_X64) || defined(__x86_64__)
    tramp[stolen] = 0xFF; tramp[stolen + 1] = 0x25;
    *(uint32_t*)(tramp + stolen + 2) = 0;
    *(uint64_t*)(tramp + stolen + 6) = (uint64_t)(uintptr_t)(target + stolen);
#else
    tramp[stolen] = 0xE9;
    *(int32_t*)(tramp + stolen + 1) = (int32_t)((uintptr_t)(target + stolen) - (uintptr_t)(tramp + stolen + 5));
#endif
    // Patch the target.
    if (!VirtualProtect(target, stolen, PAGE_EXECUTE_READWRITE, &oldProt)) { VirtualFree(tramp, 0, MEM_RELEASE); return -1; }
#if defined(_M_X64) || defined(__x86_64__)
    target[0] = 0xFF; target[1] = 0x25;
    *(uint32_t*)(target + 2) = 0;
    *(uint64_t*)(target + 6) = (uint64_t)(uintptr_t)hd->detour;
    { int k; for (k = 14; k < stolen; k++) target[k] = 0x90; }
#else
    target[0] = 0xE9;
    *(int32_t*)(target + 1) = (int32_t)((uintptr_t)hd->detour - (uintptr_t)(target + 5));
    { int k; for (k = 5; k < stolen; k++) target[k] = 0x90; }
#endif
    { DWORD tmp = 0; VirtualProtect(target, stolen, oldProt, &tmp); }
    FlushInstructionCache(GetCurrentProcess(), target, stolen);
    hd->trampoline = tramp;
    hd->stolen = stolen;
    hd->installed = 1;
    return 0;
}

// ---------------------------------------------------------------------------
// Real function pointers (trampolines once hooks are installed)
// ---------------------------------------------------------------------------
typedef int (WSAAPI *ConnectFn)(SOCKET, const struct sockaddr*, int);
typedef int (WSAAPI *WSAConnectFn)(SOCKET, const struct sockaddr*, int, LPWSABUF, LPWSABUF, LPQOS, LPQOS);
typedef int (WSAAPI *GetAddrInfoAFn)(PCSTR, PCSTR, const ADDRINFOA*, PADDRINFOA*);
typedef int (WSAAPI *GetAddrInfoWFn)(PCWSTR, PCWSTR, const ADDRINFOW*, PADDRINFOW*);
typedef void (WSAAPI *FreeAddrInfoAFn)(PADDRINFOA);
typedef void (WSAAPI *FreeAddrInfoWFn)(PADDRINFOW);
typedef int (WSAAPI *SendToFn)(SOCKET, const char*, int, int, const struct sockaddr*, int);
typedef int (WSAAPI *WSASendToFn)(SOCKET, LPWSABUF, DWORD, LPDWORD, DWORD, const struct sockaddr*, int, LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE);
typedef BOOL (WINAPI *CreateProcessWFn)(LPCWSTR, LPWSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID, LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION);
typedef BOOL (WINAPI *CreateProcessAFn)(LPCSTR, LPSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID, LPCSTR, LPSTARTUPINFOA, LPPROCESS_INFORMATION);

static ConnectFn       g_realConnect = NULL;
static WSAConnectFn    g_realWSAConnect = NULL;
static GetAddrInfoAFn  g_realGetAddrInfoA = NULL;
static GetAddrInfoWFn  g_realGetAddrInfoW = NULL;
static FreeAddrInfoAFn g_realFreeAddrInfoA = NULL;
static FreeAddrInfoWFn g_realFreeAddrInfoW = NULL;
static SendToFn        g_realSendTo = NULL;
static WSASendToFn     g_realWSASendTo = NULL;
static CreateProcessWFn g_realCreateProcessW = NULL;
static CreateProcessAFn g_realCreateProcessA = NULL;

// ---------------------------------------------------------------------------
// SOCKS5 client over an already-connected socket, deadline-bounded.
// ---------------------------------------------------------------------------
static int WaitReady(SOCKET s, int forWrite, DWORD deadline) {
    while (1) {
        fd_set fds; struct timeval tv; int rc; DWORD now = GetTickCount();
        if ((long)(deadline - now) <= 0) return -1;
        FD_ZERO(&fds); FD_SET(s, &fds);
        tv.tv_sec = 1; tv.tv_usec = 0;
        rc = select(0, forWrite ? NULL : &fds, forWrite ? &fds : NULL, NULL, &tv);
        if (rc == SOCKET_ERROR) return -1;
        if (rc > 0) return 0;
    }
}
static int SendAll(SOCKET s, const char* buf, int len, DWORD deadline) {
    int sent = 0;
    while (sent < len) {
        int n;
        if (WaitReady(s, 1, deadline) != 0) return -1;
        n = send(s, buf + sent, len - sent, 0);
        if (n == SOCKET_ERROR) {
            if (WSAGetLastError() == WSAEWOULDBLOCK) continue;
            return -1;
        }
        if (n == 0) return -1;
        sent += n;
    }
    return 0;
}
static int RecvAll(SOCKET s, char* buf, int len, DWORD deadline) {
    int got = 0;
    while (got < len) {
        int n;
        if (WaitReady(s, 0, deadline) != 0) return -1;
        n = recv(s, buf + got, len - got, 0);
        if (n == SOCKET_ERROR) {
            if (WSAGetLastError() == WSAEWOULDBLOCK) continue;
            return -1;
        }
        if (n == 0) return -1;
        got += n;
    }
    return 0;
}

// host != NULL -> ATYP=DOMAIN with that hostname; otherwise ATYP=IPV4 with
// ipv4Net (s_addr order). portNet is the port in network byte order.
static int SocksHandshake(SOCKET s, const char* host, unsigned long ipv4Net, unsigned short portNet) {
    DWORD deadline = GetTickCount() + 10000;
    unsigned char greet[4]; int glen = 0;
    unsigned char resp[2];
    char user[128]; char pass[256];
    greet[glen++] = 5;
    if (g_proxyUser[0]) { greet[glen++] = 2; greet[glen++] = 0; greet[glen++] = 2; }
    else { greet[glen++] = 1; greet[glen++] = 0; }
    if (SendAll(s, (const char*)greet, glen, deadline) != 0) return -1;
    if (RecvAll(s, (char*)resp, 2, deadline) != 0) return -1;
    if (resp[0] != 5 || resp[1] == 0xFF) return -1;
    if (resp[1] == 0x02) {
        unsigned char auth[1 + 1 + 255 + 1 + 255]; int alen = 0; int ul, pl;
        JCopy(user, g_proxyUser, sizeof(user)); ul = JLen(user);
        pl = GetPassword(pass, sizeof(pass));
        if (pl < 0) { SecureZeroMemory(pass, sizeof(pass)); return -1; }
        auth[alen++] = 1;
        auth[alen++] = (unsigned char)ul; memcpy(auth + alen, user, ul); alen += ul;
        auth[alen++] = (unsigned char)pl; memcpy(auth + alen, pass, pl); alen += pl;
        SecureZeroMemory(pass, sizeof(pass));
        if (SendAll(s, (const char*)auth, alen, deadline) != 0) return -1;
        SecureZeroMemory(auth, sizeof(auth));
        if (RecvAll(s, (char*)resp, 2, deadline) != 0) return -1;
        if (resp[1] != 0) return -1;
    } else if (resp[1] != 0x00) {
        return -1;
    }
    // CONNECT request
    {
        unsigned char req[4 + 1 + 255 + 2]; int rlen = 0;
        unsigned char head[4]; unsigned char skip[2];
        req[rlen++] = 5; req[rlen++] = 1; req[rlen++] = 0;
        if (host) {
            int hl = JLen(host); if (hl <= 0 || hl > 255) return -1;
            req[rlen++] = 3; req[rlen++] = (unsigned char)hl;
            memcpy(req + rlen, host, hl); rlen += hl;
        } else {
            req[rlen++] = 1; memcpy(req + rlen, &ipv4Net, 4); rlen += 4;
        }
        memcpy(req + rlen, &portNet, 2); rlen += 2;
        if (SendAll(s, (const char*)req, rlen, deadline) != 0) return -1;
        if (RecvAll(s, (char*)head, 4, deadline) != 0) return -1;
        if (head[0] != 5 || head[1] != 0) return -1;
        // skip the bound address + port
        if (head[3] == 1) { char b[4 + 2]; if (RecvAll(s, b, 6, deadline) != 0) return -1; }
        else if (head[3] == 3) {
            unsigned char lb; char b[255 + 2];
            if (RecvAll(s, (char*)&lb, 1, deadline) != 0) return -1;
            if (RecvAll(s, b, (int)lb + 2, deadline) != 0) return -1;
        } else if (head[3] == 4) { char b[16 + 2]; if (RecvAll(s, b, 18, deadline) != 0) return -1; }
        else return -1;
        (void)skip;
    }
    return 0;
}

// ---------------------------------------------------------------------------
// Proxy-connect core shared by connect / WSAConnect.
// Returns 0 = handled (result in *rcOut), 1 = not handled (caller runs real).
// ---------------------------------------------------------------------------
static int ProxyConnectCore(SOCKET s, const struct sockaddr_in* target, int* rcOut) {
    unsigned long addrNet = target->sin_addr.s_addr;
    unsigned long addrHost = ntohl(addrNet);
    struct sockaddr_in proxy;
    char host[256];
    const char* hostPtr = NULL;
    int rc;
    // Loopback targets stay local (the engine itself lives there).
    if ((addrHost >> 24) == 127) return 1;
    if (addrNet == g_proxyAddrNet && target->sin_port == htons(g_proxyPort)) return 1;
    // UDP sockets never proxy: refuse (calls are out of scope by decision).
    {
        int type = 0; int tlen = sizeof(type);
        if (getsockopt(s, SOL_SOCKET, SO_TYPE, (char*)&type, &tlen) == 0 && type == SOCK_DGRAM) {
            WSASetLastError(WSAENETUNREACH); *rcOut = SOCKET_ERROR; return 0;
        }
    }
    if (MapFakeToHost(addrNet, host, sizeof(host))) hostPtr = host;
    // Connect the SAME socket to the engine, then handshake over it.
    memset(&proxy, 0, sizeof(proxy));
    proxy.sin_family = AF_INET;
    proxy.sin_addr.s_addr = g_proxyAddrNet;
    proxy.sin_port = htons(g_proxyPort);
    rc = g_realConnect(s, (const struct sockaddr*)&proxy, sizeof(proxy));
    if (rc == SOCKET_ERROR) {
        int err = WSAGetLastError();
        if (err == WSAEWOULDBLOCK || err == WSAEALREADY || err == WSAEINVAL) {
            // Non-blocking socket: wait for the connect to complete.
            DWORD deadline = GetTickCount() + 10000;
            int soErr = 0; int elen = sizeof(soErr);
            if (WaitReady(s, 1, deadline) != 0) { WSASetLastError(WSAECONNREFUSED); *rcOut = SOCKET_ERROR; return 0; }
            if (getsockopt(s, SOL_SOCKET, SO_ERROR, (char*)&soErr, &elen) != 0 || soErr != 0) {
                WSASetLastError(WSAECONNREFUSED); *rcOut = SOCKET_ERROR; return 0;
            }
        } else if (err == WSAEISCONN) {
            // Already connected to the proxy: proceed to the handshake.
        } else {
            WSASetLastError(WSAECONNREFUSED); *rcOut = SOCKET_ERROR; return 0;
        }
    }
    if (SocksHandshake(s, hostPtr, addrNet, target->sin_port) != 0) {
        HookLog("socks handshake failed; connection refused (fail closed)");
        WSASetLastError(WSAECONNREFUSED); *rcOut = SOCKET_ERROR; return 0;
    }
    *rcOut = 0;
    return 0;
}

// ---------------------------------------------------------------------------
// Hook bodies
// ---------------------------------------------------------------------------
static int WSAAPI Hook_connect(SOCKET s, const struct sockaddr* name, int namelen) {
    if (!g_ready || InHook() || !name || namelen < (int)sizeof(struct sockaddr_in)) {
        return g_realConnect(s, name, namelen);
    }
    if (name->sa_family == AF_INET6) { WSASetLastError(WSAEAFNOSUPPORT); return SOCKET_ERROR; }
    if (name->sa_family == AF_INET) {
        int rc = 0;
        SetInHook(1);
        if (ProxyConnectCore(s, (const struct sockaddr_in*)name, &rc) == 0) { SetInHook(0); return rc; }
        SetInHook(0);
    }
    return g_realConnect(s, name, namelen);
}

static int WSAAPI Hook_WSAConnect(SOCKET s, const struct sockaddr* name, int namelen,
                                  LPWSABUF lpCallerData, LPWSABUF lpCalleeData, LPQOS lpSQOS, LPQOS lpGQOS) {
    if (!g_ready || InHook() || !name || namelen < (int)sizeof(struct sockaddr_in)) {
        return g_realWSAConnect(s, name, namelen, lpCallerData, lpCalleeData, lpSQOS, lpGQOS);
    }
    if (name->sa_family == AF_INET6) { WSASetLastError(WSAEAFNOSUPPORT); return SOCKET_ERROR; }
    if (name->sa_family == AF_INET) {
        int rc = 0;
        SetInHook(1);
        if (ProxyConnectCore(s, (const struct sockaddr_in*)name, &rc) == 0) { SetInHook(0); return rc; }
        SetInHook(0);
    }
    return g_realWSAConnect(s, name, namelen, lpCallerData, lpCalleeData, lpSQOS, lpGQOS);
}

// Resolves the service string to a port (network order). Numeric strings are
// parsed directly; names go through the LOCAL services file (getservbyname is
// not a DNS lookup).
static unsigned short ServicePort(const char* service, int socktype) {
    int v = 0; const char* p;
    if (!service || !*service) return 0;
    p = service; while (*p >= '0' && *p <= '9') { v = v * 10 + (*p - '0'); p++; }
    if (*p == 0 && p != service) return htons((unsigned short)v);
    {
        struct servent* se = getservbyname(service, socktype == SOCK_DGRAM ? "udp" : "tcp");
        if (se) return (unsigned short)se->s_port;
    }
    return 0;
}

static int IsLocalhostName(const char* n) {
    return JEqI(n, "localhost") || JEqI(n, "localhost.");
}

static int WSAAPI Hook_getaddrinfo(PCSTR node, PCSTR service, const ADDRINFOA* hints, PADDRINFOA* res) {
    int family, socktype;
    unsigned long fake;
    PADDRINFOA ai; struct sockaddr_in* sin; char* canon;
    DWORD canonLen = 0; int wantCanon;
    if (!g_ready || InHook() || !node || !*node || !res) return g_realGetAddrInfoA(node, service, hints, res);
    if (IsIPv4Literal(node)) return g_realGetAddrInfoA(node, service, hints, res);
    { const char* p = node; while (*p) { if (*p == ':') return g_realGetAddrInfoA(node, service, hints, res); p++; } }
    if (IsLocalhostName(node)) return g_realGetAddrInfoA(node, service, hints, res);
    family = hints ? hints->ai_family : AF_UNSPEC;
    if (family == AF_INET6) return EAI_NONAME; // no AAAA: IPv6 unsupported
    if (family != AF_UNSPEC && family != AF_INET) return g_realGetAddrInfoA(node, service, hints, res);
    if (hints && (hints->ai_flags & AI_NUMERICHOST)) return g_realGetAddrInfoA(node, service, hints, res);
    socktype = hints ? hints->ai_socktype : 0;
    if (socktype != 0 && socktype != SOCK_STREAM && socktype != SOCK_DGRAM) return g_realGetAddrInfoA(node, service, hints, res);
    fake = MapHostToFake(node);
    wantCanon = (hints && (hints->ai_flags & AI_CANONNAME)) ? 1 : 0;
    if (wantCanon) canonLen = (DWORD)JLen(node) + 1;
    ai = (PADDRINFOA)PoolAlloc(sizeof(ADDRINFOA) + sizeof(struct sockaddr_in) + canonLen);
    if (!ai) return EAI_MEMORY;
    sin = (struct sockaddr_in*)((char*)ai + sizeof(ADDRINFOA));
    canon = (char*)sin + sizeof(struct sockaddr_in);
    memset(sin, 0, sizeof(*sin));
    sin->sin_family = AF_INET;
    sin->sin_addr.s_addr = fake;
    sin->sin_port = ServicePort(service, socktype);
    ai->ai_flags = hints ? hints->ai_flags : 0;
    ai->ai_family = AF_INET;
    ai->ai_socktype = socktype ? socktype : SOCK_STREAM;
    ai->ai_protocol = hints && hints->ai_protocol ? hints->ai_protocol
                      : (socktype == SOCK_DGRAM ? IPPROTO_UDP : IPPROTO_TCP);
    ai->ai_addrlen = sizeof(struct sockaddr_in);
    ai->ai_addr = (struct sockaddr*)sin;
    if (wantCanon) { JCopy(canon, node, (int)canonLen); ai->ai_canonname = canon; }
    ai->ai_next = NULL;
    *res = ai;
    return 0;
}

static int WSAAPI Hook_GetAddrInfoW(PCWSTR node, PCWSTR service, const ADDRINFOW* hints, PADDRINFOW* res) {
    char nodeA[512]; char svcA[64]; char* svcPtr = NULL;
    int family, socktype;
    unsigned long fake;
    PADDRINFOW ai; struct sockaddr_in* sin; WCHAR* canon;
    DWORD canonLen = 0; int wantCanon;
    if (!g_ready || InHook() || !node || !*node || !res) return g_realGetAddrInfoW(node, service, hints, res);
    if (WideCharToMultiByte(CP_UTF8, 0, node, -1, nodeA, sizeof(nodeA), NULL, NULL) <= 0)
        return g_realGetAddrInfoW(node, service, hints, res);
    if (service) {
        if (WideCharToMultiByte(CP_UTF8, 0, service, -1, svcA, sizeof(svcA), NULL, NULL) > 0) svcPtr = svcA;
        else return g_realGetAddrInfoW(node, service, hints, res);
    }
    if (IsIPv4Literal(nodeA)) return g_realGetAddrInfoW(node, service, hints, res);
    { const char* p = nodeA; while (*p) { if (*p == ':') return g_realGetAddrInfoW(node, service, hints, res); p++; } }
    if (IsLocalhostName(nodeA)) return g_realGetAddrInfoW(node, service, hints, res);
    family = hints ? hints->ai_family : AF_UNSPEC;
    if (family == AF_INET6) return EAI_NONAME;
    if (family != AF_UNSPEC && family != AF_INET) return g_realGetAddrInfoW(node, service, hints, res);
    if (hints && (hints->ai_flags & AI_NUMERICHOST)) return g_realGetAddrInfoW(node, service, hints, res);
    socktype = hints ? hints->ai_socktype : 0;
    if (socktype != 0 && socktype != SOCK_STREAM && socktype != SOCK_DGRAM) return g_realGetAddrInfoW(node, service, hints, res);
    fake = MapHostToFake(nodeA);
    wantCanon = (hints && (hints->ai_flags & AI_CANONNAME)) ? 1 : 0;
    if (wantCanon) canonLen = (DWORD)(JLenW(node) + 1) * sizeof(WCHAR);
    ai = (PADDRINFOW)PoolAlloc(sizeof(ADDRINFOW) + sizeof(struct sockaddr_in) + canonLen);
    if (!ai) return EAI_MEMORY;
    sin = (struct sockaddr_in*)((char*)ai + sizeof(ADDRINFOW));
    canon = (WCHAR*)((char*)sin + sizeof(struct sockaddr_in));
    memset(sin, 0, sizeof(*sin));
    sin->sin_family = AF_INET;
    sin->sin_addr.s_addr = fake;
    sin->sin_port = ServicePort(svcPtr, socktype);
    ai->ai_flags = hints ? hints->ai_flags : 0;
    ai->ai_family = AF_INET;
    ai->ai_socktype = socktype ? socktype : SOCK_STREAM;
    ai->ai_protocol = hints && hints->ai_protocol ? hints->ai_protocol
                      : (socktype == SOCK_DGRAM ? IPPROTO_UDP : IPPROTO_TCP);
    ai->ai_addrlen = sizeof(struct sockaddr_in);
    ai->ai_addr = (struct sockaddr*)sin;
    if (wantCanon) { memcpy(canon, node, canonLen); ai->ai_canonname = canon; }
    ai->ai_next = NULL;
    *res = ai;
    return 0;
}

static void WSAAPI Hook_freeaddrinfo(PADDRINFOA p) {
    if (p && PoolOwns(p)) return; // our pool entries are retained, never freed
    g_realFreeAddrInfoA(p);
}
static void WSAAPI Hook_FreeAddrInfoW(PADDRINFOW p) {
    if (p && PoolOwns(p)) return;
    g_realFreeAddrInfoW(p);
}

static int WSAAPI Hook_sendto(SOCKET s, const char* buf, int len, int flags, const struct sockaddr* to, int tolen) {
    if (g_ready && !InHook()) {
        int type = 0; int tlen = sizeof(type);
        if (getsockopt(s, SOL_SOCKET, SO_TYPE, (char*)&type, &tlen) == 0 && type == SOCK_DGRAM) {
            WSASetLastError(WSAENETUNREACH);
            return SOCKET_ERROR;
        }
    }
    return g_realSendTo(s, buf, len, flags, to, tolen);
}

static int WSAAPI Hook_WSASendTo(SOCKET s, LPWSABUF lpBuffers, DWORD dwBufferCount, LPDWORD lpNumberOfBytesSent,
                                 DWORD dwFlags, const struct sockaddr* lpTo, int iToLen,
                                 LPWSAOVERLAPPED lpOverlapped, LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine) {
    if (g_ready && !InHook()) {
        int type = 0; int tlen = sizeof(type);
        if (getsockopt(s, SOL_SOCKET, SO_TYPE, (char*)&type, &tlen) == 0 && type == SOCK_DGRAM) {
            if (lpNumberOfBytesSent) *lpNumberOfBytesSent = 0;
            WSASetLastError(WSAENETUNREACH);
            return SOCKET_ERROR;
        }
    }
    return g_realWSASendTo(s, lpBuffers, dwBufferCount, lpNumberOfBytesSent, dwFlags, lpTo, iToLen, lpOverlapped, lpCompletionRoutine);
}

// ---------------------------------------------------------------------------
// Child injection (mini-injector used by the CreateProcess hooks). Only
// same-bitness children are injected here; the guard's sweep in Jusur.exe
// covers the rest with the matching-bitness DLL within one guard cycle.
// ---------------------------------------------------------------------------
static void BuildMarkerNameW(DWORD pid, WCHAR* out, int cap) {
    // out = L"Local\\JusurHook-<pid>"
    const WCHAR* pre = L"Local\\JusurHook-";
    int i = 0; char num[12]; int j = 0;
    while (pre[i] && i < cap - 1) { out[i] = pre[i]; i++; }
    U32ToStr(pid, num);
    while (num[j] && i < cap - 1) { out[i++] = (WCHAR)num[j++]; }
    out[i] = 0;
}

static int MarkerExists(DWORD pid) {
    WCHAR name[64]; HANDLE ev;
    BuildMarkerNameW(pid, name, 64);
    ev = OpenEventW(SYNCHRONIZE, FALSE, name);
    if (ev) { CloseHandle(ev); return 1; }
    return 0;
}

static void InjectIntoChild(HANDLE hProcess, DWORD pid) {
    BOOL childWow = FALSE;
    SIZE_T bytes;
    LPVOID remote;
    HMODULE k32;
    FARPROC loadLib;
    HANDLE th;
    DWORD exitCode = 0;
    if (MarkerExists(pid)) return;
#if defined(_M_X64) || defined(__x86_64__)
    // We are 64-bit: a WOW64 child is 32-bit -> leave it to the guard sweep.
    if (IsWow64Process(hProcess, &childWow) && childWow) return;
#else
    // We are 32-bit: a non-WOW64 child on a 64-bit OS is 64-bit -> guard sweep.
    {
        BOOL selfWow = FALSE;
        IsWow64Process(GetCurrentProcess(), &selfWow);
        if (selfWow && IsWow64Process(hProcess, &childWow) && !childWow) return;
    }
#endif
    bytes = (SIZE_T)(JLenW(g_dllPathW) + 1) * sizeof(WCHAR);
    remote = VirtualAllocEx(hProcess, NULL, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remote) return;
    if (!WriteProcessMemory(hProcess, remote, g_dllPathW, bytes, NULL)) { VirtualFreeEx(hProcess, remote, 0, MEM_RELEASE); return; }
    k32 = GetModuleHandleW(L"kernel32.dll");
    loadLib = k32 ? GetProcAddress(k32, "LoadLibraryW") : NULL;
    if (!loadLib) { VirtualFreeEx(hProcess, remote, 0, MEM_RELEASE); return; }
    th = CreateRemoteThread(hProcess, NULL, 0, (LPTHREAD_START_ROUTINE)loadLib, remote, 0, NULL);
    if (!th) { VirtualFreeEx(hProcess, remote, 0, MEM_RELEASE); return; }
    WaitForSingleObject(th, 10000);
    GetExitCodeThread(th, &exitCode);
    CloseHandle(th);
    VirtualFreeEx(hProcess, remote, 0, MEM_RELEASE);
    if (!exitCode) HookLog("child injection: LoadLibrary failed in child");
}

static BOOL WINAPI Hook_CreateProcessW(LPCWSTR app, LPWSTR cmd, LPSECURITY_ATTRIBUTES pa, LPSECURITY_ATTRIBUTES ta,
                                       BOOL inherit, DWORD flags, LPVOID env, LPCWSTR dir, LPSTARTUPINFOW si, LPPROCESS_INFORMATION pi) {
    BOOL ok = g_realCreateProcessW(app, cmd, pa, ta, inherit, flags | CREATE_SUSPENDED, env, dir, si, pi);
    if (ok && pi && pi->hProcess && pi->hThread) {
        if (!InHook()) { SetInHook(1); InjectIntoChild(pi->hProcess, pi->dwProcessId); SetInHook(0); }
        if (!(flags & CREATE_SUSPENDED)) ResumeThread(pi->hThread);
    }
    return ok;
}

static BOOL WINAPI Hook_CreateProcessA(LPCSTR app, LPSTR cmd, LPSECURITY_ATTRIBUTES pa, LPSECURITY_ATTRIBUTES ta,
                                       BOOL inherit, DWORD flags, LPVOID env, LPCSTR dir, LPSTARTUPINFOA si, LPPROCESS_INFORMATION pi) {
    BOOL ok = g_realCreateProcessA(app, cmd, pa, ta, inherit, flags | CREATE_SUSPENDED, env, dir, si, pi);
    if (ok && pi && pi->hProcess && pi->hThread) {
        if (!InHook()) { SetInHook(1); InjectIntoChild(pi->hProcess, pi->dwProcessId); SetInHook(0); }
        if (!(flags & CREATE_SUSPENDED)) ResumeThread(pi->hThread);
    }
    return ok;
}

// ---------------------------------------------------------------------------
// Initialisation (worker thread: DllMain stays minimal under the loader lock)
// ---------------------------------------------------------------------------
static DWORD WINAPI InitThread(LPVOID param) {
    HMODULE ws2, k32;
    char scratch[256];
    int installed = 0;
    HookDef defs[10];
    int i, n = 0;
    (void)param;
    InitializeCriticalSection(&g_mapCs);
    InitializeCriticalSection(&g_poolCs);
    // First line in every process: which build loaded, and whether the
    // marker event exists (Jusur-side verification reads this log when
    // a process shows the DLL loaded but no marker — e.g. when the
    // marker landed in an AppContainer's isolated object namespace).
    {
        char msg[160];
        JCopy(msg, "loaded ", sizeof(msg)); JAppend(msg, HOOK_VERSION, sizeof(msg));
        if (g_marker) JAppend(msg, "; marker=created", sizeof(msg));
        else { JAppend(msg, "; marker=FAILED", sizeof(msg)); AppendGle(msg, g_markerErr, sizeof(msg)); }
        HookLog(msg);
    }
    if (LoadConfig() != 0) {
        char msg[128];
        JCopy(msg, "hook.cfg missing or invalid; hooks stay inert", sizeof(msg));
        AppendGle(msg, g_cfgErr, sizeof(msg));
        HookLog(msg);
        return 0;
    }
    // Validate the password blob decrypts BEFORE any hook goes live; a bad
    // blob means inert hooks + a log line, never a half-broken process.
    if (g_blob && g_blobLen) {
        if (GetPassword(scratch, sizeof(scratch)) < 0) {
            char msg[128];
            SecureZeroMemory(scratch, sizeof(scratch));
            JCopy(msg, "proxy password decrypt failed; hooks stay inert", sizeof(msg));
            AppendGle(msg, g_cryptoErr, sizeof(msg));
            HookLog(msg);
            return 0;
        }
        SecureZeroMemory(scratch, sizeof(scratch));
    }
    {
        WSADATA wsa;
        WSAStartup(MAKEWORD(2, 2), &wsa);
    }
    ws2 = GetModuleHandleA("ws2_32.dll");
    if (!ws2) ws2 = LoadLibraryA("ws2_32.dll");
    k32 = GetModuleHandleA("kernel32.dll");
    if (!ws2 || !k32) { HookLog("module resolution failed; hooks stay inert"); return 0; }

#define DEF(mod, fn, pDetour, realptr) do { \
        void* a_ = (void*)GetProcAddress(mod, fn); \
        if (a_) { defs[n].name = fn; defs[n].target = a_; defs[n].detour = (void*)pDetour; defs[n].trampoline = NULL; defs[n].stolen = 0; defs[n].installed = 0; realptr = (void*)NULL; n++; } \
        else { HookLog("missing export: " fn); } \
    } while (0)

    DEF(ws2, "connect", Hook_connect, g_realConnect);
    DEF(ws2, "WSAConnect", Hook_WSAConnect, g_realWSAConnect);
    DEF(ws2, "getaddrinfo", Hook_getaddrinfo, g_realGetAddrInfoA);
    DEF(ws2, "GetAddrInfoW", Hook_GetAddrInfoW, g_realGetAddrInfoW);
    DEF(ws2, "freeaddrinfo", Hook_freeaddrinfo, g_realFreeAddrInfoA);
    DEF(ws2, "FreeAddrInfoW", Hook_FreeAddrInfoW, g_realFreeAddrInfoW);
    DEF(ws2, "sendto", Hook_sendto, g_realSendTo);
    DEF(ws2, "WSASendTo", Hook_WSASendTo, g_realWSASendTo);
    DEF(k32, "CreateProcessW", Hook_CreateProcessW, g_realCreateProcessW);
    DEF(k32, "CreateProcessA", Hook_CreateProcessA, g_realCreateProcessA);
#undef DEF

    for (i = 0; i < n; i++) {
        if (InstallHook(&defs[i]) == 0) {
            installed++;
            // Point the matching real-pointer at the trampoline.
            if (defs[i].detour == (void*)Hook_connect) g_realConnect = (ConnectFn)defs[i].trampoline;
            else if (defs[i].detour == (void*)Hook_WSAConnect) g_realWSAConnect = (WSAConnectFn)defs[i].trampoline;
            else if (defs[i].detour == (void*)Hook_getaddrinfo) g_realGetAddrInfoA = (GetAddrInfoAFn)defs[i].trampoline;
            else if (defs[i].detour == (void*)Hook_GetAddrInfoW) g_realGetAddrInfoW = (GetAddrInfoWFn)defs[i].trampoline;
            else if (defs[i].detour == (void*)Hook_freeaddrinfo) g_realFreeAddrInfoA = (FreeAddrInfoAFn)defs[i].trampoline;
            else if (defs[i].detour == (void*)Hook_FreeAddrInfoW) g_realFreeAddrInfoW = (FreeAddrInfoWFn)defs[i].trampoline;
            else if (defs[i].detour == (void*)Hook_sendto) g_realSendTo = (SendToFn)defs[i].trampoline;
            else if (defs[i].detour == (void*)Hook_WSASendTo) g_realWSASendTo = (WSASendToFn)defs[i].trampoline;
            else if (defs[i].detour == (void*)Hook_CreateProcessW) g_realCreateProcessW = (CreateProcessWFn)defs[i].trampoline;
            else if (defs[i].detour == (void*)Hook_CreateProcessA) g_realCreateProcessA = (CreateProcessAFn)defs[i].trampoline;
        } else {
            char msg[128]; JCopy(msg, "hook install failed: ", sizeof(msg)); JAppend(msg, defs[i].name, sizeof(msg));
            HookLog(msg);
        }
    }
    if (g_realConnect && g_realGetAddrInfoA) {
        InterlockedExchange(&g_ready, 1);
        { char msg[64]; char num[12]; JCopy(msg, "ready; hooks installed=", sizeof(msg)); U32ToStr((unsigned long)installed, num); JAppend(msg, num, sizeof(msg)); HookLog(msg); }
    } else {
        HookLog("core hooks missing; redirector inert");
    }
    return 0;
}

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved) {
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        HANDLE t;
        int n, i;
        g_hModule = hinst;
        DisableThreadLibraryCalls(hinst);
        g_tls = TlsAlloc();
        GetModuleFileNameW(hinst, g_dllPathW, MAX_PATH);
        // Derive the DLL directory (ANSI) for hook.cfg + hook-<pid>.log.
        if (WideCharToMultiByte(CP_ACP, 0, g_dllPathW, -1, g_dirA, sizeof(g_dirA), NULL, NULL) > 0) {
            n = JLen(g_dirA);
            for (i = n - 1; i >= 0; i--) { if (g_dirA[i] == '\\' || g_dirA[i] == '/') { g_dirA[i] = 0; break; } }
        } else {
            JCopy(g_dirA, "C:\\ProgramData\\Jusur\\hook", sizeof(g_dirA));
        }
        JCopy(g_logPathA, g_dirA, sizeof(g_logPathA));
        JAppend(g_logPathA, "\\logs\\hook-", sizeof(g_logPathA));
        { char num[12]; U32ToStr(GetCurrentProcessId(), num); JAppend(g_logPathA, num, sizeof(g_logPathA)); }
        JAppend(g_logPathA, ".log", sizeof(g_logPathA));
        JCopy(g_logPathLegacyA, g_dirA, sizeof(g_logPathLegacyA));
        JAppend(g_logPathLegacyA, "\\hook-", sizeof(g_logPathLegacyA));
        { char num[12]; U32ToStr(GetCurrentProcessId(), num); JAppend(g_logPathLegacyA, num, sizeof(g_logPathLegacyA)); }
        JAppend(g_logPathLegacyA, ".log", sizeof(g_logPathLegacyA));
        // Per-process marker so injectors never inject twice.
        {
            WCHAR name[64];
            BuildMarkerNameW(GetCurrentProcessId(), name, 64);
            g_marker = CreateEventW(NULL, TRUE, TRUE, name);
            if (!g_marker) g_markerErr = GetLastError();
        }
        t = CreateThread(NULL, 0, InitThread, NULL, 0, NULL);
        if (t) CloseHandle(t);
    }
    return TRUE;
}

#ifdef JUSUR_HOOK_FREESTANDING
/* Freestanding link (1.0.9): the DLL is built with zig cc -nostdlib so
   its import table names ONLY real system DLLs (kernel32 / ws2_32 /
   crypt32). The mingw CRT build pulled in five api-ms-win-crt-*
   API-set forwarders, and an AppContainer (lowbox) loader can refuse
   a DLL whose dependencies resolve through API sets it does not map
   (owner's live 1.0.7 report: LoadLibraryW returned NULL inside every
   WebView2 child while full-trust processes loaded the same DLL).
   zig's compiler-rt supplies memcpy/memset/strlen/__chkstk_ms, but
   not these two; the definitions below match CRT semantics for the
   inputs this DLL sees (a decimal port string from hook.cfg and
   NUL-terminated wide strings). Compiled ONLY in the freestanding
   build (the -D flag), so a classic CRT build is unaffected. */
int atoi(const char *s) {
    int sign = 1, v = 0;
    if (!s) return 0;
    while (*s == ' ' || *s == '\t' || *s == '\n' || *s == '\r' || *s == '\v' || *s == '\f') s++;
    if (*s == '-') { sign = -1; s++; } else if (*s == '+') s++;
    while (*s >= '0' && *s <= '9') { v = v * 10 + (*s - '0'); s++; }
    return sign * v;
}
size_t wcslen(const wchar_t *s) { size_t n = 0; if (s) while (s[n]) n++; return n; }
#endif
