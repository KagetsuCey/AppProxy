#include "HookContext.h"
#include "SharedBridgeClient.h"
#include <MinHook.h>

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace AppProxy::Hook {

namespace {

using FnCreateProcessW = BOOL(WINAPI*)(LPCWSTR, LPWSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID, LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION);
using FnCreateProcessA = BOOL(WINAPI*)(LPCSTR, LPSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID, LPCSTR, LPSTARTUPINFOA, LPPROCESS_INFORMATION);
using FnCreateProcessAsUserW = BOOL(WINAPI*)(HANDLE, LPCWSTR, LPWSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID, LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION);
using FnResumeThread = DWORD(WINAPI*)(HANDLE);
using FnLoadLibraryW = HMODULE(WINAPI*)(LPCWSTR);
using FnLoadLibraryExW = HMODULE(WINAPI*)(LPCWSTR, HANDLE, DWORD);
using FnLoadLibraryA = HMODULE(WINAPI*)(LPCSTR);
using FnLoadLibraryExA = HMODULE(WINAPI*)(LPCSTR, HANDLE, DWORD);

FnCreateProcessW g_TrueCreateProcessW = nullptr;
FnCreateProcessA g_TrueCreateProcessA = nullptr;
FnCreateProcessAsUserW g_TrueCreateProcessAsUserW = nullptr;
FnResumeThread g_TrueResumeThread = nullptr;
FnCreateProcessW g_TrueKbCreateProcessW = nullptr;
FnCreateProcessA g_TrueKbCreateProcessA = nullptr;
FnResumeThread g_TrueKbResumeThread = nullptr;
thread_local bool t_inCreateProcessHook = false;
thread_local bool t_inResumeThreadHook = false;

struct ScopedBoolFlag {
    bool& target;
    bool prev;
    explicit ScopedBoolFlag(bool& flag, bool newVal = true) : target(flag), prev(flag) { target = newVal; }
    ~ScopedBoolFlag() { target = prev; }
    ScopedBoolFlag(const ScopedBoolFlag&) = delete;
    ScopedBoolFlag& operator=(const ScopedBoolFlag&) = delete;
};
FnLoadLibraryW g_TrueLoadLibraryW = nullptr;
FnLoadLibraryExW g_TrueLoadLibraryExW = nullptr;
FnLoadLibraryA g_TrueLoadLibraryA = nullptr;
FnLoadLibraryExA g_TrueLoadLibraryExA = nullptr;
FnLoadLibraryW g_TrueKbLoadLibraryW = nullptr;
FnLoadLibraryExW g_TrueKbLoadLibraryExW = nullptr;
FnLoadLibraryA g_TrueKbLoadLibraryA = nullptr;
FnLoadLibraryExA g_TrueKbLoadLibraryExA = nullptr;

std::mutex g_lateHookMutex;
std::atomic<bool> g_netHooksReady{false};
std::atomic<bool> g_dnsHooksReady{false};
std::atomic<bool> g_advapiHooksReady{false};
std::atomic<bool> g_winHttpHooksReady{false};
std::atomic<bool> g_winInetHooksReady{false};

struct PendingChildInfo {
    DWORD pid = 0;
    DWORD tid = 0;
};

std::mutex g_pendingChildrenMutex;
std::unordered_map<HANDLE, PendingChildInfo> g_pendingChildren;

struct NtProcessBasicInfo {
    LONG ExitStatus;
    PVOID PebBaseAddress;
    ULONG_PTR AffinityMask;
    LONG BasePriority;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR InheritedFromUniqueProcessId;
};

struct RawProcThreadAttributeEntry {
    DWORD_PTR Attribute;
    SIZE_T cbSize;
    PVOID lpValue;
};

struct RawProcThreadAttributeList {
    DWORD dwFlags;
    ULONG Size;
    ULONG Count;
    ULONG Reserved;
    PULONG_PTR Unknown;
    RawProcThreadAttributeEntry Entries[1];
};

bool IsMemoryReadable(const void* ptr, size_t bytes) {
    if (!ptr || bytes == 0) return false;
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(ptr, &mbi, sizeof(mbi)) == 0) return false;
    if (mbi.State != MEM_COMMIT) return false;
    if ((mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) != 0) return false;

    const auto startAddr = reinterpret_cast<uintptr_t>(ptr);
    const auto regionBase = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
    if (startAddr < regionBase || bytes > mbi.RegionSize || (startAddr - regionBase) > (mbi.RegionSize - bytes)) {
        return false;
    }

    DWORD prot = mbi.Protect & 0xFF;
    return prot == PAGE_READONLY ||
           prot == PAGE_READWRITE ||
           prot == PAGE_WRITECOPY ||
           prot == PAGE_EXECUTE_READ ||
           prot == PAGE_EXECUTE_READWRITE ||
           prot == PAGE_EXECUTE_WRITECOPY;
}

class ScopedStripChildMitigationPolicy {
public:
    ScopedStripChildMitigationPolicy(DWORD creationFlags, const void* startupInfo, bool isUnicode = true)
        : m_isUnicode(isUnicode), m_origStartupInfo(startupInfo) {
        if ((creationFlags & EXTENDED_STARTUPINFO_PRESENT) == 0 || !startupInfo) {
            return;
        }
        const DWORD minCb = isUnicode
            ? static_cast<DWORD>(sizeof(STARTUPINFOEXW))
            : static_cast<DWORD>(sizeof(STARTUPINFOEXA));
        if (!IsMemoryReadable(startupInfo, minCb)) {
            return;
        }

        const auto* siExW = static_cast<const STARTUPINFOEXW*>(startupInfo);
        if (siExW->StartupInfo.cb < minCb || !siExW->lpAttributeList) {
            return;
        }

        if (!IsMemoryReadable(siExW->lpAttributeList, sizeof(RawProcThreadAttributeList))) {
            return;
        }
        const auto* attrList = reinterpret_cast<const RawProcThreadAttributeList*>(siExW->lpAttributeList);
        if (attrList->Count == 0 || attrList->Count > attrList->Size || attrList->Count > 64) {
            return;
        }

        const size_t totalHeaderBytes =
            offsetof(RawProcThreadAttributeList, Entries) +
            static_cast<size_t>(attrList->Count) * sizeof(RawProcThreadAttributeEntry);
        if (!IsMemoryReadable(attrList, totalHeaderBytes)) {
            return;
        }

        bool hasMitigationAttr = false;
        for (ULONG i = 0; i < attrList->Count; ++i) {
            const auto& entry = attrList->Entries[i];
            if (entry.Attribute == PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY &&
                entry.lpValue &&
                entry.cbSize >= sizeof(DWORD64)) {
                hasMitigationAttr = true;
                break;
            }
        }
        if (!hasMitigationAttr) {
            return;
        }

        SIZE_T attrSize = 0;
        InitializeProcThreadAttributeList(nullptr, attrList->Count, 0, &attrSize);
        if (attrSize == 0) {
            return;
        }

        m_attrBuf.assign(attrSize, 0);
        auto* clonedList = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(m_attrBuf.data());
        if (!InitializeProcThreadAttributeList(clonedList, attrList->Count, 0, &attrSize)) {
            m_attrBuf.clear();
            return;
        }

        bool allOk = true;
        for (ULONG i = 0; i < attrList->Count; ++i) {
            const auto& entry = attrList->Entries[i];
            PVOID valuePtr = entry.lpValue;
            SIZE_T valueSize = entry.cbSize;

            if (entry.Attribute == PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY &&
                entry.lpValue &&
                entry.cbSize >= sizeof(DWORD64) &&
                IsMemoryReadable(entry.lpValue, entry.cbSize)) {
                const size_t wordCount = (entry.cbSize + sizeof(DWORD64) - 1) / sizeof(DWORD64);
                m_strippedPolicy.assign(wordCount, 0);
                std::memcpy(m_strippedPolicy.data(), entry.lpValue, entry.cbSize);

                constexpr DWORD64 kStripMask0 =
                    PROCESS_CREATION_MITIGATION_POLICY_BLOCK_NON_MICROSOFT_BINARIES_MASK |
                    PROCESS_CREATION_MITIGATION_POLICY_PROHIBIT_DYNAMIC_CODE_MASK |
                    PROCESS_CREATION_MITIGATION_POLICY_EXTENSION_POINT_DISABLE_MASK;
                constexpr DWORD64 kOffVal0 =
                    PROCESS_CREATION_MITIGATION_POLICY_BLOCK_NON_MICROSOFT_BINARIES_ALWAYS_OFF |
                    PROCESS_CREATION_MITIGATION_POLICY_PROHIBIT_DYNAMIC_CODE_ALWAYS_OFF |
                    PROCESS_CREATION_MITIGATION_POLICY_EXTENSION_POINT_DISABLE_ALWAYS_OFF;
                m_strippedPolicy[0] = (m_strippedPolicy[0] & ~kStripMask0) | kOffVal0;

                if (entry.cbSize >= 2 * sizeof(DWORD64)) {
                    constexpr DWORD64 kStripMask1 =
                        PROCESS_CREATION_MITIGATION_POLICY2_LOADER_INTEGRITY_CONTINUITY_MASK |
                        PROCESS_CREATION_MITIGATION_POLICY2_MODULE_TAMPERING_PROTECTION_MASK;
                    constexpr DWORD64 kOffVal1 =
                        PROCESS_CREATION_MITIGATION_POLICY2_LOADER_INTEGRITY_CONTINUITY_ALWAYS_OFF |
                        PROCESS_CREATION_MITIGATION_POLICY2_MODULE_TAMPERING_PROTECTION_ALWAYS_OFF;
                    m_strippedPolicy[1] = (m_strippedPolicy[1] & ~kStripMask1) | kOffVal1;
                }
                valuePtr = m_strippedPolicy.data();
                valueSize = entry.cbSize;
            }

            if (!UpdateProcThreadAttribute(clonedList, 0, entry.Attribute, valuePtr, valueSize, nullptr, nullptr)) {
                allOk = false;
                break;
            }
        }

        if (!allOk) {
            DeleteProcThreadAttributeList(clonedList);
            m_attrBuf.clear();
            return;
        }

        m_clonedList = clonedList;
        if (m_isUnicode) {
            m_clonedSiW = *siExW;
            m_clonedSiW.lpAttributeList = m_clonedList;
        } else {
            m_clonedSiA = *static_cast<const STARTUPINFOEXA*>(startupInfo);
            m_clonedSiA.lpAttributeList = m_clonedList;
        }
    }

    ~ScopedStripChildMitigationPolicy() {
        if (m_clonedList) {
            DeleteProcThreadAttributeList(m_clonedList);
        }
    }

    LPSTARTUPINFOW EffectiveStartupInfoW() const {
        return m_clonedList
            ? const_cast<LPSTARTUPINFOW>(&m_clonedSiW.StartupInfo)
            : const_cast<LPSTARTUPINFOW>(static_cast<const STARTUPINFOW*>(m_origStartupInfo));
    }

    LPSTARTUPINFOA EffectiveStartupInfoA() const {
        return m_clonedList
            ? const_cast<LPSTARTUPINFOA>(&m_clonedSiA.StartupInfo)
            : const_cast<LPSTARTUPINFOA>(static_cast<const STARTUPINFOA*>(m_origStartupInfo));
    }

    ScopedStripChildMitigationPolicy(const ScopedStripChildMitigationPolicy&) = delete;
    ScopedStripChildMitigationPolicy& operator=(const ScopedStripChildMitigationPolicy&) = delete;

private:
    bool m_isUnicode = true;
    const void* m_origStartupInfo = nullptr;
    std::vector<uint8_t> m_attrBuf;
    LPPROC_THREAD_ATTRIBUTE_LIST m_clonedList = nullptr;
    std::vector<DWORD64> m_strippedPolicy;
    STARTUPINFOEXW m_clonedSiW{};
    STARTUPINFOEXA m_clonedSiA{};
};

using FnNtQueryInformationProcess = LONG(NTAPI*)(HANDLE, UINT, PVOID, ULONG, PULONG);
using FnIsWow64Process2 = BOOL(WINAPI*)(HANDLE, USHORT*, USHORT*);

bool IsChildProcess64Bit(HANDLE hProcess) {
    static auto fnIsWow64Process2 = reinterpret_cast<FnIsWow64Process2>(
        GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "IsWow64Process2"));

    if (fnIsWow64Process2) {
        USHORT processMachine = 0;
        USHORT nativeMachine = 0;
        if (fnIsWow64Process2(hProcess, &processMachine, &nativeMachine)) {
            if (nativeMachine == IMAGE_FILE_MACHINE_I386) {
                return false;
            }
            return processMachine == IMAGE_FILE_MACHINE_UNKNOWN;
        }
    }

    BOOL isWow64 = FALSE;
    if (IsWow64Process(hProcess, &isWow64)) {
#if defined(_WIN64)
        return !isWow64;
#else
        if (isWow64) return false;
        SYSTEM_INFO si{};
        GetNativeSystemInfo(&si);
        return si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_AMD64 ||
               si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_ARM64;
#endif
    }

#if defined(_WIN64)
    return true;
#else
    return false;
#endif
}

bool InjectSameBitnessAtOep(HANDLE hProcess, HANDLE hThread, const std::wstring& dllPath, std::string& outDetail) {
    auto fmtErr = [](const char* step, DWORD err) {
        char buf[96]{};
        std::snprintf(buf, sizeof(buf), "%s (err=%lu)", step, err);
        return std::string(buf);
    };

    if (!hProcess || !hThread) {
        outDetail = "Invalid child process/thread handle";
        return false;
    }

    if (WaitForSingleObject(hProcess, 0) == WAIT_OBJECT_0) {
        outDetail = "Child exited before injection";
        return false;
    }

    auto pLoadLibraryW = GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW");
    if (!pLoadLibraryW) {
        outDetail = "LoadLibraryW missing";
        return false;
    }

    // Queue LoadLibraryW as a user-mode APC on the suspended child main thread.
    // Avoids RWX VirtualProtectEx on .text (ACG-safe) and CreateRemoteThread
    // entry validation (CFG export-suppression safe).
    size_t dllBytes = (dllPath.size() + 1) * sizeof(wchar_t);
    LPVOID remoteBuf = VirtualAllocEx(hProcess, nullptr, dllBytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remoteBuf) {
        outDetail = fmtErr("VirtualAllocEx failed", GetLastError());
        return false;
    }

    SIZE_T bytesWritten = 0;
    if (!WriteProcessMemory(hProcess, remoteBuf, dllPath.c_str(), dllBytes, &bytesWritten) || bytesWritten != dllBytes) {
        DWORD err = GetLastError();
        VirtualFreeEx(hProcess, remoteBuf, 0, MEM_RELEASE);
        outDetail = fmtErr("WriteProcessMemory(DLL) failed", err);
        return false;
    }

    if (QueueUserAPC(
            reinterpret_cast<PAPCFUNC>(pLoadLibraryW),
            hThread,
            reinterpret_cast<ULONG_PTR>(remoteBuf)) == 0) {
        DWORD err = GetLastError();
        VirtualFreeEx(hProcess, remoteBuf, 0, MEM_RELEASE);
        outDetail = fmtErr("QueueUserAPC(LoadLibraryW) failed", err);
        return false;
    }

    return true;
}

bool InjectCrossBitnessViaHelper(DWORD pid, DWORD tid, bool childIs64) {
    if (g_config.selfDir.empty()) return false;
    const wchar_t* archTag = childIs64 ? L"x64" : L"x86";
    std::wstring helperExe = g_config.selfDir + L"\\AppProxy.Injector." + archTag + L".exe";
    std::wstring targetDll = g_config.selfDir + L"\\AppProxy.Hook." + archTag + L".dll";

    std::wstring cmdStr =
        L"\"" + helperExe + L"\" --attach-suspended --pid " + std::to_wstring(pid) +
        L" --tid " + std::to_wstring(tid) +
        L" --dll \"" + targetDll + L"\" --no-resume";
    std::vector<wchar_t> cmdLine(cmdStr.begin(), cmdStr.end());
    cmdLine.push_back(L'\0');

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    FnCreateProcessW fnCreate = g_TrueCreateProcessW ? g_TrueCreateProcessW : g_TrueKbCreateProcessW;
    if (!fnCreate) {
        return false;
    }
    bool helperCreated = false;
    {
        ScopedBoolFlag inCreate(t_inCreateProcessHook, true);
        helperCreated = fnCreate(
            helperExe.c_str(),
            cmdLine.data(),
            nullptr,
            nullptr,
            FALSE,
            CREATE_NO_WINDOW,
            nullptr,
            g_config.selfDir.c_str(),
            &si,
            &pi) != FALSE;
    }
    if (!helperCreated) {
        return false;
    }

    DWORD waitRes = WaitForSingleObject(pi.hProcess, 6000);
    if (waitRes == WAIT_TIMEOUT) {
        TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return false;
    }
    DWORD exitCode = 1;
    GetExitCodeProcess(pi.hProcess, &exitCode);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return exitCode == 0;
}

DWORD SafeResumeThread(HANDLE hThread) {
    ScopedBoolFlag inResume(t_inResumeThreadHook, true);
    if (g_TrueResumeThread) return g_TrueResumeThread(hThread);
    if (g_TrueKbResumeThread) return g_TrueKbResumeThread(hThread);
    return ::ResumeThread(hThread);
}

bool InjectChildProcess(HANDLE hProcess, HANDLE hThread, DWORD pid, DWORD tid) {
    if (g_config.selfDir.empty()) return false;
    bool childIs64 = IsChildProcess64Bit(hProcess);
#if defined(_WIN64)
    constexpr bool selfIs64 = true;
#else
    constexpr bool selfIs64 = false;
#endif

    bool ok = false;
    std::string failDetail;
    if (childIs64 == selfIs64) {
        const wchar_t* archTag = childIs64 ? L"x64" : L"x86";
        std::wstring dllPath = g_config.selfDir + L"\\AppProxy.Hook." + archTag + L".dll";
        ok = InjectSameBitnessAtOep(hProcess, hThread, dllPath, failDetail);
    } else {
        ok = InjectCrossBitnessViaHelper(pid, tid, childIs64);
        if (!ok) failDetail = "Cross-bitness helper failed";
    }

    char msg[256]{};
    if (ok) {
        std::snprintf(
            msg,
            sizeof(msg),
            "Child PID %lu (%s) injection succeeded",
            pid,
            childIs64 ? "x64" : "x86");
    } else {
        std::snprintf(
            msg,
            sizeof(msg),
            "Child PID %lu (%s) injection failed: %s",
            pid,
            childIs64 ? "x64" : "x86",
            failDetail.c_str());
    }
    SharedBridgeClient::EmitLogEvent("ChildSpawned", msg);
    return ok;
}

std::vector<wchar_t> CloneEnvironmentWithAppProxy(LPVOID lpEnvironment, bool isUnicode) {
    std::vector<wchar_t> result;
    if (!lpEnvironment) return result;

    uint32_t effectiveFlags = SharedBridgeClient::GetEffectiveFlags();
    bool stripProxyEnv = (effectiveFlags & IPC::FLAG_IGNORE_SYSTEM_PROXY) != 0;

    auto startsWithKey = [stripProxyEnv](const std::wstring& kv) {
        if (_wcsnicmp(kv.c_str(), L"APPPROXY_BRIDGE_PID=", 20) == 0 ||
            _wcsnicmp(kv.c_str(), L"APPPROXY_SESSION_ID=", 20) == 0 ||
            _wcsnicmp(kv.c_str(), L"APPPROXY_FLAGS=", 15) == 0 ||
            _wcsnicmp(kv.c_str(), L"APPPROXY_SELF_DIR=", 18) == 0) {
            return true;
        }
        if (stripProxyEnv) {
            return _wcsnicmp(kv.c_str(), L"HTTP_PROXY=", 11) == 0 ||
                   _wcsnicmp(kv.c_str(), L"HTTPS_PROXY=", 12) == 0 ||
                   _wcsnicmp(kv.c_str(), L"ALL_PROXY=", 10) == 0 ||
                   _wcsnicmp(kv.c_str(), L"FTP_PROXY=", 10) == 0 ||
                   _wcsnicmp(kv.c_str(), L"SOCKS_PROXY=", 12) == 0;
        }
        return false;
    };

    std::vector<std::wstring> entries;
    if (isUnicode) {
        const wchar_t* p = static_cast<const wchar_t*>(lpEnvironment);
        while (*p != L'\0') {
            std::wstring entry(p);
            if (!startsWithKey(entry)) {
                entries.push_back(std::move(entry));
            }
            p += std::wcslen(p) + 1;
        }
    } else {
        const char* p = static_cast<const char*>(lpEnvironment);
        while (*p != '\0') {
            std::string entryA(p);
            int wlen = MultiByteToWideChar(CP_ACP, 0, entryA.c_str(), static_cast<int>(entryA.size()), nullptr, 0);
            std::wstring entryW;
            if (wlen > 0) {
                entryW.resize(static_cast<size_t>(wlen));
                MultiByteToWideChar(CP_ACP, 0, entryA.c_str(), static_cast<int>(entryA.size()), entryW.data(), wlen);
            }
            if (!entryW.empty() && !startsWithKey(entryW)) {
                entries.push_back(std::move(entryW));
            }
            p += entryA.size() + 1;
        }
    }

    wchar_t buf[128]{};
    swprintf_s(buf, L"APPPROXY_BRIDGE_PID=%u", g_config.bridgePid);
    entries.emplace_back(buf);

    swprintf_s(buf, L"APPPROXY_SESSION_ID=%u", g_config.sessionId);
    entries.emplace_back(buf);

    swprintf_s(buf, L"APPPROXY_FLAGS=%u", SharedBridgeClient::GetEffectiveFlags());
    entries.emplace_back(buf);

    if (!g_config.selfDir.empty()) {
        entries.emplace_back(L"APPPROXY_SELF_DIR=" + g_config.selfDir);
    }

    auto keyOf = [](const std::wstring& kv) {
        size_t eq = kv.find(L'=');
        if (eq == 0) {
            eq = kv.find(L'=', 1);
        }
        return eq == std::wstring::npos ? kv : kv.substr(0, eq);
    };
    std::stable_sort(entries.begin(), entries.end(), [&keyOf](const std::wstring& a, const std::wstring& b) {
        std::wstring ka = keyOf(a);
        std::wstring kb = keyOf(b);
        return CompareStringOrdinal(ka.c_str(), -1, kb.c_str(), -1, TRUE) == CSTR_LESS_THAN;
    });

    for (const auto& entry : entries) {
        result.insert(result.end(), entry.begin(), entry.end());
        result.push_back(L'\0');
    }
    result.push_back(L'\0');
    return result;
}

BOOL WINAPI HookedCreateProcessW(
    LPCWSTR lpApplicationName,
    LPWSTR lpCommandLine,
    LPSECURITY_ATTRIBUTES lpProcessAttributes,
    LPSECURITY_ATTRIBUTES lpThreadAttributes,
    BOOL bInheritHandles,
    DWORD dwCreationFlags,
    LPVOID lpEnvironment,
    LPCWSTR lpCurrentDirectory,
    LPSTARTUPINFOW lpStartupInfo,
    LPPROCESS_INFORMATION lpProcessInformation) {
    uint32_t flags = SharedBridgeClient::GetEffectiveFlags();
    if (t_inCreateProcessHook || (flags & IPC::FLAG_INJECT_CHILDREN) == 0 || !lpProcessInformation) {
        return g_TrueCreateProcessW(
            lpApplicationName,
            lpCommandLine,
            lpProcessAttributes,
            lpThreadAttributes,
            bInheritHandles,
            dwCreationFlags,
            lpEnvironment,
            lpCurrentDirectory,
            lpStartupInfo,
            lpProcessInformation);
    }

    bool callerSuspended = (dwCreationFlags & CREATE_SUSPENDED) != 0;
    DWORD patchedFlags = (dwCreationFlags | CREATE_SUSPENDED) & ~CREATE_BREAKAWAY_FROM_JOB;

    std::vector<wchar_t> clonedEnv;
    LPVOID effectiveEnv = lpEnvironment;
    if (lpEnvironment) {
        clonedEnv = CloneEnvironmentWithAppProxy(lpEnvironment, (dwCreationFlags & CREATE_UNICODE_ENVIRONMENT) != 0);
        effectiveEnv = clonedEnv.data();
        patchedFlags |= CREATE_UNICODE_ENVIRONMENT;
    }

    BOOL ok = FALSE;
    DWORD createErr = 0;
    {
        ScopedBoolFlag inCreate(t_inCreateProcessHook, true);
        ScopedStripChildMitigationPolicy stripMitigation(patchedFlags, lpStartupInfo, true);
        ok = g_TrueCreateProcessW(
            lpApplicationName,
            lpCommandLine,
            lpProcessAttributes,
            lpThreadAttributes,
            bInheritHandles,
            patchedFlags,
            effectiveEnv,
            lpCurrentDirectory,
            stripMitigation.EffectiveStartupInfoW(),
            lpProcessInformation);
        if (!ok) createErr = GetLastError();
    }
    if (!ok) SetLastError(createErr);

    if (ok) {
        if (callerSuspended) {
            std::lock_guard<std::mutex> lock(g_pendingChildrenMutex);
            g_pendingChildren[lpProcessInformation->hThread] = PendingChildInfo{
                lpProcessInformation->dwProcessId,
                lpProcessInformation->dwThreadId};
        } else {
            InjectChildProcess(
                lpProcessInformation->hProcess,
                lpProcessInformation->hThread,
                lpProcessInformation->dwProcessId,
                lpProcessInformation->dwThreadId);
            SafeResumeThread(lpProcessInformation->hThread);
        }
    }
    return ok;
}

BOOL WINAPI HookedCreateProcessA(
    LPCSTR lpApplicationName,
    LPSTR lpCommandLine,
    LPSECURITY_ATTRIBUTES lpProcessAttributes,
    LPSECURITY_ATTRIBUTES lpThreadAttributes,
    BOOL bInheritHandles,
    DWORD dwCreationFlags,
    LPVOID lpEnvironment,
    LPCSTR lpCurrentDirectory,
    LPSTARTUPINFOA lpStartupInfo,
    LPPROCESS_INFORMATION lpProcessInformation) {
    uint32_t flags = SharedBridgeClient::GetEffectiveFlags();
    if (t_inCreateProcessHook || (flags & IPC::FLAG_INJECT_CHILDREN) == 0 || !lpProcessInformation) {
        return g_TrueCreateProcessA(
            lpApplicationName,
            lpCommandLine,
            lpProcessAttributes,
            lpThreadAttributes,
            bInheritHandles,
            dwCreationFlags,
            lpEnvironment,
            lpCurrentDirectory,
            lpStartupInfo,
            lpProcessInformation);
    }

    bool callerSuspended = (dwCreationFlags & CREATE_SUSPENDED) != 0;
    DWORD patchedFlags = (dwCreationFlags | CREATE_SUSPENDED) & ~CREATE_BREAKAWAY_FROM_JOB;

    std::vector<wchar_t> clonedEnv;
    LPVOID effectiveEnv = lpEnvironment;
    if (lpEnvironment) {
        clonedEnv = CloneEnvironmentWithAppProxy(lpEnvironment, (dwCreationFlags & CREATE_UNICODE_ENVIRONMENT) != 0);
        effectiveEnv = clonedEnv.data();
        patchedFlags |= CREATE_UNICODE_ENVIRONMENT;
    }

    BOOL ok = FALSE;
    DWORD createErr = 0;
    {
        ScopedBoolFlag inCreate(t_inCreateProcessHook, true);
        ScopedStripChildMitigationPolicy stripMitigation(patchedFlags, lpStartupInfo, false);
        ok = g_TrueCreateProcessA(
            lpApplicationName,
            lpCommandLine,
            lpProcessAttributes,
            lpThreadAttributes,
            bInheritHandles,
            patchedFlags,
            effectiveEnv,
            lpCurrentDirectory,
            stripMitigation.EffectiveStartupInfoA(),
            lpProcessInformation);
        if (!ok) createErr = GetLastError();
    }
    if (!ok) SetLastError(createErr);

    if (ok) {
        if (callerSuspended) {
            std::lock_guard<std::mutex> lock(g_pendingChildrenMutex);
            g_pendingChildren[lpProcessInformation->hThread] = PendingChildInfo{
                lpProcessInformation->dwProcessId,
                lpProcessInformation->dwThreadId};
        } else {
            InjectChildProcess(
                lpProcessInformation->hProcess,
                lpProcessInformation->hThread,
                lpProcessInformation->dwProcessId,
                lpProcessInformation->dwThreadId);
            SafeResumeThread(lpProcessInformation->hThread);
        }
    }
    return ok;
}

BOOL WINAPI HookedCreateProcessAsUserW(
    HANDLE hToken,
    LPCWSTR lpApplicationName,
    LPWSTR lpCommandLine,
    LPSECURITY_ATTRIBUTES lpProcessAttributes,
    LPSECURITY_ATTRIBUTES lpThreadAttributes,
    BOOL bInheritHandles,
    DWORD dwCreationFlags,
    LPVOID lpEnvironment,
    LPCWSTR lpCurrentDirectory,
    LPSTARTUPINFOW lpStartupInfo,
    LPPROCESS_INFORMATION lpProcessInformation) {
    uint32_t flags = SharedBridgeClient::GetEffectiveFlags();
    if (t_inCreateProcessHook || (flags & IPC::FLAG_INJECT_CHILDREN) == 0 || !lpProcessInformation) {
        return g_TrueCreateProcessAsUserW(
            hToken,
            lpApplicationName,
            lpCommandLine,
            lpProcessAttributes,
            lpThreadAttributes,
            bInheritHandles,
            dwCreationFlags,
            lpEnvironment,
            lpCurrentDirectory,
            lpStartupInfo,
            lpProcessInformation);
    }

    bool callerSuspended = (dwCreationFlags & CREATE_SUSPENDED) != 0;
    DWORD patchedFlags = (dwCreationFlags | CREATE_SUSPENDED) & ~CREATE_BREAKAWAY_FROM_JOB;

    std::vector<wchar_t> clonedEnv;
    LPVOID effectiveEnv = lpEnvironment;
    if (lpEnvironment) {
        clonedEnv = CloneEnvironmentWithAppProxy(lpEnvironment, (dwCreationFlags & CREATE_UNICODE_ENVIRONMENT) != 0);
        effectiveEnv = clonedEnv.data();
        patchedFlags |= CREATE_UNICODE_ENVIRONMENT;
    }

    BOOL ok = FALSE;
    DWORD createErr = 0;
    {
        ScopedBoolFlag inCreate(t_inCreateProcessHook, true);
        ScopedStripChildMitigationPolicy stripMitigation(patchedFlags, lpStartupInfo, true);
        ok = g_TrueCreateProcessAsUserW(
            hToken,
            lpApplicationName,
            lpCommandLine,
            lpProcessAttributes,
            lpThreadAttributes,
            bInheritHandles,
            patchedFlags,
            effectiveEnv,
            lpCurrentDirectory,
            stripMitigation.EffectiveStartupInfoW(),
            lpProcessInformation);
        if (!ok) createErr = GetLastError();
    }
    if (!ok) SetLastError(createErr);

    if (ok) {
        if (callerSuspended) {
            std::lock_guard<std::mutex> lock(g_pendingChildrenMutex);
            g_pendingChildren[lpProcessInformation->hThread] = PendingChildInfo{
                lpProcessInformation->dwProcessId,
                lpProcessInformation->dwThreadId};
        } else {
            InjectChildProcess(
                lpProcessInformation->hProcess,
                lpProcessInformation->hThread,
                lpProcessInformation->dwProcessId,
                lpProcessInformation->dwThreadId);
            SafeResumeThread(lpProcessInformation->hThread);
        }
    }
    return ok;
}

BOOL WINAPI HookedKbCreateProcessW(
    LPCWSTR lpApplicationName,
    LPWSTR lpCommandLine,
    LPSECURITY_ATTRIBUTES lpProcessAttributes,
    LPSECURITY_ATTRIBUTES lpThreadAttributes,
    BOOL bInheritHandles,
    DWORD dwCreationFlags,
    LPVOID lpEnvironment,
    LPCWSTR lpCurrentDirectory,
    LPSTARTUPINFOW lpStartupInfo,
    LPPROCESS_INFORMATION lpProcessInformation) {
    uint32_t flags = SharedBridgeClient::GetEffectiveFlags();
    if (t_inCreateProcessHook || (flags & IPC::FLAG_INJECT_CHILDREN) == 0 || !lpProcessInformation) {
        return g_TrueKbCreateProcessW(
            lpApplicationName, lpCommandLine, lpProcessAttributes, lpThreadAttributes,
            bInheritHandles, dwCreationFlags, lpEnvironment, lpCurrentDirectory,
            lpStartupInfo, lpProcessInformation);
    }

    bool callerSuspended = (dwCreationFlags & CREATE_SUSPENDED) != 0;
    DWORD patchedFlags = (dwCreationFlags | CREATE_SUSPENDED) & ~CREATE_BREAKAWAY_FROM_JOB;
    std::vector<wchar_t> clonedEnv;
    LPVOID effectiveEnv = lpEnvironment;
    if (lpEnvironment) {
        clonedEnv = CloneEnvironmentWithAppProxy(lpEnvironment, (dwCreationFlags & CREATE_UNICODE_ENVIRONMENT) != 0);
        effectiveEnv = clonedEnv.data();
        patchedFlags |= CREATE_UNICODE_ENVIRONMENT;
    }

    BOOL ok = FALSE;
    DWORD createErr = 0;
    {
        ScopedBoolFlag inCreate(t_inCreateProcessHook, true);
        ScopedStripChildMitigationPolicy stripMitigation(patchedFlags, lpStartupInfo, true);
        ok = g_TrueKbCreateProcessW(
            lpApplicationName, lpCommandLine, lpProcessAttributes, lpThreadAttributes,
            bInheritHandles, patchedFlags, effectiveEnv, lpCurrentDirectory,
            stripMitigation.EffectiveStartupInfoW(), lpProcessInformation);
        if (!ok) createErr = GetLastError();
    }
    if (!ok) SetLastError(createErr);

    if (ok) {
        if (callerSuspended) {
            std::lock_guard<std::mutex> lock(g_pendingChildrenMutex);
            g_pendingChildren[lpProcessInformation->hThread] = PendingChildInfo{
                lpProcessInformation->dwProcessId,
                lpProcessInformation->dwThreadId};
        } else {
            InjectChildProcess(
                lpProcessInformation->hProcess,
                lpProcessInformation->hThread,
                lpProcessInformation->dwProcessId,
                lpProcessInformation->dwThreadId);
            SafeResumeThread(lpProcessInformation->hThread);
        }
    }
    return ok;
}

BOOL WINAPI HookedKbCreateProcessA(
    LPCSTR lpApplicationName,
    LPSTR lpCommandLine,
    LPSECURITY_ATTRIBUTES lpProcessAttributes,
    LPSECURITY_ATTRIBUTES lpThreadAttributes,
    BOOL bInheritHandles,
    DWORD dwCreationFlags,
    LPVOID lpEnvironment,
    LPCSTR lpCurrentDirectory,
    LPSTARTUPINFOA lpStartupInfo,
    LPPROCESS_INFORMATION lpProcessInformation) {
    uint32_t flags = SharedBridgeClient::GetEffectiveFlags();
    if (t_inCreateProcessHook || (flags & IPC::FLAG_INJECT_CHILDREN) == 0 || !lpProcessInformation) {
        return g_TrueKbCreateProcessA(
            lpApplicationName, lpCommandLine, lpProcessAttributes, lpThreadAttributes,
            bInheritHandles, dwCreationFlags, lpEnvironment, lpCurrentDirectory,
            lpStartupInfo, lpProcessInformation);
    }

    bool callerSuspended = (dwCreationFlags & CREATE_SUSPENDED) != 0;
    DWORD patchedFlags = (dwCreationFlags | CREATE_SUSPENDED) & ~CREATE_BREAKAWAY_FROM_JOB;
    std::vector<wchar_t> clonedEnv;
    LPVOID effectiveEnv = lpEnvironment;
    if (lpEnvironment) {
        clonedEnv = CloneEnvironmentWithAppProxy(lpEnvironment, (dwCreationFlags & CREATE_UNICODE_ENVIRONMENT) != 0);
        effectiveEnv = clonedEnv.data();
        patchedFlags |= CREATE_UNICODE_ENVIRONMENT;
    }

    BOOL ok = FALSE;
    DWORD createErr = 0;
    {
        ScopedBoolFlag inCreate(t_inCreateProcessHook, true);
        ScopedStripChildMitigationPolicy stripMitigation(patchedFlags, lpStartupInfo, false);
        ok = g_TrueKbCreateProcessA(
            lpApplicationName, lpCommandLine, lpProcessAttributes, lpThreadAttributes,
            bInheritHandles, patchedFlags, effectiveEnv, lpCurrentDirectory,
            stripMitigation.EffectiveStartupInfoA(), lpProcessInformation);
        if (!ok) createErr = GetLastError();
    }
    if (!ok) SetLastError(createErr);

    if (ok) {
        if (callerSuspended) {
            std::lock_guard<std::mutex> lock(g_pendingChildrenMutex);
            g_pendingChildren[lpProcessInformation->hThread] = PendingChildInfo{
                lpProcessInformation->dwProcessId,
                lpProcessInformation->dwThreadId};
        } else {
            InjectChildProcess(
                lpProcessInformation->hProcess,
                lpProcessInformation->hThread,
                lpProcessInformation->dwProcessId,
                lpProcessInformation->dwThreadId);
            SafeResumeThread(lpProcessInformation->hThread);
        }
    }
    return ok;
}

DWORD WINAPI HookedResumeThread(HANDLE hThread) {
    PendingChildInfo child{};
    bool found = false;
    std::vector<std::pair<HANDLE, DWORD>> candidates;
    {
        std::lock_guard<std::mutex> lock(g_pendingChildrenMutex);
        if (g_pendingChildren.size() > 64) {
            candidates.reserve(g_pendingChildren.size());
            for (const auto& kv : g_pendingChildren) {
                candidates.emplace_back(kv.first, kv.second.pid);
            }
        }
        auto it = g_pendingChildren.find(hThread);
        if (it != g_pendingChildren.end()) {
            child = it->second;
            g_pendingChildren.erase(it);
            found = true;
        }
    }

    if (!candidates.empty()) {
        std::vector<std::pair<HANDLE, DWORD>> dead;
        for (const auto& cand : candidates) {
            DWORD exitCode = 0;
            HANDLE hCheck = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, cand.second);
            if (!hCheck) {
                dead.push_back(cand);
                continue;
            }
            bool alive = GetExitCodeProcess(hCheck, &exitCode) && exitCode == STILL_ACTIVE;
            CloseHandle(hCheck);
            if (!alive) {
                dead.push_back(cand);
            }
        }
        if (!dead.empty()) {
            std::lock_guard<std::mutex> lock(g_pendingChildrenMutex);
            for (const auto& d : dead) {
                auto pit = g_pendingChildren.find(d.first);
                if (pit != g_pendingChildren.end() && pit->second.pid == d.second) {
                    g_pendingChildren.erase(pit);
                }
            }
        }
    }

    if (found && child.pid != 0) {
        DWORD actualTid = GetThreadId(hThread);
        DWORD actualPid = GetProcessIdOfThread(hThread);
        if (actualTid != 0 && actualTid == child.tid && actualPid == child.pid) {
            HANDLE hProc = OpenProcess(
                PROCESS_VM_OPERATION | PROCESS_VM_WRITE |
                    PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
                FALSE,
                child.pid);
            if (hProc) {
                InjectChildProcess(hProc, hThread, child.pid, child.tid);
                CloseHandle(hProc);
            }
        }
    }

    return SafeResumeThread(hThread);
}

DWORD WINAPI HookedKbResumeThread(HANDLE hThread) {
    if (!t_inResumeThreadHook) {
        ScopedBoolFlag inResume(t_inResumeThreadHook, true);
        return HookedResumeThread(hThread);
    }
    return g_TrueKbResumeThread ? g_TrueKbResumeThread(hThread) : ::ResumeThread(hThread);
}

HMODULE WINAPI HookedLoadLibraryW(LPCWSTR lpLibFileName) {
    HMODULE mod = g_TrueLoadLibraryW(lpLibFileName);
    if (mod) {
        TryInstallLateHooks(true);
    }
    return mod;
}

HMODULE WINAPI HookedLoadLibraryExW(LPCWSTR lpLibFileName, HANDLE hFile, DWORD dwFlags) {
    HMODULE mod = g_TrueLoadLibraryExW(lpLibFileName, hFile, dwFlags);
    constexpr DWORD kDataOnlyFlags =
        LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE | LOAD_LIBRARY_AS_IMAGE_RESOURCE;
    if (mod && (dwFlags & kDataOnlyFlags) == 0) {
        TryInstallLateHooks(true);
    }
    return mod;
}

HMODULE WINAPI HookedLoadLibraryA(LPCSTR lpLibFileName) {
    HMODULE mod = g_TrueLoadLibraryA(lpLibFileName);
    if (mod) {
        TryInstallLateHooks(true);
    }
    return mod;
}

HMODULE WINAPI HookedLoadLibraryExA(LPCSTR lpLibFileName, HANDLE hFile, DWORD dwFlags) {
    HMODULE mod = g_TrueLoadLibraryExA(lpLibFileName, hFile, dwFlags);
    constexpr DWORD kDataOnlyFlags =
        LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE | LOAD_LIBRARY_AS_IMAGE_RESOURCE;
    if (mod && (dwFlags & kDataOnlyFlags) == 0) {
        TryInstallLateHooks(true);
    }
    return mod;
}

HMODULE WINAPI HookedKbLoadLibraryW(LPCWSTR lpLibFileName) {
    HMODULE mod = g_TrueKbLoadLibraryW(lpLibFileName);
    if (mod) {
        TryInstallLateHooks(true);
    }
    return mod;
}

HMODULE WINAPI HookedKbLoadLibraryExW(LPCWSTR lpLibFileName, HANDLE hFile, DWORD dwFlags) {
    HMODULE mod = g_TrueKbLoadLibraryExW(lpLibFileName, hFile, dwFlags);
    constexpr DWORD kDataOnlyFlags =
        LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE | LOAD_LIBRARY_AS_IMAGE_RESOURCE;
    if (mod && (dwFlags & kDataOnlyFlags) == 0) {
        TryInstallLateHooks(true);
    }
    return mod;
}

HMODULE WINAPI HookedKbLoadLibraryA(LPCSTR lpLibFileName) {
    HMODULE mod = g_TrueKbLoadLibraryA(lpLibFileName);
    if (mod) {
        TryInstallLateHooks(true);
    }
    return mod;
}

HMODULE WINAPI HookedKbLoadLibraryExA(LPCSTR lpLibFileName, HANDLE hFile, DWORD dwFlags) {
    HMODULE mod = g_TrueKbLoadLibraryExA(lpLibFileName, hFile, dwFlags);
    constexpr DWORD kDataOnlyFlags =
        LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE | LOAD_LIBRARY_AS_IMAGE_RESOURCE;
    if (mod && (dwFlags & kDataOnlyFlags) == 0) {
        TryInstallLateHooks(true);
    }
    return mod;
}

} // namespace

bool InstallProcessHooks() {
    HMODULE hKernel32 = GetModuleHandleW(L"kernel32.dll");
    HMODULE hKernelBase = GetModuleHandleW(L"kernelbase.dll");
    FARPROC pK32LoadLibW = hKernel32 ? GetProcAddress(hKernel32, "LoadLibraryW") : nullptr;
    FARPROC pK32LoadLibExW = hKernel32 ? GetProcAddress(hKernel32, "LoadLibraryExW") : nullptr;
    FARPROC pK32LoadLibA = hKernel32 ? GetProcAddress(hKernel32, "LoadLibraryA") : nullptr;
    FARPROC pK32LoadLibExA = hKernel32 ? GetProcAddress(hKernel32, "LoadLibraryExA") : nullptr;
    FARPROC pKbLoadLibW = hKernelBase ? GetProcAddress(hKernelBase, "LoadLibraryW") : nullptr;
    FARPROC pKbLoadLibExW = hKernelBase ? GetProcAddress(hKernelBase, "LoadLibraryExW") : nullptr;
    FARPROC pKbLoadLibA = hKernelBase ? GetProcAddress(hKernelBase, "LoadLibraryA") : nullptr;
    FARPROC pKbLoadLibExA = hKernelBase ? GetProcAddress(hKernelBase, "LoadLibraryExA") : nullptr;

    MH_CreateHookApi(L"kernel32", "CreateProcessW", &HookedCreateProcessW, reinterpret_cast<LPVOID*>(&g_TrueCreateProcessW));
    MH_CreateHookApi(L"kernel32", "CreateProcessA", &HookedCreateProcessA, reinterpret_cast<LPVOID*>(&g_TrueCreateProcessA));
    MH_CreateHookApi(L"kernel32", "ResumeThread", &HookedResumeThread, reinterpret_cast<LPVOID*>(&g_TrueResumeThread));
    MH_CreateHookApi(L"kernel32", "LoadLibraryW", &HookedLoadLibraryW, reinterpret_cast<LPVOID*>(&g_TrueLoadLibraryW));
    MH_CreateHookApi(L"kernel32", "LoadLibraryExW", &HookedLoadLibraryExW, reinterpret_cast<LPVOID*>(&g_TrueLoadLibraryExW));
    MH_CreateHookApi(L"kernel32", "LoadLibraryA", &HookedLoadLibraryA, reinterpret_cast<LPVOID*>(&g_TrueLoadLibraryA));
    MH_CreateHookApi(L"kernel32", "LoadLibraryExA", &HookedLoadLibraryExA, reinterpret_cast<LPVOID*>(&g_TrueLoadLibraryExA));

    if (hKernelBase) {
        FARPROC pK32CreateProcW = hKernel32 ? GetProcAddress(hKernel32, "CreateProcessW") : nullptr;
        FARPROC pK32CreateProcA = hKernel32 ? GetProcAddress(hKernel32, "CreateProcessA") : nullptr;
        FARPROC pK32ResumeThread = hKernel32 ? GetProcAddress(hKernel32, "ResumeThread") : nullptr;
        FARPROC pKbCreateProcW = GetProcAddress(hKernelBase, "CreateProcessW");
        FARPROC pKbCreateProcA = GetProcAddress(hKernelBase, "CreateProcessA");
        FARPROC pKbResumeThread = GetProcAddress(hKernelBase, "ResumeThread");

        if (pKbCreateProcW && pKbCreateProcW != pK32CreateProcW) {
            MH_CreateHookApi(L"kernelbase", "CreateProcessW", &HookedKbCreateProcessW, reinterpret_cast<LPVOID*>(&g_TrueKbCreateProcessW));
        }
        if (pKbCreateProcA && pKbCreateProcA != pK32CreateProcA) {
            MH_CreateHookApi(L"kernelbase", "CreateProcessA", &HookedKbCreateProcessA, reinterpret_cast<LPVOID*>(&g_TrueKbCreateProcessA));
        }
        if (pKbResumeThread && pKbResumeThread != pK32ResumeThread) {
            MH_CreateHookApi(L"kernelbase", "ResumeThread", &HookedKbResumeThread, reinterpret_cast<LPVOID*>(&g_TrueKbResumeThread));
        }
        if (pKbLoadLibW && pKbLoadLibW != pK32LoadLibW) {
            MH_CreateHookApi(L"kernelbase", "LoadLibraryW", &HookedKbLoadLibraryW, reinterpret_cast<LPVOID*>(&g_TrueKbLoadLibraryW));
        }
        if (pKbLoadLibExW && pKbLoadLibExW != pK32LoadLibExW) {
            MH_CreateHookApi(L"kernelbase", "LoadLibraryExW", &HookedKbLoadLibraryExW, reinterpret_cast<LPVOID*>(&g_TrueKbLoadLibraryExW));
        }
        if (pKbLoadLibA && pKbLoadLibA != pK32LoadLibA) {
            MH_CreateHookApi(L"kernelbase", "LoadLibraryA", &HookedKbLoadLibraryA, reinterpret_cast<LPVOID*>(&g_TrueKbLoadLibraryA));
        }
        if (pKbLoadLibExA && pKbLoadLibExA != pK32LoadLibExA) {
            MH_CreateHookApi(L"kernelbase", "LoadLibraryExA", &HookedKbLoadLibraryExA, reinterpret_cast<LPVOID*>(&g_TrueKbLoadLibraryExA));
        }
        if (GetProcAddress(hKernelBase, "CreateProcessAsUserW") != nullptr) {
            if (MH_CreateHookApi(
                    L"kernelbase",
                    "CreateProcessAsUserW",
                    &HookedCreateProcessAsUserW,
                    reinterpret_cast<LPVOID*>(&g_TrueCreateProcessAsUserW)) == MH_OK) {
                g_advapiHooksReady.store(true, std::memory_order_release);
            }
        }
    }
    return true;
}

void TryInstallLateHooks(bool enableImmediately) {
    if (g_shuttingDown.load(std::memory_order_acquire)) {
        return;
    }

    bool needWs2 = !g_netHooksReady.load(std::memory_order_acquire) ||
                   !g_dnsHooksReady.load(std::memory_order_acquire);
    bool needAdvapi = !g_advapiHooksReady.load(std::memory_order_acquire);
    bool ignoreSysProxy = ShouldIgnoreSystemProxy();
    bool needWinHttp = ignoreSysProxy && !g_winHttpHooksReady.load(std::memory_order_acquire);
    bool needWinInet = ignoreSysProxy && !g_winInetHooksReady.load(std::memory_order_acquire);
    if (!needWs2 && !needAdvapi && !needWinHttp && !needWinInet) {
        return;
    }

    bool ws2Loaded = needWs2 && (GetModuleHandleW(L"ws2_32.dll") != nullptr);
    bool advapiLoaded = needAdvapi && (GetModuleHandleW(L"advapi32.dll") != nullptr);
    bool winHttpLoaded = needWinHttp && (GetModuleHandleW(L"winhttp.dll") != nullptr);
    bool winInetLoaded = needWinInet && (GetModuleHandleW(L"wininet.dll") != nullptr);
    if (!ws2Loaded && !advapiLoaded && !winHttpLoaded && !winInetLoaded) {
        return;
    }

    std::lock_guard<std::mutex> lock(g_lateHookMutex);
    if (g_shuttingDown.load(std::memory_order_acquire)) {
        return;
    }

    bool needEnable = false;
    bool installedNet = false;
    bool installedDns = false;
    bool installedAdvapi = false;
    bool installedWinHttp = false;
    bool installedWinInet = false;

    if (!g_netHooksReady.load(std::memory_order_relaxed) && GetModuleHandleW(L"ws2_32.dll")) {
        if (InstallNetworkHooks()) {
            needEnable = true;
        }
        installedNet = true;
    }

    if (!g_dnsHooksReady.load(std::memory_order_relaxed) && GetModuleHandleW(L"ws2_32.dll")) {
        if (InstallDnsHooks()) {
            needEnable = true;
        }
        installedDns = true;
    }

    if (!g_advapiHooksReady.load(std::memory_order_relaxed) && GetModuleHandleW(L"advapi32.dll")) {
        MH_STATUS st = MH_CreateHookApi(
            L"advapi32",
            "CreateProcessAsUserW",
            &HookedCreateProcessAsUserW,
            reinterpret_cast<LPVOID*>(&g_TrueCreateProcessAsUserW));
        if (st == MH_OK) {
            needEnable = true;
        }
        installedAdvapi = true;
    }

    if (ignoreSysProxy && !g_winHttpHooksReady.load(std::memory_order_relaxed) && GetModuleHandleW(L"winhttp.dll")) {
        if (InstallWinHttpHooks()) {
            needEnable = true;
        }
        installedWinHttp = true;
    }

    if (ignoreSysProxy && !g_winInetHooksReady.load(std::memory_order_relaxed) && GetModuleHandleW(L"wininet.dll")) {
        if (InstallWinInetHooks()) {
            needEnable = true;
        }
        installedWinInet = true;
    }

    if (enableImmediately && needEnable) {
        MH_EnableHook(MH_ALL_HOOKS);
    }

    if (installedNet) g_netHooksReady.store(true, std::memory_order_release);
    if (installedDns) g_dnsHooksReady.store(true, std::memory_order_release);
    if (installedAdvapi) g_advapiHooksReady.store(true, std::memory_order_release);
    if (installedWinHttp) g_winHttpHooksReady.store(true, std::memory_order_release);
    if (installedWinInet) g_winInetHooksReady.store(true, std::memory_order_release);
}

void CleanupProcessHooks() {
    std::lock_guard<std::mutex> lock(g_pendingChildrenMutex);
    g_pendingChildren.clear();
}

} // namespace AppProxy::Hook
