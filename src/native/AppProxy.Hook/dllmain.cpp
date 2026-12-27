#include "HookContext.h"
#include "SharedBridgeClient.h"
#include <MinHook.h>

#include <cstdlib>
#include <string>

namespace AppProxy::Hook {

namespace {

struct NtProcessBasicInfoShort {
    LONG ExitStatus;
    PVOID PebBaseAddress;
    ULONG_PTR AffinityMask;
    LONG BasePriority;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR InheritedFromUniqueProcessId;
};

using FnNtQueryInformationProcess = LONG(NTAPI*)(HANDLE, UINT, PVOID, ULONG, PULONG);

uint32_t QueryParentPid() {
    auto fn = reinterpret_cast<FnNtQueryInformationProcess>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess"));
    if (!fn) return 0;
    NtProcessBasicInfoShort pbi{};
    ULONG len = 0;
    if (fn(GetCurrentProcess(), 0, &pbi, sizeof(pbi), &len) == 0) {
        return static_cast<uint32_t>(pbi.InheritedFromUniqueProcessId);
    }
    return 0;
}

uint32_t ReadEnvUInt32(const wchar_t* name) {
    wchar_t buf[64]{};
    DWORD n = GetEnvironmentVariableW(name, buf, 64);
    if (n == 0 || n >= 64) return 0;
    return static_cast<uint32_t>(std::wcstoul(buf, nullptr, 10));
}

std::wstring GetModulePathDynamic(HMODULE hMod) {
    size_t cap = 512;
    while (cap <= 32768) {
        std::wstring buf(cap, L'\0');
        DWORD len = GetModuleFileNameW(hMod, buf.data(), static_cast<DWORD>(buf.size()));
        if (len == 0) return {};
        if (len < buf.size() - 1) {
            buf.resize(len);
            return buf;
        }
        cap *= 2;
    }
    return {};
}

std::wstring GetEnvVarDynamic(const wchar_t* name) {
    DWORD needed = GetEnvironmentVariableW(name, nullptr, 0);
    if (needed == 0 || needed > 32768) return {};
    std::wstring buf(needed, L'\0');
    DWORD len = GetEnvironmentVariableW(name, buf.data(), needed);
    if (len == 0 || len >= needed) return {};
    buf.resize(len);
    return buf;
}

void InitializeRuntimeConfig(HMODULE hSelfModule) {
    g_config.bridgePid = ReadEnvUInt32(L"APPPROXY_BRIDGE_PID");
    g_config.sessionId = ReadEnvUInt32(L"APPPROXY_SESSION_ID");
    g_config.flags = ReadEnvUInt32(L"APPPROXY_FLAGS");
    g_config.currentPid = GetCurrentProcessId();
    g_config.parentPid = QueryParentPid();

    if (hSelfModule) {
        std::wstring full = GetModulePathDynamic(hSelfModule);
        if (!full.empty()) {
            size_t slash = full.find_last_of(L"\\/");
            if (slash != std::wstring::npos) {
                g_config.selfDir = full.substr(0, slash);
            }
        }
    }
    if (g_config.selfDir.empty()) {
        g_config.selfDir = GetEnvVarDynamic(L"APPPROXY_SELF_DIR");
    }

    std::wstring exeFull = GetModulePathDynamic(nullptr);
    if (!exeFull.empty()) {
        size_t slash = exeFull.find_last_of(L"\\/");
        std::wstring base = (slash != std::wstring::npos) ? exeFull.substr(slash + 1) : exeFull;
        g_config.processName = WideToUtf8(base.c_str());
    } else {
        g_config.processName = "unknown.exe";
    }
}

} // namespace

} // namespace AppProxy::Hook

BOOL APIENTRY DllMain(HMODULE hModule, DWORD ulReasonForCall, LPVOID lpReserved) {
    using namespace AppProxy::Hook;

    if (ulReasonForCall == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hModule);
        // Pin the hook DLL so FreeLibrary cannot unload it underneath hook trampolines or the log worker thread.
        HMODULE pinnedModule = nullptr;
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
            reinterpret_cast<LPCWSTR>(&DllMain),
            &pinnedModule);
        InitializeRuntimeConfig(hModule);

        if (ShouldIgnoreSystemProxy()) {
            SanitizeProcessProxyEnv();
        }

        if (MH_Initialize() == MH_OK) {
            InstallProcessHooks();
            if (ShouldIgnoreSystemProxy()) {
                InstallRegistryHooks();
            }
            TryInstallLateHooks(false);
            MH_EnableHook(MH_ALL_HOOKS);

            if (g_config.bridgePid != 0) {
                std::string detail = "Hook DLL attached (" + std::string(CurrentArchString());
                if (ShouldIgnoreSystemProxy()) {
                    detail += ", system-proxy-isolated";
                }
                detail += ")";
                SharedBridgeClient::EmitLogEvent("Injected", detail);
            }
        }
    } else if (ulReasonForCall == DLL_PROCESS_DETACH) {
        bool terminating = (lpReserved != nullptr);
        SharedBridgeClient::Shutdown(terminating);
        if (!terminating) {
            CleanupProcessHooks();
            MH_DisableHook(MH_ALL_HOOKS);
            MH_Uninitialize();
        }
    }
    return TRUE;
}
