#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include "ipc_server.h"
#include "lua_host.h"
#include "version_proxy.h"

namespace {

HMODULE g_self = nullptr;
HANDLE g_stop = nullptr;
HANDLE g_worker = nullptr;
HANDLE g_pipeThread = nullptr;

DWORD WINAPI Worker(LPVOID) {
    LuaHost_Init(g_self);
    g_pipeThread = CreateThread(nullptr, 0, Ipc_Thread, nullptr, 0, nullptr);
    WaitForSingleObject(g_stop, INFINITE);
    Ipc_Stop();
    if (g_pipeThread) {
        WaitForSingleObject(g_pipeThread, 5000);
        CloseHandle(g_pipeThread);
        g_pipeThread = nullptr;
    }
    LuaHost_Shutdown();
    return 0;
}

} // namespace

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID reserved) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(instance);
        g_self = instance;
        VersionProxy_Init();
        g_stop = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        Ipc_SetRuntime(instance, g_stop);
        g_worker = CreateThread(nullptr, 0, Worker, nullptr, 0, nullptr);
    } else if (reason == DLL_PROCESS_DETACH && reserved == nullptr) {
        if (g_stop)
            SetEvent(g_stop);
        Ipc_Stop();
        if (g_worker) {
            WaitForSingleObject(g_worker, 5000);
            CloseHandle(g_worker);
            g_worker = nullptr;
        }
        if (g_stop) {
            CloseHandle(g_stop);
            g_stop = nullptr;
        }
    }
    return TRUE;
}
