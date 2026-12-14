#include "version_proxy.h"

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

extern "C" {

void VersionStubNull();

void* g_verSlots[17] = {
    reinterpret_cast<void*>(&VersionStubNull),
    reinterpret_cast<void*>(&VersionStubNull),
    reinterpret_cast<void*>(&VersionStubNull),
    reinterpret_cast<void*>(&VersionStubNull),
    reinterpret_cast<void*>(&VersionStubNull),
    reinterpret_cast<void*>(&VersionStubNull),
    reinterpret_cast<void*>(&VersionStubNull),
    reinterpret_cast<void*>(&VersionStubNull),
    reinterpret_cast<void*>(&VersionStubNull),
    reinterpret_cast<void*>(&VersionStubNull),
    reinterpret_cast<void*>(&VersionStubNull),
    reinterpret_cast<void*>(&VersionStubNull),
    reinterpret_cast<void*>(&VersionStubNull),
    reinterpret_cast<void*>(&VersionStubNull),
    reinterpret_cast<void*>(&VersionStubNull),
    reinterpret_cast<void*>(&VersionStubNull),
    reinterpret_cast<void*>(&VersionStubNull),
};

} // extern "C"

namespace {

const char* const kExportNames[17] = {
    "GetFileVersionInfoA",
    "GetFileVersionInfoByHandle",
    "GetFileVersionInfoExA",
    "GetFileVersionInfoExW",
    "GetFileVersionInfoSizeA",
    "GetFileVersionInfoSizeExA",
    "GetFileVersionInfoSizeExW",
    "GetFileVersionInfoSizeW",
    "GetFileVersionInfoW",
    "VerFindFileA",
    "VerFindFileW",
    "VerInstallFileA",
    "VerInstallFileW",
    "VerLanguageNameA",
    "VerLanguageNameW",
    "VerQueryValueA",
    "VerQueryValueW",
};

} // namespace

void VersionProxy_Init() {
    for (int i = 0; i < 17; ++i)
        g_verSlots[i] = reinterpret_cast<void*>(&VersionStubNull);

    wchar_t path[MAX_PATH]{};
    UINT n = GetSystemDirectoryW(path, MAX_PATH);
    if (n == 0 || n + 13 >= MAX_PATH)
        return;
    if (path[n - 1] != L'\\')
        lstrcatW(path, L"\\");
    lstrcatW(path, L"version.dll");

    HMODULE mod = LoadLibraryW(path);
    if (!mod)
        return;

    for (int i = 0; i < 17; ++i) {
        FARPROC fn = GetProcAddress(mod, kExportNames[i]);
        g_verSlots[i] = fn ? reinterpret_cast<void*>(fn) : reinterpret_cast<void*>(&VersionStubNull);
    }
}
