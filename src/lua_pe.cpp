#include "lua_pe.h"

#include "lua_mem_utils.h"

#include <tlhelp32.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>
#include <vector>

namespace {

LuaApi g_api{};
std::mutex g_allocMu;
std::vector<void*> g_trackedAllocs;

void TrackAlloc(void* p) {
    if (!p) return;
    std::lock_guard<std::mutex> lock(g_allocMu);
    g_trackedAllocs.push_back(p);
}

bool UntrackAlloc(void* p) {
    std::lock_guard<std::mutex> lock(g_allocMu);
    auto it = std::find(g_trackedAllocs.begin(), g_trackedAllocs.end(), p);
    if (it != g_trackedAllocs.end()) {
        g_trackedAllocs.erase(it);
        return true;
    }
    return false;
}

bool GetNtHeaders(std::uintptr_t modBase, IMAGE_DOS_HEADER& dos, IMAGE_NT_HEADERS64& nt) {
    if (!Mem_SafeRead(modBase, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE)
        return false;
    if (dos.e_lfanew <= 0 || dos.e_lfanew > 0x100000)
        return false;
    if (!Mem_SafeRead(modBase + static_cast<std::uintptr_t>(dos.e_lfanew), &nt, sizeof(nt)))
        return false;
    return nt.Signature == IMAGE_NT_SIGNATURE;
}

std::string DemangleMsvcName(const std::string& raw) {
    // Handles common MSVC RTTI strings like .?AVExampleClass@@ or .?AVInner@Outer@@
    if (raw.size() < 6 || raw[0] != '.' || raw[1] != '?' || raw[2] != 'A')
        return raw;
    std::size_t pos = 4; // skip .?AV / .?AU
    std::vector<std::string> parts;
    while (pos < raw.size()) {
        if (raw[pos] == '@') {
            if (pos + 1 < raw.size() && raw[pos + 1] == '@')
                break;
            ++pos;
            continue;
        }
        std::size_t nextAt = raw.find('@', pos);
        if (nextAt == std::string::npos)
            break;
        parts.push_back(raw.substr(pos, nextAt - pos));
        pos = nextAt + 1;
    }
    if (parts.empty())
        return raw;
    std::string out;
    for (std::size_t i = parts.size(); i > 0; --i) {
        if (!out.empty())
            out += "::";
        out += parts[i - 1];
    }
    return out;
}

std::string ReadCStringSafe(std::uintptr_t addr, std::size_t maxLen) {
    std::string s;
    for (std::size_t i = 0; i < maxLen; ++i) {
        char ch = 0;
        if (!Mem_SafeRead(addr + i, &ch, 1) || ch == '\0')
            break;
        s.push_back(ch);
    }
    return s;
}

int LuaGetModuleInfo(lua_State* L) {
    std::string name;
    if (g_api.gettop(L) >= 1 && g_api.type(L, 1) == kLuaTString) {
        std::size_t len = 0;
        const char* s = g_api.tolstring(L, 1, &len);
        if (s) name.assign(s, len);
    }
    MemModInfo m;
    if (!Mem_FindModuleByName(name, m)) {
        g_api.pushnil(L);
        return 1;
    }
    g_api.createtable(L, 0, 4);
    g_api.pushlstring(L, m.name.data(), m.name.size());
    g_api.setfield(L, -2, "name");
    g_api.pushlstring(L, m.path.data(), m.path.size());
    g_api.setfield(L, -2, "path");
    g_api.pushinteger(L, static_cast<long long>(m.base));
    g_api.setfield(L, -2, "base");
    g_api.pushinteger(L, static_cast<long long>(m.size));
    g_api.setfield(L, -2, "size");
    return 1;
}

int LuaGetPointerModule(lua_State* L) {
    std::uintptr_t addr = 0;
    if (!Mem_GetAddressArg(g_api, L, 1, addr)) {
        g_api.pushnil(L);
        return 1;
    }
    MemModInfo m;
    if (!Mem_FindModuleByAddr(addr, m)) {
        g_api.pushnil(L);
        return 1;
    }
    g_api.createtable(L, 0, 4);
    g_api.pushlstring(L, m.name.data(), m.name.size());
    g_api.setfield(L, -2, "module");
    g_api.pushinteger(L, static_cast<long long>(m.base));
    g_api.setfield(L, -2, "base");
    g_api.pushinteger(L, static_cast<long long>(addr - m.base));
    g_api.setfield(L, -2, "offset");
    char fmt[320]{};
    _snprintf_s(fmt, sizeof(fmt), _TRUNCATE, "%s+0x%llX", m.name.c_str(),
                static_cast<unsigned long long>(addr - m.base));
    g_api.pushstring(L, fmt);
    g_api.setfield(L, -2, "formatted");
    return 1;
}

int LuaGetModuleSections(lua_State* L) {
    std::string name;
    if (g_api.gettop(L) >= 1 && g_api.type(L, 1) == kLuaTString) {
        std::size_t len = 0;
        const char* s = g_api.tolstring(L, 1, &len);
        if (s) name.assign(s, len);
    }
    MemModInfo m;
    if (!Mem_FindModuleByName(name, m)) {
        g_api.pushnil(L);
        return 1;
    }

    IMAGE_DOS_HEADER dos{};
    IMAGE_NT_HEADERS64 nt{};
    if (!GetNtHeaders(m.base, dos, nt)) {
        g_api.pushnil(L);
        return 1;
    }

    const std::uintptr_t secStart = m.base + static_cast<std::uintptr_t>(dos.e_lfanew) +
                                    FIELD_OFFSET(IMAGE_NT_HEADERS64, OptionalHeader) +
                                    nt.FileHeader.SizeOfOptionalHeader;
    const std::size_t cnt = nt.FileHeader.NumberOfSections;

    g_api.createtable(L, static_cast<int>(cnt), 0);
    for (std::size_t i = 0; i < cnt; ++i) {
        IMAGE_SECTION_HEADER sh{};
        if (!Mem_SafeRead(secStart + i * sizeof(IMAGE_SECTION_HEADER), &sh, sizeof(sh)))
            break;

        char sname[9]{};
        std::memcpy(sname, sh.Name, 8);
        const std::uint32_t vsize = sh.Misc.VirtualSize ? sh.Misc.VirtualSize : sh.SizeOfRawData;

        g_api.createtable(L, 0, 7);
        g_api.pushstring(L, sname);
        g_api.setfield(L, -2, "name");
        g_api.pushinteger(L, static_cast<long long>(m.base + sh.VirtualAddress));
        g_api.setfield(L, -2, "base");
        g_api.pushinteger(L, static_cast<long long>(sh.VirtualAddress));
        g_api.setfield(L, -2, "rva");
        g_api.pushinteger(L, static_cast<long long>(vsize));
        g_api.setfield(L, -2, "size");
        g_api.pushinteger(L, static_cast<long long>(sh.Characteristics));
        g_api.setfield(L, -2, "characteristics");
        g_api.pushboolean(L, (sh.Characteristics & IMAGE_SCN_MEM_EXECUTE) ? 1 : 0);
        g_api.setfield(L, -2, "exec");
        g_api.pushboolean(L, (sh.Characteristics & IMAGE_SCN_MEM_WRITE) ? 1 : 0);
        g_api.setfield(L, -2, "write");
        g_api.rawseti(L, -2, static_cast<long long>(i + 1));
    }
    return 1;
}

int LuaEnumExports(lua_State* L) {
    std::string name;
    if (g_api.gettop(L) >= 1 && g_api.type(L, 1) == kLuaTString) {
        std::size_t len = 0;
        const char* s = g_api.tolstring(L, 1, &len);
        if (s) name.assign(s, len);
    }
    MemModInfo m;
    if (!Mem_FindModuleByName(name, m)) {
        g_api.pushnil(L);
        return 1;
    }

    IMAGE_DOS_HEADER dos{};
    IMAGE_NT_HEADERS64 nt{};
    if (!GetNtHeaders(m.base, dos, nt)) {
        g_api.pushnil(L);
        return 1;
    }

    const auto& dir = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (dir.VirtualAddress == 0 || dir.Size == 0) {
        g_api.createtable(L, 0, 0);
        return 1;
    }

    IMAGE_EXPORT_DIRECTORY exp{};
    if (!Mem_SafeRead(m.base + dir.VirtualAddress, &exp, sizeof(exp))) {
        g_api.pushnil(L);
        return 1;
    }

    g_api.createtable(L, static_cast<int>(exp.NumberOfNames), 0);
    int outIdx = 1;
    for (DWORD i = 0; i < exp.NumberOfNames; ++i) {
        DWORD nameRva = 0;
        WORD ordIdx = 0;
        DWORD fnRva = 0;
        if (!Mem_SafeRead(m.base + exp.AddressOfNames + i * 4, &nameRva, 4) ||
            !Mem_SafeRead(m.base + exp.AddressOfNameOrdinals + i * 2, &ordIdx, 2) ||
            !Mem_SafeRead(m.base + exp.AddressOfFunctions + ordIdx * 4, &fnRva, 4))
            continue;

        std::string fnName = ReadCStringSafe(m.base + nameRva, 256);
        g_api.createtable(L, 0, 4);
        g_api.pushlstring(L, fnName.data(), fnName.size());
        g_api.setfield(L, -2, "name");
        g_api.pushinteger(L, static_cast<long long>(exp.Base + ordIdx));
        g_api.setfield(L, -2, "ordinal");
        g_api.pushinteger(L, static_cast<long long>(fnRva));
        g_api.setfield(L, -2, "rva");
        g_api.pushinteger(L, static_cast<long long>(m.base + fnRva));
        g_api.setfield(L, -2, "addr");
        g_api.rawseti(L, -2, outIdx++);
    }
    return 1;
}

int LuaEnumImports(lua_State* L) {
    std::string name;
    if (g_api.gettop(L) >= 1 && g_api.type(L, 1) == kLuaTString) {
        std::size_t len = 0;
        const char* s = g_api.tolstring(L, 1, &len);
        if (s) name.assign(s, len);
    }
    MemModInfo m;
    if (!Mem_FindModuleByName(name, m)) {
        g_api.pushnil(L);
        return 1;
    }

    IMAGE_DOS_HEADER dos{};
    IMAGE_NT_HEADERS64 nt{};
    if (!GetNtHeaders(m.base, dos, nt)) {
        g_api.pushnil(L);
        return 1;
    }

    const auto& dir = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (dir.VirtualAddress == 0 || dir.Size == 0) {
        g_api.createtable(L, 0, 0);
        return 1;
    }

    g_api.createtable(L, 0, 0);
    int outIdx = 1;
    for (std::size_t dIdx = 0; dIdx < 512; ++dIdx) {
        IMAGE_IMPORT_DESCRIPTOR desc{};
        if (!Mem_SafeRead(m.base + dir.VirtualAddress + dIdx * sizeof(desc), &desc, sizeof(desc)))
            break;
        if (desc.Name == 0 || desc.FirstThunk == 0)
            break;

        const std::string dllName = ReadCStringSafe(m.base + desc.Name, 256);
        const DWORD origThunkRva = desc.OriginalFirstThunk ? desc.OriginalFirstThunk : desc.FirstThunk;

        for (std::size_t tIdx = 0; tIdx < 4096; ++tIdx) {
            std::uint64_t origData = 0;
            std::uint64_t funcAddr = 0;
            const std::uintptr_t iatSlot = m.base + desc.FirstThunk + tIdx * 8;
            if (!Mem_SafeRead(m.base + origThunkRva + tIdx * 8, &origData, 8) || origData == 0)
                break;
            Mem_SafeRead(iatSlot, &funcAddr, 8);

            std::string fnName;
            if (origData & IMAGE_ORDINAL_FLAG64) {
                char obuf[32]{};
                _snprintf_s(obuf, sizeof(obuf), _TRUNCATE, "#%llu",
                            static_cast<unsigned long long>(origData & 0xFFFFu));
                fnName = obuf;
            } else {
                fnName = ReadCStringSafe(m.base + static_cast<std::uintptr_t>(origData) + 2, 256);
            }

            g_api.createtable(L, 0, 4);
            g_api.pushlstring(L, dllName.data(), dllName.size());
            g_api.setfield(L, -2, "module");
            g_api.pushlstring(L, fnName.data(), fnName.size());
            g_api.setfield(L, -2, "name");
            g_api.pushinteger(L, static_cast<long long>(iatSlot));
            g_api.setfield(L, -2, "iatAddr");
            g_api.pushinteger(L, static_cast<long long>(funcAddr));
            g_api.setfield(L, -2, "funcAddr");
            g_api.rawseti(L, -2, outIdx++);
        }
    }
    return 1;
}

struct RttiLocator {
    std::uint32_t signature;
    std::uint32_t offset;
    std::uint32_t cdOffset;
    std::uint32_t pTypeDescriptor;
    std::uint32_t pClassDescriptor;
    std::uint32_t pSelf;
};

bool TryParseRttiAtVtable(std::uintptr_t vtableAddr, std::string& rawName, std::string& demangled) {
    std::uintptr_t colAddr = 0;
    if (!Mem_SafeRead(vtableAddr - sizeof(std::uintptr_t), &colAddr, sizeof(colAddr)) || colAddr == 0)
        return false;
    RttiLocator col{};
    if (!Mem_SafeRead(colAddr, &col, sizeof(col)) || col.signature != 1)
        return false;
    const std::uintptr_t modBase = colAddr - col.pSelf;
    const std::uintptr_t tdAddr = modBase + col.pTypeDescriptor;
    rawName = ReadCStringSafe(tdAddr + 16, 256);
    if (rawName.size() < 4 || rawName[0] != '.' || rawName[1] != '?')
        return false;
    demangled = DemangleMsvcName(rawName);
    return true;
}

int LuaParseRtti(lua_State* L) {
    std::uintptr_t addr = 0;
    if (!Mem_GetAddressArg(g_api, L, 1, addr)) {
        g_api.pushnil(L);
        return 1;
    }

    std::uintptr_t vtable = addr;
    std::string raw, dem;
    if (!TryParseRttiAtVtable(vtable, raw, dem)) {
        std::uintptr_t maybeVtable = 0;
        if (!Mem_SafeRead(addr, &maybeVtable, sizeof(maybeVtable)) || maybeVtable == 0 ||
            !TryParseRttiAtVtable(maybeVtable, raw, dem)) {
            g_api.pushnil(L);
            return 1;
        }
        vtable = maybeVtable;
    }

    g_api.createtable(L, 0, 3);
    g_api.pushlstring(L, dem.data(), dem.size());
    g_api.setfield(L, -2, "name");
    g_api.pushlstring(L, raw.data(), raw.size());
    g_api.setfield(L, -2, "rawName");
    g_api.pushinteger(L, static_cast<long long>(vtable));
    g_api.setfield(L, -2, "vtable");
    return 1;
}

bool IsExecAddr(std::uintptr_t p) {
    if (p < 0x10000u)
        return false;
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(reinterpret_cast<LPCVOID>(p), &mbi, sizeof(mbi)) == 0)
        return false;
    return mbi.State == MEM_COMMIT && Mem_IsExecProtect(mbi.Protect);
}

int LuaDumpVTable(lua_State* L) {
    std::uintptr_t addr = 0;
    if (!Mem_GetAddressArg(g_api, L, 1, addr)) {
        g_api.createtable(L, 0, 0);
        g_api.pushstring(L, "invalid address");
        return 2;
    }
    std::size_t maxEntries = 256;
    if (g_api.gettop(L) >= 2 && g_api.type(L, 2) == kLuaTNumber) {
        int ok = 0;
        long long m = g_api.tointegerx(L, 2, &ok);
        if (ok && m > 0 && m <= 2048)
            maxEntries = static_cast<std::size_t>(m);
    }

    std::uintptr_t vtable = addr;
    std::uintptr_t slot0 = 0;
    if (!Mem_SafeRead(vtable, &slot0, sizeof(slot0)) || !IsExecAddr(slot0)) {
        if (Mem_SafeRead(slot0, &slot0, sizeof(slot0)) && IsExecAddr(slot0)) {
            Mem_SafeRead(addr, &vtable, sizeof(vtable));
        } else {
            g_api.createtable(L, 0, 0);
            g_api.pushstring(L, "not a valid vtable");
            return 2;
        }
    }

    g_api.createtable(L, 0, 0);
    for (std::size_t i = 0; i < maxEntries; ++i) {
        std::uintptr_t fn = 0;
        if (!Mem_SafeRead(vtable + i * sizeof(std::uintptr_t), &fn, sizeof(fn)) || !IsExecAddr(fn))
            break;

        g_api.createtable(L, 0, 5);
        g_api.pushinteger(L, static_cast<long long>(i));
        g_api.setfield(L, -2, "index");
        g_api.pushinteger(L, static_cast<long long>(i * sizeof(std::uintptr_t)));
        g_api.setfield(L, -2, "offset");
        g_api.pushinteger(L, static_cast<long long>(fn));
        g_api.setfield(L, -2, "addr");

        MemModInfo m;
        if (Mem_FindModuleByAddr(fn, m)) {
            g_api.pushlstring(L, m.name.data(), m.name.size());
            g_api.setfield(L, -2, "module");
            g_api.pushinteger(L, static_cast<long long>(fn - m.base));
            g_api.setfield(L, -2, "moduleOffset");
        }
        g_api.rawseti(L, -2, static_cast<long long>(i + 1));
    }
    return 1;
}

int LuaAllocMem(lua_State* L) {
    int ok = 0;
    long long sz = g_api.tointegerx(L, 1, &ok);
    if (!ok || sz <= 0) {
        g_api.pushnil(L);
        return 1;
    }
    std::uintptr_t pref = 0;
    if (g_api.gettop(L) >= 2 && g_api.type(L, 2) != kLuaTNil)
        Mem_GetAddressArg(g_api, L, 2, pref);

    DWORD prot = PAGE_EXECUTE_READWRITE;
    if (g_api.gettop(L) >= 3 && g_api.type(L, 3) == kLuaTNumber) {
        int okp = 0;
        long long p = g_api.tointegerx(L, 3, &okp);
        if (okp && p != 0)
            prot = static_cast<DWORD>(p);
    }

    void* p = VirtualAlloc(reinterpret_cast<void*>(pref), static_cast<std::size_t>(sz),
                           MEM_COMMIT | MEM_RESERVE, prot);
    if (!p && pref != 0)
        p = VirtualAlloc(nullptr, static_cast<std::size_t>(sz), MEM_COMMIT | MEM_RESERVE, prot);
    if (!p) {
        g_api.pushnil(L);
        return 1;
    }
    TrackAlloc(p);
    g_api.pushinteger(L, static_cast<long long>(reinterpret_cast<std::uintptr_t>(p)));
    return 1;
}

int LuaFreeMem(lua_State* L) {
    std::uintptr_t addr = 0;
    if (!Mem_GetAddressArg(g_api, L, 1, addr) || addr == 0) {
        g_api.pushboolean(L, 0);
        return 1;
    }
    void* p = reinterpret_cast<void*>(addr);
    UntrackAlloc(p);
    g_api.pushboolean(L, VirtualFree(p, 0, MEM_RELEASE) ? 1 : 0);
    return 1;
}

int LuaVirtualProtect(lua_State* L) {
    std::uintptr_t addr = 0;
    if (!Mem_GetAddressArg(g_api, L, 1, addr)) {
        g_api.pushnil(L);
        return 1;
    }
    int ok1 = 0, ok2 = 0;
    long long sz = g_api.tointegerx(L, 2, &ok1);
    long long prot = g_api.tointegerx(L, 3, &ok2);
    if (!ok1 || !ok2 || sz <= 0) {
        g_api.pushnil(L);
        return 1;
    }
    DWORD oldProt = 0;
    if (!VirtualProtect(reinterpret_cast<void*>(addr), static_cast<std::size_t>(sz),
                        static_cast<DWORD>(prot), &oldProt)) {
        g_api.pushnil(L);
        return 1;
    }
    g_api.pushinteger(L, static_cast<long long>(oldProt));
    return 1;
}

int LuaCreateThread(lua_State* L) {
    std::uintptr_t startAddr = 0;
    if (!Mem_GetAddressArg(g_api, L, 1, startAddr) || startAddr == 0) {
        g_api.pushnil(L);
        return 1;
    }
    std::uintptr_t param = 0;
    if (g_api.gettop(L) >= 2 && g_api.type(L, 2) != kLuaTNil)
        Mem_GetAddressArg(g_api, L, 2, param);

    DWORD tid = 0;
    HANDLE th = CreateThread(nullptr, 0, reinterpret_cast<LPTHREAD_START_ROUTINE>(startAddr),
                             reinterpret_cast<void*>(param), 0, &tid);
    if (!th) {
        g_api.pushnil(L);
        return 1;
    }
    CloseHandle(th);
    g_api.pushinteger(L, static_cast<long long>(tid));
    return 1;
}

int LuaEnumThreads(lua_State* L) {
    const DWORD pid = GetCurrentProcessId();
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        g_api.pushnil(L);
        return 1;
    }

    g_api.createtable(L, 0, 0);
    THREADENTRY32 te{};
    te.dwSize = sizeof(te);
    int idx = 1;
    if (Thread32First(snap, &te)) {
        do {
            if (te.th32OwnerProcessID == pid) {
                g_api.createtable(L, 0, 2);
                g_api.pushinteger(L, static_cast<long long>(te.th32ThreadID));
                g_api.setfield(L, -2, "tid");
                g_api.pushinteger(L, static_cast<long long>(te.tpBasePri));
                g_api.setfield(L, -2, "priority");
                g_api.rawseti(L, -2, idx++);
            }
        } while (Thread32Next(snap, &te));
    }
    CloseHandle(snap);
    return 1;
}

int LuaGetMainThreadId(lua_State* L) {
    const DWORD pid = GetCurrentProcessId();
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        g_api.pushnil(L);
        return 1;
    }
    DWORD bestTid = 0;
    ULONGLONG oldestTime = ~0ULL;
    THREADENTRY32 te{};
    te.dwSize = sizeof(te);
    if (Thread32First(snap, &te)) {
        do {
            if (te.th32OwnerProcessID != pid)
                continue;
            HANDLE th = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, te.th32ThreadID);
            if (th) {
                FILETIME ct{}, et{}, kt{}, ut{};
                if (GetThreadTimes(th, &ct, &et, &kt, &ut)) {
                    const ULONGLONG t = (static_cast<ULONGLONG>(ct.dwHighDateTime) << 32) | ct.dwLowDateTime;
                    if (t < oldestTime) {
                        oldestTime = t;
                        bestTid = te.th32ThreadID;
                    }
                }
                CloseHandle(th);
            } else if (bestTid == 0) {
                bestTid = te.th32ThreadID;
            }
        } while (Thread32Next(snap, &te));
    }
    CloseHandle(snap);
    if (bestTid == 0) {
        g_api.pushnil(L);
        return 1;
    }
    g_api.pushinteger(L, static_cast<long long>(bestTid));
    return 1;
}

using FnRtlLookupFunctionEntry = PRUNTIME_FUNCTION(NTAPI*)(DWORD64, PDWORD64, PUNWIND_HISTORY_TABLE);
using FnRtlVirtualUnwind = PEXCEPTION_ROUTINE(NTAPI*)(DWORD, DWORD64, DWORD64, PRUNTIME_FUNCTION,
                                                      PCONTEXT, PVOID*, PDWORD64, PKNONVOLATILE_CONTEXT_POINTERS);

bool ResolveUnwindApis(FnRtlLookupFunctionEntry& outLookup, FnRtlVirtualUnwind& outUnwind) {
    static FnRtlLookupFunctionEntry s_lookup = nullptr;
    static FnRtlVirtualUnwind s_unwind = nullptr;
    if (!s_lookup || !s_unwind) {
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        if (!ntdll) ntdll = GetModuleHandleW(L"kernel32.dll");
        if (ntdll) {
            s_lookup = reinterpret_cast<FnRtlLookupFunctionEntry>(GetProcAddress(ntdll, "RtlLookupFunctionEntry"));
            s_unwind = reinterpret_cast<FnRtlVirtualUnwind>(GetProcAddress(ntdll, "RtlVirtualUnwind"));
        }
    }
    outLookup = s_lookup;
    outUnwind = s_unwind;
    return outLookup != nullptr && outUnwind != nullptr;
}

bool SehLookupFunction(FnRtlLookupFunctionEntry fn, DWORD64 pc, PDWORD64 imageBase,
                       PUNWIND_HISTORY_TABLE hist, PRUNTIME_FUNCTION* outRf) {
    __try {
        *outRf = fn(pc, imageBase, hist);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        *outRf = nullptr;
        return false;
    }
}

bool SehVirtualUnwind(FnRtlVirtualUnwind fn, DWORD64 imageBase, DWORD64 pc,
                      PRUNTIME_FUNCTION rf, PCONTEXT ctx) {
    __try {
        PVOID handlerData = nullptr;
        DWORD64 establisherFrame = 0;
        fn(0 /* UNW_FLAG_NHANDLER */, imageBase, pc, rf, ctx, &handlerData, &establisherFrame, nullptr);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

int LuaGetFunctionBounds(lua_State* L) {
    std::uintptr_t addr = 0;
    if (!Mem_GetAddressArg(g_api, L, 1, addr) || addr == 0) {
        g_api.pushnil(L);
        g_api.pushstring(L, "invalid address");
        return 2;
    }

    FnRtlLookupFunctionEntry pLookup = nullptr;
    FnRtlVirtualUnwind pUnwind = nullptr;
    if (!ResolveUnwindApis(pLookup, pUnwind)) {
        g_api.pushnil(L);
        g_api.pushstring(L, "RtlLookupFunctionEntry unavailable");
        return 2;
    }

    DWORD64 imageBase = 0;
    PRUNTIME_FUNCTION rf = nullptr;
    if (!SehLookupFunction(pLookup, static_cast<DWORD64>(addr), &imageBase, nullptr, &rf) || !rf) {
        g_api.pushnil(L);
        g_api.pushstring(L, "no RUNTIME_FUNCTION entry");
        return 2;
    }

    const std::uintptr_t startAddr = static_cast<std::uintptr_t>(imageBase + rf->BeginAddress);
    const std::uintptr_t endAddr = static_cast<std::uintptr_t>(imageBase + rf->EndAddress);

    g_api.createtable(L, 0, 8);
    g_api.pushinteger(L, static_cast<long long>(startAddr));
    g_api.setfield(L, -2, "startAddr");
    g_api.pushinteger(L, static_cast<long long>(endAddr));
    g_api.setfield(L, -2, "endAddr");
    g_api.pushinteger(L, static_cast<long long>(endAddr - startAddr));
    g_api.setfield(L, -2, "size");
    g_api.pushinteger(L, static_cast<long long>(imageBase));
    g_api.setfield(L, -2, "base");
    g_api.pushinteger(L, static_cast<long long>(rf->BeginAddress));
    g_api.setfield(L, -2, "rvaStart");
    g_api.pushinteger(L, static_cast<long long>(rf->EndAddress));
    g_api.setfield(L, -2, "rvaEnd");

    MemModInfo m;
    if (Mem_FindModuleByAddr(startAddr, m)) {
        g_api.pushlstring(L, m.name.data(), m.name.size());
        g_api.setfield(L, -2, "module");
        char fmt[320]{};
        _snprintf_s(fmt, sizeof(fmt), _TRUNCATE, "%s+0x%llX", m.name.c_str(),
                    static_cast<unsigned long long>(startAddr - m.base));
        g_api.pushstring(L, fmt);
        g_api.setfield(L, -2, "formatted");
    }
    return 1;
}

int LuaUnwindStack(lua_State* L) {
    FnRtlLookupFunctionEntry pLookup = nullptr;
    FnRtlVirtualUnwind pUnwind = nullptr;
    if (!ResolveUnwindApis(pLookup, pUnwind)) {
        g_api.createtable(L, 0, 0);
        g_api.pushstring(L, "RtlVirtualUnwind unavailable");
        return 2;
    }

    CONTEXT ctx{};
    if (g_api.gettop(L) >= 1 && g_api.type(L, 1) == kLuaTTable) {
        ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
        auto readReg = [&](const char* k, DWORD64& dst) {
            g_api.getfield(L, 1, k);
            int ok = 0;
            long long v = g_api.tointegerx(L, -1, &ok);
            g_api.settop(L, g_api.gettop(L) - 1);
            if (ok)
                dst = static_cast<DWORD64>(v);
        };
        readReg("rax", ctx.Rax);
        readReg("rbx", ctx.Rbx);
        readReg("rcx", ctx.Rcx);
        readReg("rdx", ctx.Rdx);
        readReg("rsi", ctx.Rsi);
        readReg("rdi", ctx.Rdi);
        readReg("rbp", ctx.Rbp);
        readReg("rsp", ctx.Rsp);
        readReg("r8", ctx.R8);
        readReg("r9", ctx.R9);
        readReg("r10", ctx.R10);
        readReg("r11", ctx.R11);
        readReg("r12", ctx.R12);
        readReg("r13", ctx.R13);
        readReg("r14", ctx.R14);
        readReg("r15", ctx.R15);
        readReg("rip", ctx.Rip);
    } else {
        RtlCaptureContext(&ctx);
    }

    std::size_t maxFrames = 64;
    if (g_api.gettop(L) >= 2 && g_api.type(L, 2) == kLuaTNumber) {
        int ok = 0;
        long long mf = g_api.tointegerx(L, 2, &ok);
        if (ok && mf > 0 && mf <= 512)
            maxFrames = static_cast<std::size_t>(mf);
    }

    UNWIND_HISTORY_TABLE hist{};
    g_api.createtable(L, 0, 0);

    for (std::size_t frameIdx = 0; frameIdx < maxFrames; ++frameIdx) {
        if (ctx.Rip < 0x10000u || !IsExecAddr(static_cast<std::uintptr_t>(ctx.Rip)))
            break;

        DWORD64 imageBase = 0;
        PRUNTIME_FUNCTION rf = nullptr;
        SehLookupFunction(pLookup, ctx.Rip, &imageBase, &hist, &rf);

        g_api.createtable(L, 0, 8);
        g_api.pushinteger(L, static_cast<long long>(frameIdx + 1));
        g_api.setfield(L, -2, "index");
        g_api.pushinteger(L, static_cast<long long>(ctx.Rip));
        g_api.setfield(L, -2, "rip");
        g_api.pushinteger(L, static_cast<long long>(ctx.Rsp));
        g_api.setfield(L, -2, "rsp");
        g_api.pushinteger(L, static_cast<long long>(ctx.Rbp));
        g_api.setfield(L, -2, "rbp");

        MemModInfo m;
        if (Mem_FindModuleByAddr(static_cast<std::uintptr_t>(ctx.Rip), m)) {
            g_api.pushlstring(L, m.name.data(), m.name.size());
            g_api.setfield(L, -2, "module");
            g_api.pushinteger(L, static_cast<long long>(ctx.Rip - m.base));
            g_api.setfield(L, -2, "moduleOffset");
            char fmt[320]{};
            _snprintf_s(fmt, sizeof(fmt), _TRUNCATE, "%s+0x%llX", m.name.c_str(),
                        static_cast<unsigned long long>(ctx.Rip - m.base));
            g_api.pushstring(L, fmt);
            g_api.setfield(L, -2, "formatted");
        }
        if (rf) {
            g_api.pushinteger(L, static_cast<long long>(imageBase + rf->BeginAddress));
            g_api.setfield(L, -2, "funcStart");
            g_api.pushinteger(L, static_cast<long long>(imageBase + rf->EndAddress));
            g_api.setfield(L, -2, "funcEnd");
        }
        g_api.rawseti(L, -2, static_cast<long long>(frameIdx + 1));

        if (!Mem_IsRangeReadable(static_cast<std::uintptr_t>(ctx.Rsp), 8))
            break;

        const DWORD64 prevRip = ctx.Rip;
        const DWORD64 prevRsp = ctx.Rsp;

        if (rf) {
            if (!SehVirtualUnwind(pUnwind, imageBase, ctx.Rip, rf, &ctx))
                break;
        } else {
            DWORD64 retAddr = 0;
            if (!Mem_SafeRead(static_cast<std::uintptr_t>(ctx.Rsp), &retAddr, sizeof(retAddr)) || retAddr == 0)
                break;
            ctx.Rip = retAddr;
            ctx.Rsp += 8;
        }

        if (ctx.Rip == 0 || (ctx.Rip == prevRip && ctx.Rsp == prevRsp))
            break;
    }

    return 1;
}

void RegFn(lua_State* L, const char* name, lua_CFunction fn) {
    g_api.pushcclosure(L, fn, 0);
    g_api.setglobal(L, name);
}

} // namespace

void LuaPe_Register(const LuaApi& api, lua_State* L) {
    g_api = api;

    RegFn(L, "getModuleInfo", LuaGetModuleInfo);
    RegFn(L, "getPointerModule", LuaGetPointerModule);
    RegFn(L, "getModuleSections", LuaGetModuleSections);
    RegFn(L, "enumExports", LuaEnumExports);
    RegFn(L, "enumImports", LuaEnumImports);
    RegFn(L, "parseRTTI", LuaParseRtti);
    RegFn(L, "dumpVTable", LuaDumpVTable);
    RegFn(L, "getFunctionBounds", LuaGetFunctionBounds);
    RegFn(L, "unwindStack", LuaUnwindStack);

    RegFn(L, "allocMem", LuaAllocMem);
    RegFn(L, "freeMem", LuaFreeMem);
    RegFn(L, "virtualProtect", LuaVirtualProtect);
    RegFn(L, "createThread", LuaCreateThread);
    RegFn(L, "enumThreads", LuaEnumThreads);
    RegFn(L, "getMainThreadId", LuaGetMainThreadId);
}

void LuaPe_CleanupAll() {
    std::lock_guard<std::mutex> lock(g_allocMu);
    for (void* p : g_trackedAllocs) {
        if (p)
            VirtualFree(p, 0, MEM_RELEASE);
    }
    g_trackedAllocs.clear();
}
