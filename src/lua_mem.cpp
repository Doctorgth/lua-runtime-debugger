#include "lua_mem.h"

#include "lua_mem_utils.h"

#include <tlhelp32.h>

#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

bool Mem_SehRead(const void* src, void* dst, std::size_t n) {
    __try {
        std::memcpy(dst, src, n);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

bool Mem_SehWrite(void* dst, const void* src, std::size_t n) {
    __try {
        std::memcpy(dst, src, n);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

bool Mem_IsReadableProtect(DWORD prot) {
    if (prot & (PAGE_NOACCESS | PAGE_GUARD))
        return false;
    const DWORD base = prot & 0xFFu;
    return base == PAGE_READONLY || base == PAGE_READWRITE || base == PAGE_WRITECOPY ||
           base == PAGE_EXECUTE_READ || base == PAGE_EXECUTE_READWRITE || base == PAGE_EXECUTE_WRITECOPY;
}

bool Mem_IsExecProtect(DWORD prot) {
    if (prot & (PAGE_NOACCESS | PAGE_GUARD))
        return false;
    const DWORD base = prot & 0xFFu;
    return base == PAGE_EXECUTE || base == PAGE_EXECUTE_READ ||
           base == PAGE_EXECUTE_READWRITE || base == PAGE_EXECUTE_WRITECOPY;
}

bool Mem_IsRangeReadable(std::uintptr_t addr, std::size_t len) {
    if (addr == 0 || len == 0)
        return false;
    std::size_t done = 0;
    while (done < len) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQuery(reinterpret_cast<LPCVOID>(addr + done), &mbi, sizeof(mbi)) == 0)
            return false;
        if (mbi.State != MEM_COMMIT || !Mem_IsReadableProtect(mbi.Protect))
            return false;
        const std::uintptr_t regionEnd = reinterpret_cast<std::uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
        const std::size_t avail = regionEnd - (addr + done);
        if (avail == 0)
            return false;
        done += avail;
    }
    return true;
}

bool Mem_SafeRead(std::uintptr_t addr, void* dst, std::size_t len) {
    if (!Mem_IsRangeReadable(addr, len))
        return false;
    return Mem_SehRead(reinterpret_cast<const void*>(addr), dst, len);
}

bool Mem_SafeReadPartial(std::uintptr_t addr, void* dst, std::size_t maxLen, std::size_t& outRead) {
    outRead = 0;
    if (addr == 0 || maxLen == 0 || !dst)
        return false;
    auto* out = static_cast<std::uint8_t*>(dst);
    while (outRead < maxLen) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQuery(reinterpret_cast<LPCVOID>(addr + outRead), &mbi, sizeof(mbi)) == 0)
            break;
        if (mbi.State != MEM_COMMIT || !Mem_IsReadableProtect(mbi.Protect))
            break;
        const std::uintptr_t regionEnd = reinterpret_cast<std::uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
        if (regionEnd <= addr + outRead)
            break;
        const std::size_t avail = regionEnd - (addr + outRead);
        const std::size_t chunk = (maxLen - outRead) < avail ? (maxLen - outRead) : avail;
        if (chunk == 0 || !Mem_SehRead(reinterpret_cast<const void*>(addr + outRead), out + outRead, chunk))
            break;
        outRead += chunk;
    }
    return outRead > 0;
}

bool Mem_GetModuleSections(std::uintptr_t modBase, std::vector<MemSectionInfo>& out) {
    out.clear();
    if (modBase == 0)
        return false;
    IMAGE_DOS_HEADER dos{};
    if (!Mem_SafeRead(modBase, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE)
        return false;
    if (dos.e_lfanew <= 0 || dos.e_lfanew > 0x100000)
        return false;
    IMAGE_NT_HEADERS64 nt{};
    if (!Mem_SafeRead(modBase + static_cast<std::uintptr_t>(dos.e_lfanew), &nt, sizeof(nt)) ||
        nt.Signature != IMAGE_NT_SIGNATURE)
        return false;

    const std::uintptr_t secStart = modBase + static_cast<std::uintptr_t>(dos.e_lfanew) +
                                    FIELD_OFFSET(IMAGE_NT_HEADERS64, OptionalHeader) +
                                    nt.FileHeader.SizeOfOptionalHeader;
    const std::size_t cnt = nt.FileHeader.NumberOfSections;
    if (cnt == 0 || cnt > 128)
        return false;

    for (std::size_t i = 0; i < cnt; ++i) {
        IMAGE_SECTION_HEADER sh{};
        if (!Mem_SafeRead(secStart + i * sizeof(IMAGE_SECTION_HEADER), &sh, sizeof(sh)))
            break;
        char sname[9]{};
        std::memcpy(sname, sh.Name, 8);
        const std::uint32_t vsize = sh.Misc.VirtualSize ? sh.Misc.VirtualSize : sh.SizeOfRawData;
        MemSectionInfo info;
        info.name = sname;
        info.base = modBase + sh.VirtualAddress;
        info.rva = sh.VirtualAddress;
        info.size = vsize;
        info.characteristics = sh.Characteristics;
        info.exec = (sh.Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
        info.write = (sh.Characteristics & IMAGE_SCN_MEM_WRITE) != 0;
        out.push_back(std::move(info));
    }
    return !out.empty();
}

bool Mem_FindModuleSection(std::uintptr_t modBase, const std::string& secName, MemSectionInfo& out) {
    std::vector<MemSectionInfo> secs;
    if (!Mem_GetModuleSections(modBase, secs))
        return false;
    for (const auto& s : secs) {
        if (_stricmp(s.name.c_str(), secName.c_str()) == 0) {
            out = s;
            return true;
        }
    }
    return false;
}

bool Mem_SafeWrite(std::uintptr_t addr, const void* src, std::size_t len) {
    if (addr == 0 || len == 0)
        return false;
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)) == 0)
        return false;
    if (mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)))
        return false;

    DWORD oldProt = 0;
    const bool needProt = (mbi.Protect & 0xFFu) != PAGE_READWRITE &&
                          (mbi.Protect & 0xFFu) != PAGE_EXECUTE_READWRITE;
    if (needProt) {
        if (!VirtualProtect(reinterpret_cast<LPVOID>(addr), len, PAGE_EXECUTE_READWRITE, &oldProt))
            return false;
    }
    const bool ok = Mem_SehWrite(reinterpret_cast<void*>(addr), src, len);
    if (needProt) {
        DWORD tmp = 0;
        VirtualProtect(reinterpret_cast<LPVOID>(addr), len, oldProt, &tmp);
    }
    if (ok)
        FlushInstructionCache(GetCurrentProcess(), reinterpret_cast<LPCVOID>(addr), len);
    return ok;
}

std::string Mem_WideToUtf8(const wchar_t* s) {
    if (!s || !*s)
        return {};
    int len = WideCharToMultiByte(CP_UTF8, 0, s, -1, nullptr, 0, nullptr, nullptr);
    if (len <= 1)
        return {};
    std::string out(static_cast<std::size_t>(len - 1), '\0');
    WideCharToMultiByte(CP_UTF8, 0, s, -1, &out[0], len - 1, nullptr, nullptr);
    return out;
}

std::wstring Mem_Utf8ToWide(const std::string& s) {
    if (s.empty())
        return {};
    int len = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (len <= 0)
        return {};
    std::wstring out(static_cast<std::size_t>(len), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), &out[0], len);
    return out;
}

std::vector<MemModInfo> Mem_CollectModules() {
    std::vector<MemModInfo> mods;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, GetCurrentProcessId());
    if (snap == INVALID_HANDLE_VALUE)
        return mods;

    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    if (Module32FirstW(snap, &me)) {
        do {
            MemModInfo info;
            info.name = Mem_WideToUtf8(me.szModule);
            info.path = Mem_WideToUtf8(me.szExePath);
            info.base = reinterpret_cast<std::uintptr_t>(me.modBaseAddr);
            info.size = static_cast<std::size_t>(me.modBaseSize);
            mods.push_back(std::move(info));
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return mods;
}

bool Mem_FindModuleByName(const std::string& name, MemModInfo& out) {
    auto mods = Mem_CollectModules();
    if (name.empty()) {
        HMODULE mainMod = GetModuleHandleW(nullptr);
        const std::uintptr_t mainBase = reinterpret_cast<std::uintptr_t>(mainMod);
        for (const auto& m : mods) {
            if (m.base == mainBase) {
                out = m;
                return true;
            }
        }
        if (!mods.empty()) {
            out = mods[0];
            return true;
        }
        return false;
    }

    for (const auto& m : mods) {
        if (_stricmp(m.name.c_str(), name.c_str()) == 0) {
            out = m;
            return true;
        }
    }
    return false;
}

bool Mem_FindModuleByAddr(std::uintptr_t addr, MemModInfo& out) {
    auto mods = Mem_CollectModules();
    for (const auto& m : mods) {
        if (addr >= m.base && addr < m.base + m.size) {
            out = m;
            return true;
        }
    }
    return false;
}

namespace {

LuaApi g_api{};
const std::atomic<bool>* g_abort = nullptr;

bool IsAborted() {
    return g_abort && g_abort->load(std::memory_order_acquire);
}

void CheckAbort(lua_State* L) {
    if (IsAborted() && g_api.error)
        g_api.error(L, "execution aborted by user");
}

std::string Trim(const std::string& s) {
    std::size_t b = 0;
    while (b < s.size() && std::isspace(static_cast<unsigned char>(s[b])))
        ++b;
    std::size_t e = s.size();
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1])))
        --e;
    return s.substr(b, e - b);
}

bool ParseHexU64(const std::string& s, std::uint64_t& out) {
    std::string t = Trim(s);
    if (t.empty())
        return false;
    if (t.size() >= 2 && t[0] == '0' && (t[1] == 'x' || t[1] == 'X'))
        t = t.substr(2);
    if (t.empty())
        return false;
    char* end = nullptr;
    out = std::strtoull(t.c_str(), &end, 16);
    return end && *end == '\0';
}

} // namespace

bool Mem_ResolveAddressExpr(const std::string& expr, std::uintptr_t& out) {
    std::string s = Trim(expr);
    if (s.empty())
        return false;

    const std::size_t plusPos = s.find('+');
    const std::size_t minusPos = s.find('-');
    std::size_t opPos = std::string::npos;
    bool isMinus = false;
    if (plusPos != std::string::npos && (minusPos == std::string::npos || plusPos < minusPos)) {
        opPos = plusPos;
    } else if (minusPos != std::string::npos) {
        opPos = minusPos;
        isMinus = true;
    }

    if (opPos != std::string::npos) {
        std::string left = Trim(s.substr(0, opPos));
        std::string right = Trim(s.substr(opPos + 1));
        std::uint64_t baseVal = 0;
        if (!ParseHexU64(left, baseVal)) {
            MemModInfo m;
            if (!Mem_FindModuleByName(left, m))
                return false;
            baseVal = m.base;
        }
        std::uint64_t offVal = 0;
        if (!ParseHexU64(right, offVal))
            return false;
        out = static_cast<std::uintptr_t>(isMinus ? (baseVal - offVal) : (baseVal + offVal));
        return true;
    }

    std::uint64_t direct = 0;
    if (ParseHexU64(s, direct)) {
        out = static_cast<std::uintptr_t>(direct);
        return true;
    }

    MemModInfo m;
    if (Mem_FindModuleByName(s, m)) {
        out = m.base;
        return true;
    }
    return false;
}

bool Mem_GetAddressArg(const LuaApi& api, lua_State* L, int idx, std::uintptr_t& out) {
    const int tp = api.type(L, idx);
    if (tp == kLuaTNumber) {
        if (api.isinteger(L, idx)) {
            int ok = 0;
            long long v = api.tointegerx(L, idx, &ok);
            if (!ok)
                return false;
            out = static_cast<std::uintptr_t>(v);
            return true;
        }
        int ok = 0;
        double d = api.tonumberx(L, idx, &ok);
        if (!ok)
            return false;
        out = static_cast<std::uintptr_t>(static_cast<std::uint64_t>(d));
        return true;
    }
    if (tp == kLuaTString) {
        std::size_t len = 0;
        const char* s = api.tolstring(L, idx, &len);
        if (!s)
            return false;
        return Mem_ResolveAddressExpr(std::string(s, len), out);
    }
    return false;
}

namespace {

bool GetAddressArg(lua_State* L, int idx, std::uintptr_t& out) {
    return Mem_GetAddressArg(g_api, L, idx, out);
}

int PushNil(lua_State* L) {
    g_api.pushnil(L);
    return 1;
}

template <typename T, bool AsFloat = false>
int LuaReadScalar(lua_State* L) {
    std::uintptr_t addr = 0;
    if (!GetAddressArg(L, 1, addr))
        return PushNil(L);
    T val{};
    if (!Mem_SafeRead(addr, &val, sizeof(val)))
        return PushNil(L);
    if constexpr (AsFloat)
        g_api.pushnumber(L, static_cast<double>(val));
    else
        g_api.pushinteger(L, static_cast<long long>(val));
    return 1;
}

template <typename T, bool FromFloat = false>
int LuaWriteScalar(lua_State* L) {
    std::uintptr_t addr = 0;
    if (!GetAddressArg(L, 1, addr)) {
        g_api.pushboolean(L, 0);
        return 1;
    }
    T val{};
    if constexpr (FromFloat) {
        int ok = 0;
        double d = g_api.tonumberx(L, 2, &ok);
        if (!ok) {
            g_api.pushboolean(L, 0);
            return 1;
        }
        val = static_cast<T>(d);
    } else {
        int ok = 0;
        long long v = g_api.tointegerx(L, 2, &ok);
        if (!ok) {
            g_api.pushboolean(L, 0);
            return 1;
        }
        val = static_cast<T>(v);
    }
    g_api.pushboolean(L, Mem_SafeWrite(addr, &val, sizeof(val)) ? 1 : 0);
    return 1;
}

int LuaGetAddress(lua_State* L) {
    std::uintptr_t addr = 0;
    if (!GetAddressArg(L, 1, addr))
        return PushNil(L);
    g_api.pushinteger(L, static_cast<long long>(addr));
    return 1;
}

int LuaEnumModules(lua_State* L) {
    auto mods = Mem_CollectModules();
    g_api.createtable(L, static_cast<int>(mods.size()), 0);
    for (std::size_t i = 0; i < mods.size(); ++i) {
        g_api.createtable(L, 0, 4);
        g_api.pushlstring(L, mods[i].name.data(), mods[i].name.size());
        g_api.setfield(L, -2, "name");
        g_api.pushlstring(L, mods[i].path.data(), mods[i].path.size());
        g_api.setfield(L, -2, "path");
        g_api.pushinteger(L, static_cast<long long>(mods[i].base));
        g_api.setfield(L, -2, "base");
        g_api.pushinteger(L, static_cast<long long>(mods[i].size));
        g_api.setfield(L, -2, "size");
        g_api.rawseti(L, -2, static_cast<long long>(i + 1));
    }
    return 1;
}

int LuaGetModuleBase(lua_State* L) {
    std::string name;
    if (g_api.gettop(L) >= 1 && g_api.type(L, 1) == kLuaTString) {
        std::size_t len = 0;
        const char* s = g_api.tolstring(L, 1, &len);
        if (s)
            name.assign(s, len);
    }
    MemModInfo m;
    if (!Mem_FindModuleByName(name, m))
        return PushNil(L);
    g_api.pushinteger(L, static_cast<long long>(m.base));
    g_api.pushinteger(L, static_cast<long long>(m.size));
    return 2;
}

int LuaGetProcAddress(lua_State* L) {
    std::size_t mlen = 0, plen = 0;
    const char* modName = g_api.tolstring(L, 1, &mlen);
    const char* procName = g_api.tolstring(L, 2, &plen);
    if (!procName || plen == 0)
        return PushNil(L);

    HMODULE hMod = nullptr;
    if (modName && mlen > 0) {
        std::wstring wmod = Mem_Utf8ToWide(std::string(modName, mlen));
        hMod = GetModuleHandleW(wmod.c_str());
    } else {
        hMod = GetModuleHandleW(nullptr);
    }
    if (!hMod)
        return PushNil(L);

    FARPROC fn = GetProcAddress(hMod, std::string(procName, plen).c_str());
    if (!fn)
        return PushNil(L);
    g_api.pushinteger(L, static_cast<long long>(reinterpret_cast<std::uintptr_t>(fn)));
    return 1;
}

int LuaMemInfo(lua_State* L) {
    std::uintptr_t addr = 0;
    if (!GetAddressArg(L, 1, addr))
        return PushNil(L);
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)) == 0)
        return PushNil(L);

    g_api.createtable(L, 0, 6);
    g_api.pushinteger(L, static_cast<long long>(reinterpret_cast<std::uintptr_t>(mbi.BaseAddress)));
    g_api.setfield(L, -2, "base");
    g_api.pushinteger(L, static_cast<long long>(reinterpret_cast<std::uintptr_t>(mbi.AllocationBase)));
    g_api.setfield(L, -2, "allocBase");
    g_api.pushinteger(L, static_cast<long long>(mbi.RegionSize));
    g_api.setfield(L, -2, "size");
    g_api.pushinteger(L, static_cast<long long>(mbi.State));
    g_api.setfield(L, -2, "state");
    g_api.pushinteger(L, static_cast<long long>(mbi.Protect));
    g_api.setfield(L, -2, "protect");
    g_api.pushinteger(L, static_cast<long long>(mbi.Type));
    g_api.setfield(L, -2, "type");
    return 1;
}

int LuaReadBytes(lua_State* L) {
    std::uintptr_t addr = 0;
    if (!GetAddressArg(L, 1, addr))
        return PushNil(L);
    int ok = 0;
    long long cnt = g_api.tointegerx(L, 2, &ok);
    if (!ok || cnt <= 0 || cnt > 16 * 1024 * 1024)
        return PushNil(L);

    std::vector<std::uint8_t> buf(static_cast<std::size_t>(cnt));
    if (!Mem_SafeRead(addr, buf.data(), buf.size()))
        return PushNil(L);

    g_api.createtable(L, static_cast<int>(buf.size()), 0);
    for (std::size_t i = 0; i < buf.size(); ++i) {
        g_api.pushinteger(L, static_cast<long long>(buf[i]));
        g_api.rawseti(L, -2, static_cast<long long>(i + 1));
    }
    return 1;
}

int LuaReadRawBytes(lua_State* L) {
    std::uintptr_t addr = 0;
    if (!GetAddressArg(L, 1, addr))
        return PushNil(L);
    int ok = 0;
    long long cnt = g_api.tointegerx(L, 2, &ok);
    if (!ok || cnt <= 0 || cnt > 16 * 1024 * 1024)
        return PushNil(L);

    std::vector<char> buf(static_cast<std::size_t>(cnt));
    if (!Mem_SafeRead(addr, buf.data(), buf.size()))
        return PushNil(L);

    g_api.pushlstring(L, buf.data(), buf.size());
    return 1;
}

int LuaReadString(lua_State* L) {
    std::uintptr_t addr = 0;
    if (!GetAddressArg(L, 1, addr))
        return PushNil(L);

    long long maxLen = 256;
    if (g_api.gettop(L) >= 2 && g_api.type(L, 2) == kLuaTNumber) {
        int ok = 0;
        long long v = g_api.tointegerx(L, 2, &ok);
        if (ok && v > 0 && v <= 65536)
            maxLen = v;
    }
    const bool wide = (g_api.gettop(L) >= 3) && (g_api.toboolean(L, 3) != 0);

    if (!wide) {
        std::string out;
        out.reserve(static_cast<std::size_t>(maxLen));
        for (long long i = 0; i < maxLen; ++i) {
            char ch = 0;
            if (!Mem_SafeRead(addr + static_cast<std::size_t>(i), &ch, 1))
                break;
            if (ch == '\0')
                break;
            out.push_back(ch);
        }
        if (out.empty() && !Mem_IsRangeReadable(addr, 1))
            return PushNil(L);
        g_api.pushlstring(L, out.data(), out.size());
        return 1;
    }

    std::wstring wout;
    wout.reserve(static_cast<std::size_t>(maxLen));
    for (long long i = 0; i < maxLen; ++i) {
        wchar_t ch = 0;
        if (!Mem_SafeRead(addr + static_cast<std::size_t>(i) * 2, &ch, 2))
            break;
        if (ch == L'\0')
            break;
        wout.push_back(ch);
    }
    if (wout.empty() && !Mem_IsRangeReadable(addr, 2))
        return PushNil(L);
    std::string utf8 = Mem_WideToUtf8(wout.c_str());
    g_api.pushlstring(L, utf8.data(), utf8.size());
    return 1;
}

int LuaReadPointerChain(lua_State* L) {
    std::uintptr_t addr = 0;
    if (!GetAddressArg(L, 1, addr))
        return PushNil(L);
    if (g_api.type(L, 2) != kLuaTTable)
        return PushNil(L);

    const std::size_t n = g_api.rawlen(L, 2);
    for (std::size_t i = 1; i <= n; ++i) {
        std::uintptr_t ptr = 0;
        if (!Mem_SafeRead(addr, &ptr, sizeof(ptr)) || ptr == 0)
            return PushNil(L);

        g_api.rawgeti(L, 2, static_cast<long long>(i));
        int ok = 0;
        long long off = g_api.tointegerx(L, -1, &ok);
        g_api.settop(L, g_api.gettop(L) - 1);
        if (!ok)
            return PushNil(L);

        addr = static_cast<std::uintptr_t>(static_cast<long long>(ptr) + off);
    }
    g_api.pushinteger(L, static_cast<long long>(addr));
    return 1;
}

int LuaWriteBytes(lua_State* L) {
    std::uintptr_t addr = 0;
    if (!GetAddressArg(L, 1, addr)) {
        g_api.pushboolean(L, 0);
        return 1;
    }
    std::vector<std::uint8_t> data;
    const int tp = g_api.type(L, 2);
    if (tp == kLuaTString) {
        std::size_t len = 0;
        const char* s = g_api.tolstring(L, 2, &len);
        if (!s || len == 0) {
            g_api.pushboolean(L, 0);
            return 1;
        }
        data.assign(reinterpret_cast<const std::uint8_t*>(s),
                    reinterpret_cast<const std::uint8_t*>(s) + len);
    } else if (tp == kLuaTTable) {
        const std::size_t n = g_api.rawlen(L, 2);
        if (n == 0 || n > 16 * 1024 * 1024) {
            g_api.pushboolean(L, 0);
            return 1;
        }
        data.reserve(n);
        for (std::size_t i = 1; i <= n; ++i) {
            g_api.rawgeti(L, 2, static_cast<long long>(i));
            int ok = 0;
            long long v = g_api.tointegerx(L, -1, &ok);
            g_api.settop(L, g_api.gettop(L) - 1);
            if (!ok) {
                g_api.pushboolean(L, 0);
                return 1;
            }
            data.push_back(static_cast<std::uint8_t>(v & 0xFF));
        }
    } else {
        g_api.pushboolean(L, 0);
        return 1;
    }

    g_api.pushboolean(L, Mem_SafeWrite(addr, data.data(), data.size()) ? 1 : 0);
    return 1;
}

int LuaWriteString(lua_State* L) {
    std::uintptr_t addr = 0;
    if (!GetAddressArg(L, 1, addr)) {
        g_api.pushboolean(L, 0);
        return 1;
    }
    std::size_t len = 0;
    const char* s = g_api.tolstring(L, 2, &len);
    if (!s) {
        g_api.pushboolean(L, 0);
        return 1;
    }
    const bool wide = (g_api.gettop(L) >= 3) && (g_api.toboolean(L, 3) != 0);
    if (!wide) {
        std::vector<char> buf(len + 1, '\0');
        if (len > 0)
            std::memcpy(buf.data(), s, len);
        g_api.pushboolean(L, Mem_SafeWrite(addr, buf.data(), buf.size()) ? 1 : 0);
        return 1;
    }
    std::wstring w = Mem_Utf8ToWide(std::string(s, len));
    w.push_back(L'\0');
    g_api.pushboolean(L, Mem_SafeWrite(addr, w.data(), w.size() * sizeof(wchar_t)) ? 1 : 0);
    return 1;
}

bool ParseAobPattern(const std::string& pat, std::vector<std::uint8_t>& bytes, std::vector<std::uint8_t>& mask) {
    bytes.clear();
    mask.clear();
    std::size_t i = 0;
    while (i < pat.size()) {
        while (i < pat.size() && std::isspace(static_cast<unsigned char>(pat[i])))
            ++i;
        if (i >= pat.size())
            break;
        if (pat[i] == '?' || pat[i] == '*') {
            bytes.push_back(0);
            mask.push_back(0);
            ++i;
            if (i < pat.size() && (pat[i] == '?' || pat[i] == '*'))
                ++i;
            continue;
        }
        if (i + 1 >= pat.size())
            return false;
        auto hexVal = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        };
        const int hi = hexVal(pat[i]);
        const int lo = hexVal(pat[i + 1]);
        if (hi < 0 || lo < 0)
            return false;
        bytes.push_back(static_cast<std::uint8_t>((hi << 4) | lo));
        mask.push_back(1);
        i += 2;
    }
    return !bytes.empty();
}

std::vector<std::uintptr_t> ScanMemoryAob(lua_State* L, std::uintptr_t startAddr, std::uintptr_t endAddr,
                                          const std::vector<std::uint8_t>& pat,
                                          const std::vector<std::uint8_t>& mask,
                                          std::size_t maxResults, bool execOnly,
                                          bool caseInsensitive = false, bool wide = false) {
    std::vector<std::uintptr_t> hits;
    if (pat.empty() || startAddr >= endAddr || maxResults == 0)
        return hits;

    const std::size_t patLen = pat.size();
    constexpr std::size_t kChunk = 65536u;
    std::vector<std::uint8_t> buf(kChunk + patLen);

    std::vector<std::uint8_t> lowerPat = pat;
    if (caseInsensitive) {
        const std::size_t step = wide ? 2 : 1;
        for (std::size_t j = 0; j < patLen; j += step) {
            if (wide && j + 1 < patLen && lowerPat[j + 1] != 0)
                continue;
            lowerPat[j] = static_cast<std::uint8_t>(std::tolower(lowerPat[j]));
        }
    }

    std::uintptr_t cur = startAddr;
    while (cur < endAddr && hits.size() < maxResults) {
        CheckAbort(L);
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQuery(reinterpret_cast<LPCVOID>(cur), &mbi, sizeof(mbi)) == 0)
            break;

        const std::uintptr_t regBase = reinterpret_cast<std::uintptr_t>(mbi.BaseAddress);
        const std::uintptr_t regEnd = regBase + mbi.RegionSize;
        if (regEnd <= cur)
            break;

        const std::uintptr_t scanStart = (cur > regBase) ? cur : regBase;
        const std::uintptr_t scanEnd = (regEnd < endAddr) ? regEnd : endAddr;
        const bool protOk = execOnly ? Mem_IsExecProtect(mbi.Protect) : Mem_IsReadableProtect(mbi.Protect);

        if (mbi.State == MEM_COMMIT && protOk && scanEnd > scanStart) {
            std::uintptr_t pos = scanStart;
            while (pos < scanEnd && hits.size() < maxResults) {
                CheckAbort(L);
                const std::size_t remain = scanEnd - pos;
                const std::size_t toRead = remain > (kChunk + patLen - 1) ? (kChunk + patLen - 1) : remain;
                if (toRead < patLen)
                    break;

                if (Mem_SehRead(reinterpret_cast<const void*>(pos), buf.data(), toRead)) {
                    const std::size_t limit = toRead - patLen;
                    for (std::size_t i = 0; i <= limit; ++i) {
                        bool ok = true;
                        if (!caseInsensitive) {
                            if (mask[0] && buf[i] != pat[0])
                                continue;
                            for (std::size_t j = 1; j < patLen; ++j) {
                                if (mask[j] && buf[i + j] != pat[j]) {
                                    ok = false;
                                    break;
                                }
                            }
                        } else if (!wide) {
                            for (std::size_t j = 0; j < patLen; ++j) {
                                if (static_cast<std::uint8_t>(std::tolower(buf[i + j])) != lowerPat[j]) {
                                    ok = false;
                                    break;
                                }
                            }
                        } else {
                            for (std::size_t j = 0; j + 1 < patLen; j += 2) {
                                std::uint8_t b0 = buf[i + j];
                                std::uint8_t b1 = buf[i + j + 1];
                                if (b1 == 0 && lowerPat[j + 1] == 0)
                                    b0 = static_cast<std::uint8_t>(std::tolower(b0));
                                if (b0 != lowerPat[j] || b1 != lowerPat[j + 1]) {
                                    ok = false;
                                    break;
                                }
                            }
                        }
                        if (ok) {
                            hits.push_back(pos + i);
                            if (hits.size() >= maxResults)
                                break;
                        }
                    }
                }
                if (pos + kChunk >= scanEnd)
                    break;
                pos += kChunk;
            }
        }
        cur = regEnd;
    }
    return hits;
}

int PushAddrTable(lua_State* L, const std::vector<std::uintptr_t>& addrs) {
    g_api.createtable(L, static_cast<int>(addrs.size()), 0);
    for (std::size_t i = 0; i < addrs.size(); ++i) {
        g_api.pushinteger(L, static_cast<long long>(addrs[i]));
        g_api.rawseti(L, -2, static_cast<long long>(i + 1));
    }
    return 1;
}

int LuaAobScan(lua_State* L) {
    std::size_t plen = 0;
    const char* pstr = g_api.tolstring(L, 1, &plen);
    if (!pstr || plen == 0)
        return PushNil(L);

    std::vector<std::uint8_t> pat, mask;
    if (!ParseAobPattern(std::string(pstr, plen), pat, mask))
        return PushNil(L);

    std::uintptr_t startAddr = 0x10000u;
    std::uintptr_t endAddr = 0x7FFFFFFFFFFFull;
    std::size_t maxResults = 256;
    bool execOnly = false;

    if (g_api.gettop(L) >= 2 && g_api.type(L, 2) != kLuaTNil)
        GetAddressArg(L, 2, startAddr);
    if (g_api.gettop(L) >= 3 && g_api.type(L, 3) != kLuaTNil)
        GetAddressArg(L, 3, endAddr);
    if (g_api.gettop(L) >= 4 && g_api.type(L, 4) == kLuaTNumber) {
        int ok = 0;
        long long m = g_api.tointegerx(L, 4, &ok);
        if (ok && m > 0)
            maxResults = static_cast<std::size_t>(m);
    }
    if (g_api.gettop(L) >= 5 && g_api.type(L, 5) == kLuaTBoolean)
        execOnly = (g_api.toboolean(L, 5) != 0);

    auto hits = ScanMemoryAob(L, startAddr, endAddr, pat, mask, maxResults, execOnly);
    return PushAddrTable(L, hits);
}

int LuaAobScanModule(lua_State* L) {
    std::string modName;
    if (g_api.type(L, 1) == kLuaTString) {
        std::size_t mlen = 0;
        const char* ms = g_api.tolstring(L, 1, &mlen);
        if (ms)
            modName.assign(ms, mlen);
    }

    std::size_t plen = 0;
    const char* pstr = g_api.tolstring(L, 2, &plen);
    if (!pstr || plen == 0)
        return PushNil(L);

    MemModInfo m;
    if (!Mem_FindModuleByName(modName, m))
        return PushNil(L);

    std::vector<std::uint8_t> pat, mask;
    if (!ParseAobPattern(std::string(pstr, plen), pat, mask))
        return PushNil(L);

    std::size_t maxResults = 256;
    if (g_api.gettop(L) >= 3 && g_api.type(L, 3) == kLuaTNumber) {
        int ok = 0;
        long long mr = g_api.tointegerx(L, 3, &ok);
        if (ok && mr > 0)
            maxResults = static_cast<std::size_t>(mr);
    }
    bool execOnly = false;
    if (g_api.gettop(L) >= 4 && g_api.type(L, 4) == kLuaTBoolean)
        execOnly = (g_api.toboolean(L, 4) != 0);

    auto hits = ScanMemoryAob(L, m.base, m.base + m.size, pat, mask, maxResults, execOnly);
    return PushAddrTable(L, hits);
}

int LuaFindString(lua_State* L) {
    std::size_t slen = 0;
    const char* str = g_api.tolstring(L, 1, &slen);
    if (!str || slen == 0)
        return PushNil(L);

    std::uintptr_t startAddr = 0x10000u;
    std::uintptr_t endAddr = 0x7FFFFFFFFFFFull;
    if (g_api.gettop(L) >= 2 && g_api.type(L, 2) == kLuaTString) {
        std::size_t mlen = 0;
        const char* ms = g_api.tolstring(L, 2, &mlen);
        MemModInfo m;
        if (!Mem_FindModuleByName(ms ? std::string(ms, mlen) : std::string(), m))
            return PushNil(L);
        startAddr = m.base;
        endAddr = m.base + m.size;
    }

    const bool wide = (g_api.gettop(L) >= 3) && (g_api.toboolean(L, 3) != 0);
    std::size_t maxResults = 256;
    if (g_api.gettop(L) >= 4 && g_api.type(L, 4) == kLuaTNumber) {
        int ok = 0;
        long long mr = g_api.tointegerx(L, 4, &ok);
        if (ok && mr > 0)
            maxResults = static_cast<std::size_t>(mr);
    }
    bool caseSensitive = true;
    if (g_api.gettop(L) >= 5 && g_api.type(L, 5) == kLuaTBoolean)
        caseSensitive = (g_api.toboolean(L, 5) != 0);

    std::vector<std::uint8_t> pat;
    if (!wide) {
        pat.assign(reinterpret_cast<const std::uint8_t*>(str),
                   reinterpret_cast<const std::uint8_t*>(str) + slen);
    } else {
        std::wstring w = Mem_Utf8ToWide(std::string(str, slen));
        const auto* raw = reinterpret_cast<const std::uint8_t*>(w.data());
        pat.assign(raw, raw + w.size() * sizeof(wchar_t));
    }

    std::vector<std::uint8_t> mask(pat.size(), 1);
    auto hits = ScanMemoryAob(L, startAddr, endAddr, pat, mask, maxResults, false, !caseSensitive, wide);
    return PushAddrTable(L, hits);
}

int LuaDumpStrings(lua_State* L) {
    std::string modName;
    if (g_api.gettop(L) >= 1 && g_api.type(L, 1) == kLuaTString) {
        std::size_t mlen = 0;
        const char* ms = g_api.tolstring(L, 1, &mlen);
        if (ms)
            modName.assign(ms, mlen);
    }
    MemModInfo m;
    if (!Mem_FindModuleByName(modName, m))
        return PushNil(L);

    std::size_t minLen = 5;
    if (g_api.gettop(L) >= 2 && g_api.type(L, 2) == kLuaTNumber) {
        int ok = 0;
        long long ml = g_api.tointegerx(L, 2, &ok);
        if (ok && ml >= 2)
            minLen = static_cast<std::size_t>(ml);
    }
    const bool wide = (g_api.gettop(L) >= 3) && (g_api.toboolean(L, 3) != 0);
    std::size_t maxResults = 500;
    if (g_api.gettop(L) >= 4 && g_api.type(L, 4) == kLuaTNumber) {
        int ok = 0;
        long long mr = g_api.tointegerx(L, 4, &ok);
        if (ok && mr > 0)
            maxResults = static_cast<std::size_t>(mr);
    }

    std::string sectionFilter;
    bool readOnlyOnly = false;
    if (g_api.gettop(L) >= 5 && g_api.type(L, 5) != kLuaTNil) {
        const int tp5 = g_api.type(L, 5);
        if (tp5 == kLuaTString) {
            std::size_t slen = 0;
            const char* ss = g_api.tolstring(L, 5, &slen);
            if (ss && slen > 0)
                sectionFilter.assign(ss, slen);
        } else if (tp5 == kLuaTBoolean) {
            readOnlyOnly = (g_api.toboolean(L, 5) != 0);
        } else if (tp5 == kLuaTTable) {
            g_api.getfield(L, 5, "section");
            if (g_api.type(L, -1) == kLuaTString) {
                std::size_t slen = 0;
                const char* ss = g_api.tolstring(L, -1, &slen);
                if (ss && slen > 0)
                    sectionFilter.assign(ss, slen);
            }
            g_api.settop(L, g_api.gettop(L) - 1);

            g_api.getfield(L, 5, "readOnlyOnly");
            if (g_api.type(L, -1) == kLuaTBoolean)
                readOnlyOnly = (g_api.toboolean(L, -1) != 0);
            g_api.settop(L, g_api.gettop(L) - 1);
        }
    }

    std::uintptr_t cur = m.base;
    std::uintptr_t endAddr = m.base + m.size;
    if (!sectionFilter.empty()) {
        MemSectionInfo sec;
        if (!Mem_FindModuleSection(m.base, sectionFilter, sec)) {
            g_api.createtable(L, 0, 0);
            return 1;
        }
        cur = sec.base;
        endAddr = sec.base + sec.size;
    }

    struct StrHit {
        std::uintptr_t addr;
        std::string text;
    };
    std::vector<StrHit> results;

    constexpr std::size_t kChunk = 65536u;
    std::vector<std::uint8_t> buf(kChunk);

    while (cur < endAddr && results.size() < maxResults) {
        CheckAbort(L);
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQuery(reinterpret_cast<LPCVOID>(cur), &mbi, sizeof(mbi)) == 0)
            break;
        const std::uintptr_t regEnd = reinterpret_cast<std::uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
        if (regEnd <= cur)
            break;

        const std::uintptr_t scanEnd = (regEnd < endAddr) ? regEnd : endAddr;
        const bool protOk = readOnlyOnly
                                ? ((mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) == 0 && (mbi.Protect & 0xFFu) == PAGE_READONLY)
                                : Mem_IsReadableProtect(mbi.Protect);
        if (mbi.State == MEM_COMMIT && protOk) {
            std::uintptr_t pos = cur;
            while (pos < scanEnd && results.size() < maxResults) {
                CheckAbort(L);
                const std::size_t toRead = (scanEnd - pos) > kChunk ? kChunk : (scanEnd - pos);
                if (Mem_SehRead(reinterpret_cast<const void*>(pos), buf.data(), toRead)) {
                    if (!wide) {
                        std::size_t start = 0;
                        bool inStr = false;
                        for (std::size_t i = 0; i < toRead; ++i) {
                            const unsigned char c = buf[i];
                            const bool okCh = (c >= 0x20 && c <= 0x7E);
                            if (okCh) {
                                if (!inStr) {
                                    inStr = true;
                                    start = i;
                                }
                            } else {
                                if (inStr && (i - start) >= minLen) {
                                    results.push_back({pos + start,
                                                       std::string(reinterpret_cast<const char*>(&buf[start]), i - start)});
                                    if (results.size() >= maxResults)
                                        break;
                                }
                                inStr = false;
                            }
                        }
                    } else {
                        std::size_t start = 0;
                        bool inStr = false;
                        std::wstring tmp;
                        for (std::size_t i = 0; i + 1 < toRead; i += 2) {
                            const wchar_t wc = static_cast<wchar_t>(buf[i] | (buf[i + 1] << 8));
                            const bool okCh = (wc >= 0x20 && wc <= 0x7E);
                            if (okCh) {
                                if (!inStr) {
                                    inStr = true;
                                    start = i;
                                    tmp.clear();
                                }
                                tmp.push_back(wc);
                            } else {
                                if (inStr && tmp.size() >= minLen) {
                                    results.push_back({pos + start, Mem_WideToUtf8(tmp.c_str())});
                                    if (results.size() >= maxResults)
                                        break;
                                }
                                inStr = false;
                            }
                        }
                    }
                }
                pos += toRead;
            }
        }
        cur = regEnd;
    }

    g_api.createtable(L, static_cast<int>(results.size()), 0);
    for (std::size_t i = 0; i < results.size(); ++i) {
        g_api.createtable(L, 0, 2);
        g_api.pushinteger(L, static_cast<long long>(results[i].addr));
        g_api.setfield(L, -2, "addr");
        g_api.pushlstring(L, results[i].text.data(), results[i].text.size());
        g_api.setfield(L, -2, "text");
        g_api.rawseti(L, -2, static_cast<long long>(i + 1));
    }
    return 1;
}

int LuaFindXrefs(lua_State* L) {
    std::uintptr_t target = 0;
    if (!GetAddressArg(L, 1, target))
        return PushNil(L);

    std::uintptr_t startAddr = 0x10000u;
    std::uintptr_t endAddr = 0x7FFFFFFFFFFFull;
    if (g_api.gettop(L) >= 2 && g_api.type(L, 2) == kLuaTString) {
        std::size_t mlen = 0;
        const char* ms = g_api.tolstring(L, 2, &mlen);
        MemModInfo m;
        if (!Mem_FindModuleByName(ms ? std::string(ms, mlen) : std::string(), m))
            return PushNil(L);
        startAddr = m.base;
        endAddr = m.base + m.size;
    }

    std::size_t maxResults = 256;
    if (g_api.gettop(L) >= 3 && g_api.type(L, 3) == kLuaTNumber) {
        int ok = 0;
        long long mr = g_api.tointegerx(L, 3, &ok);
        if (ok && mr > 0)
            maxResults = static_cast<std::size_t>(mr);
    }

    struct XrefHit {
        std::uintptr_t addr;
        const char* type;
    };
    std::vector<XrefHit> hits;

    constexpr std::size_t kChunk = 65536u;
    std::vector<std::uint8_t> buf(kChunk + 8);
    std::uintptr_t cur = startAddr;

    while (cur < endAddr && hits.size() < maxResults) {
        CheckAbort(L);
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQuery(reinterpret_cast<LPCVOID>(cur), &mbi, sizeof(mbi)) == 0)
            break;
        const std::uintptr_t regBase = reinterpret_cast<std::uintptr_t>(mbi.BaseAddress);
        const std::uintptr_t regEnd = regBase + mbi.RegionSize;
        if (regEnd <= cur)
            break;

        const std::uintptr_t scanStart = (cur > regBase) ? cur : regBase;
        const std::uintptr_t scanEnd = (regEnd < endAddr) ? regEnd : endAddr;

        if (mbi.State == MEM_COMMIT && Mem_IsReadableProtect(mbi.Protect) && scanEnd > scanStart) {
            const bool isExec = Mem_IsExecProtect(mbi.Protect);
            std::uintptr_t pos = scanStart;
            while (pos < scanEnd && hits.size() < maxResults) {
                CheckAbort(L);
                const std::size_t remain = scanEnd - pos;
                const std::size_t toRead = remain > (kChunk + 7) ? (kChunk + 7) : remain;
                if (toRead < 4)
                    break;

                if (Mem_SehRead(reinterpret_cast<const void*>(pos), buf.data(), toRead)) {
                    if (isExec) {
                        const std::size_t lim = toRead - 4;
                        for (std::size_t i = 0; i <= lim; ++i) {
                            std::int32_t disp = 0;
                            std::memcpy(&disp, &buf[i], 4);
                            const std::uintptr_t nextIp = pos + i + 4;
                            const std::uintptr_t dst = static_cast<std::uintptr_t>(
                                static_cast<std::int64_t>(nextIp) + static_cast<std::int64_t>(disp));
                            if (dst == target) {
                                hits.push_back({pos + i, "rip32"});
                                if (hits.size() >= maxResults)
                                    break;
                            }
                        }
                    }

                    if (hits.size() < maxResults && toRead >= 8) {
                        const std::size_t startAlign = (8 - (pos & 7u)) & 7u;
                        for (std::size_t i = startAlign; i + 8 <= toRead; i += 8) {
                            std::uint64_t val = 0;
                            std::memcpy(&val, &buf[i], 8);
                            if (val == static_cast<std::uint64_t>(target)) {
                                hits.push_back({pos + i, "ptr64"});
                                if (hits.size() >= maxResults)
                                    break;
                            }
                        }
                    }
                }
                if (pos + kChunk >= scanEnd)
                    break;
                pos += kChunk;
            }
        }
        cur = regEnd;
    }

    g_api.createtable(L, static_cast<int>(hits.size()), 0);
    for (std::size_t i = 0; i < hits.size(); ++i) {
        g_api.createtable(L, 0, 2);
        g_api.pushinteger(L, static_cast<long long>(hits[i].addr));
        g_api.setfield(L, -2, "addr");
        g_api.pushstring(L, hits[i].type);
        g_api.setfield(L, -2, "type");
        g_api.rawseti(L, -2, static_cast<long long>(i + 1));
    }
    return 1;
}

void RegisterFn(lua_State* L, const char* name, lua_CFunction fn) {
    g_api.pushcclosure(L, fn, 0);
    g_api.setglobal(L, name);
}

} // namespace

void LuaMem_Register(const LuaApi& api, lua_State* L, const std::atomic<bool>* abortFlag) {
    g_api = api;
    g_abort = abortFlag;

    RegisterFn(L, "getAddress", LuaGetAddress);
    RegisterFn(L, "enumModules", LuaEnumModules);
    RegisterFn(L, "getModuleBase", LuaGetModuleBase);
    RegisterFn(L, "getProcAddress", LuaGetProcAddress);
    RegisterFn(L, "memInfo", LuaMemInfo);

    RegisterFn(L, "readByte", LuaReadScalar<std::uint8_t>);
    RegisterFn(L, "readSmallInteger", LuaReadScalar<std::int16_t>);
    RegisterFn(L, "readInt16", LuaReadScalar<std::int16_t>);
    RegisterFn(L, "readInteger", LuaReadScalar<std::int32_t>);
    RegisterFn(L, "readInt32", LuaReadScalar<std::int32_t>);
    RegisterFn(L, "readUInt32", LuaReadScalar<std::uint32_t>);
    RegisterFn(L, "readQword", LuaReadScalar<std::int64_t>);
    RegisterFn(L, "readInt64", LuaReadScalar<std::int64_t>);
    RegisterFn(L, "readPointer", LuaReadScalar<std::uintptr_t>);
    RegisterFn(L, "readFloat", LuaReadScalar<float, true>);
    RegisterFn(L, "readDouble", LuaReadScalar<double, true>);
    RegisterFn(L, "readBytes", LuaReadBytes);
    RegisterFn(L, "readRawBytes", LuaReadRawBytes);
    RegisterFn(L, "readString", LuaReadString);
    RegisterFn(L, "readPointerChain", LuaReadPointerChain);

    RegisterFn(L, "writeByte", LuaWriteScalar<std::uint8_t>);
    RegisterFn(L, "writeSmallInteger", LuaWriteScalar<std::int16_t>);
    RegisterFn(L, "writeInt16", LuaWriteScalar<std::int16_t>);
    RegisterFn(L, "writeInteger", LuaWriteScalar<std::int32_t>);
    RegisterFn(L, "writeInt32", LuaWriteScalar<std::int32_t>);
    RegisterFn(L, "writeQword", LuaWriteScalar<std::int64_t>);
    RegisterFn(L, "writeInt64", LuaWriteScalar<std::int64_t>);
    RegisterFn(L, "writeFloat", LuaWriteScalar<float, true>);
    RegisterFn(L, "writeDouble", LuaWriteScalar<double, true>);
    RegisterFn(L, "writeBytes", LuaWriteBytes);
    RegisterFn(L, "writeString", LuaWriteString);

    RegisterFn(L, "aobScan", LuaAobScan);
    RegisterFn(L, "aobScanModule", LuaAobScanModule);
    RegisterFn(L, "findString", LuaFindString);
    RegisterFn(L, "dumpStrings", LuaDumpStrings);
    RegisterFn(L, "findXrefs", LuaFindXrefs);
}