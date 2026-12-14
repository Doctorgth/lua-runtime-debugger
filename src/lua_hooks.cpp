#include "lua_hooks.h"

#include "lua_ffi.h"
#include "lua_host.h"
#include "lua_mem_utils.h"
#include "x64_disasm.h"

#include <tlhelp32.h>

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace {

LuaApi g_api{};

struct VTableHook {
    std::uint32_t id = 0;
    bool isShadow = false;
    std::uintptr_t objAddr = 0;
    std::uintptr_t origVtable = 0;
    void* shadowVtableMem = nullptr;
    std::uintptr_t slotAddr = 0;
    std::uintptr_t origFn = 0;
    std::uint32_t cbId = 0;
};

struct InlineHook {
    std::uint32_t id = 0;
    std::uintptr_t target = 0;
    std::vector<std::uint8_t> origBytes;
    void* trampPage = nullptr;
    std::uintptr_t trampAddr = 0;
    std::uint32_t cbId = 0;
};

enum class BpType : std::uint8_t {
    HwExec = 0,
    HwWrite = 1,
    HwReadWrite = 2,
    PageGuard = 3
};

enum class RegId : std::int8_t {
    None = -1,
    Rax = 0, Rbx, Rcx, Rdx, Rsi, Rdi, Rbp, Rsp,
    R8, R9, R10, R11, R12, R13, R14, R15, Rip
};

struct CaptureSpec {
    std::string name;
    RegId ptrReg = RegId::None;
    std::int64_t ptrImm = 0;
    bool deref = false;
    std::int64_t derefOffset = 0;
    RegId sizeReg = RegId::None;
    std::size_t sizeImm = 64;
    std::size_t maxSize = 4096;
};

struct BpEntry {
    std::uint32_t id = 0;
    std::uintptr_t addr = 0;
    BpType type = BpType::HwExec;
    int drSlot = -1;
    std::uintptr_t pageBase = 0;
    DWORD origProtect = 0;
    std::string tag;
    int luaRef = kLuaNoRef;
    std::vector<CaptureSpec> captures;
    bool active = true;
    ULONGLONG disabledAtMs = 0;
};

std::mutex g_hookMu;
std::vector<VTableHook> g_vtHooks;
std::vector<InlineHook> g_inlineHooks;
std::uint32_t g_nextHookId = 1;

std::mutex g_bpMu;
std::vector<BpEntry> g_bps;
std::map<DWORD, std::uintptr_t> g_pendingGuardRearm;
std::uint32_t g_nextBpId = 1;
PVOID g_vehHandle = nullptr;

// --- VTable Hooks ---

std::size_t CountVTableSlots(std::uintptr_t vtable) {
    std::size_t count = 0;
    for (std::size_t i = 0; i < 512; ++i) {
        std::uintptr_t fn = 0;
        if (!Mem_SafeRead(vtable + i * 8, &fn, 8) || fn < 0x10000u)
            break;
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQuery(reinterpret_cast<LPCVOID>(fn), &mbi, sizeof(mbi)) == 0 ||
            mbi.State != MEM_COMMIT || !Mem_IsExecProtect(mbi.Protect))
            break;
        ++count;
    }
    return count;
}

bool RemoveVTableHookById(std::uint32_t id) {
    VTableHook vh;
    bool found = false;
    {
        std::lock_guard<std::mutex> lock(g_hookMu);
        for (auto it = g_vtHooks.begin(); it != g_vtHooks.end(); ++it) {
            if (it->id == id) {
                vh = *it;
                g_vtHooks.erase(it);
                found = true;
                break;
            }
        }
    }
    if (!found)
        return false;

    if (vh.isShadow) {
        Mem_SafeWrite(vh.objAddr, &vh.origVtable, sizeof(vh.origVtable));
        if (vh.shadowVtableMem)
            VirtualFree(vh.shadowVtableMem, 0, MEM_RELEASE);
    } else {
        Mem_SafeWrite(vh.slotAddr, &vh.origFn, sizeof(vh.origFn));
    }
    Ffi_FreeCallbackById(vh.cbId);
    return true;
}

int LuaUnhookVTable(lua_State* L) {
    std::uint32_t id = 0;
    if (g_api.type(L, 1) == kLuaTTable) {
        g_api.getfield(L, 1, "id");
        id = static_cast<std::uint32_t>(g_api.tointegerx(L, -1, nullptr));
        g_api.settop(L, g_api.gettop(L) - 1);
    } else {
        id = static_cast<std::uint32_t>(g_api.tointegerx(L, 1, nullptr));
    }
    g_api.pushboolean(L, (id > 0 && RemoveVTableHookById(id)) ? 1 : 0);
    return 1;
}

int InstallVTableHookImpl(lua_State* L, bool byByteOffset) {
    std::uintptr_t targetAddr = 0;
    if (!Mem_GetAddressArg(g_api, L, 1, targetAddr) || targetAddr == 0) {
        g_api.pushnil(L);
        return 1;
    }

    int okIdx = 0;
    long long slotOrOff = g_api.tointegerx(L, 2, &okIdx);
    if (!okIdx || slotOrOff < 0) {
        g_api.pushnil(L);
        return 1;
    }
    const std::size_t slotIndex = byByteOffset ? static_cast<std::size_t>(slotOrOff / 8)
                                               : static_cast<std::size_t>(slotOrOff);

    FfiType retType = FfiType::UInt64;
    if (g_api.type(L, 3) == kLuaTString) {
        std::size_t rlen = 0;
        const char* rs = g_api.tolstring(L, 3, &rlen);
        if (!rs || !Ffi_ParseTypeName(std::string(rs, rlen), retType)) {
            g_api.pushnil(L);
            return 1;
        }
    }

    std::vector<FfiType> argTypes;
    if (g_api.type(L, 4) != kLuaTNil) {
        if (!Ffi_ParseArgTypes(g_api, L, 4, argTypes)) {
            g_api.pushnil(L);
            return 1;
        }
    }

    if (g_api.type(L, 5) != kLuaTFunction) {
        g_api.pushnil(L);
        return 1;
    }

    bool shadowMode = false;
    if (g_api.gettop(L) >= 6 && g_api.type(L, 6) == kLuaTBoolean)
        shadowMode = (g_api.toboolean(L, 6) != 0);

    // Determine whether targetAddr is an object pointer or directly a vtable pointer.
    std::uintptr_t vtable = targetAddr;
    std::uintptr_t objAddr = 0;
    std::uintptr_t firstSlot = 0;
    MEMORY_BASIC_INFORMATION mbi{};
    if (Mem_SafeRead(targetAddr, &firstSlot, sizeof(firstSlot)) &&
        VirtualQuery(reinterpret_cast<LPCVOID>(firstSlot), &mbi, sizeof(mbi)) &&
        mbi.State == MEM_COMMIT && Mem_IsReadableProtect(mbi.Protect) && !Mem_IsExecProtect(mbi.Protect)) {
        // targetAddr points to a vtable pointer -> targetAddr is an object!
        objAddr = targetAddr;
        vtable = firstSlot;
    } else if (shadowMode) {
        // User requested shadow mode on object pointer
        objAddr = targetAddr;
        if (!Mem_SafeRead(objAddr, &vtable, sizeof(vtable)) || vtable == 0) {
            g_api.pushnil(L);
            return 1;
        }
    }

    std::uintptr_t origFn = 0;
    const std::uintptr_t slotAddr = vtable + slotIndex * 8;
    if (!Mem_SafeRead(slotAddr, &origFn, sizeof(origFn)) || origFn == 0) {
        g_api.pushnil(L);
        return 1;
    }

    g_api.pushvalue(L, 5);
    const int luaRef = g_api.ref(L, kLuaRegistryIndex);

    std::uint32_t cbId = 0;
    void* stub = Ffi_CreateCallbackStub(retType, argTypes, luaRef, cbId, origFn, false, true);
    if (!stub) {
        g_api.unref(L, kLuaRegistryIndex, luaRef);
        g_api.pushnil(L);
        return 1;
    }

    VTableHook vh{};
    vh.origFn = origFn;
    vh.cbId = cbId;

    if (shadowMode && objAddr != 0) {
        std::size_t nSlots = CountVTableSlots(vtable);
        if (nSlots <= slotIndex)
            nSlots = slotIndex + 1;
        // Preserve RTTI pointer at vtable[-1] if readable!
        const std::size_t totalBytes = (nSlots + 1) * 8;
        void* mem = VirtualAlloc(nullptr, totalBytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!mem) {
            Ffi_FreeCallbackById(cbId);
            g_api.pushnil(L);
            return 1;
        }
        auto* newVt = reinterpret_cast<std::uintptr_t*>(mem);
        std::uintptr_t rttiCol = 0;
        Mem_SafeRead(vtable - 8, &rttiCol, 8);
        newVt[0] = rttiCol;
        for (std::size_t i = 0; i < nSlots; ++i) {
            std::uintptr_t p = 0;
            Mem_SafeRead(vtable + i * 8, &p, 8);
            newVt[1 + i] = p;
        }
        newVt[1 + slotIndex] = reinterpret_cast<std::uintptr_t>(stub);

        const std::uintptr_t newVtPtr = reinterpret_cast<std::uintptr_t>(&newVt[1]);
        if (!Mem_SafeWrite(objAddr, &newVtPtr, sizeof(newVtPtr))) {
            VirtualFree(mem, 0, MEM_RELEASE);
            Ffi_FreeCallbackById(cbId);
            g_api.pushnil(L);
            return 1;
        }

        vh.isShadow = true;
        vh.objAddr = objAddr;
        vh.origVtable = vtable;
        vh.shadowVtableMem = mem;
        vh.slotAddr = reinterpret_cast<std::uintptr_t>(&newVt[1 + slotIndex]);
    } else {
        const std::uintptr_t stubAddr = reinterpret_cast<std::uintptr_t>(stub);
        if (!Mem_SafeWrite(slotAddr, &stubAddr, sizeof(stubAddr))) {
            Ffi_FreeCallbackById(cbId);
            g_api.pushnil(L);
            return 1;
        }
        vh.isShadow = false;
        vh.slotAddr = slotAddr;
    }

    {
        std::lock_guard<std::mutex> lock(g_hookMu);
        vh.id = g_nextHookId++;
        g_vtHooks.push_back(vh);
    }

    g_api.createtable(L, 0, 4);
    g_api.pushinteger(L, static_cast<long long>(vh.id));
    g_api.setfield(L, -2, "id");
    g_api.pushinteger(L, static_cast<long long>(vh.origFn));
    g_api.setfield(L, -2, "original");
    g_api.pushinteger(L, static_cast<long long>(vh.slotAddr));
    g_api.setfield(L, -2, "slotAddr");
    g_api.pushcclosure(L, LuaUnhookVTable, 0);
    g_api.setfield(L, -2, "unhook");
    return 1;
}

int LuaHookVTable(lua_State* L) {
    return InstallVTableHookImpl(L, false);
}

int LuaHookVTableOffset(lua_State* L) {
    return InstallVTableHookImpl(L, true);
}

// --- Inline Detour Hooks ---

void* AllocNear2GB(std::uintptr_t target, std::size_t size) {
    const std::uintptr_t minAddr = (target > 0x70000000u) ? (target - 0x70000000u) : 0x10000u;
    const std::uintptr_t maxAddr = target + 0x70000000u;

    SYSTEM_INFO si{};
    GetSystemInfo(&si);
    const std::uintptr_t gran = si.dwAllocationGranularity ? si.dwAllocationGranularity : 0x10000u;

    std::uintptr_t cur = (minAddr + gran - 1) & ~(gran - 1);
    while (cur < maxAddr) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQuery(reinterpret_cast<LPCVOID>(cur), &mbi, sizeof(mbi)) == 0)
            break;
        if (mbi.State == MEM_FREE && mbi.RegionSize >= size) {
            const std::uintptr_t aligned = (reinterpret_cast<std::uintptr_t>(mbi.BaseAddress) + gran - 1) & ~(gran - 1);
            if (aligned + size <= reinterpret_cast<std::uintptr_t>(mbi.BaseAddress) + mbi.RegionSize) {
                void* p = VirtualAlloc(reinterpret_cast<void*>(aligned), size,
                                       MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
                if (p)
                    return p;
            }
        }
        const std::uintptr_t next = reinterpret_cast<std::uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
        if (next <= cur)
            break;
        cur = (next + gran - 1) & ~(gran - 1);
    }
    return nullptr;
}

void EmitAbsJump64(std::uint8_t* dst, std::uintptr_t target) {
    // FF 25 00 00 00 00 <8-byte target>
    dst[0] = 0xFF;
    dst[1] = 0x25;
    std::uint32_t z = 0;
    std::memcpy(dst + 2, &z, 4);
    std::memcpy(dst + 6, &target, 8);
}

bool RemoveInlineHookById(std::uint32_t id) {
    InlineHook ih;
    bool found = false;
    {
        std::lock_guard<std::mutex> lock(g_hookMu);
        for (auto it = g_inlineHooks.begin(); it != g_inlineHooks.end(); ++it) {
            if (it->id == id) {
                ih = *it;
                g_inlineHooks.erase(it);
                found = true;
                break;
            }
        }
    }
    if (!found)
        return false;

    Mem_SafeWrite(ih.target, ih.origBytes.data(), ih.origBytes.size());
    if (ih.trampPage)
        VirtualFree(ih.trampPage, 0, MEM_RELEASE);
    if (ih.cbId != 0)
        Ffi_FreeCallbackById(ih.cbId);
    return true;
}

int LuaUnhookFunction(lua_State* L) {
    std::uint32_t id = 0;
    if (g_api.type(L, 1) == kLuaTTable) {
        g_api.getfield(L, 1, "id");
        id = static_cast<std::uint32_t>(g_api.tointegerx(L, -1, nullptr));
        g_api.settop(L, g_api.gettop(L) - 1);
    } else {
        id = static_cast<std::uint32_t>(g_api.tointegerx(L, 1, nullptr));
    }
    g_api.pushboolean(L, (id > 0 && RemoveInlineHookById(id)) ? 1 : 0);
    return 1;
}

bool BuildTrampolineAndPatch(std::uintptr_t target, std::uintptr_t detourTarget,
                             std::vector<std::uint8_t>& origBytesOut,
                             void*& trampPageOut, std::uintptr_t& trampAddrOut) {
    void* page = AllocNear2GB(target, 4096);
    const bool nearMode = (page != nullptr);
    if (!page)
        page = VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!page)
        return false;

    const std::size_t minPatch = nearMode ? 5 : 14;
    std::size_t copied = 0;
    std::vector<std::uint8_t> trampCode;

    while (copied < minPatch) {
        std::uint8_t buf[15]{};
        std::size_t avail = 0;
        while (avail < 15 && Mem_SafeRead(target + copied + avail, buf + avail, 1))
            ++avail;
        X64Insn insn;
        if (avail == 0 || !X64_Decode(target + copied, buf, avail, insn) || insn.length == 0) {
            VirtualFree(page, 0, MEM_RELEASE);
            return false;
        }

        const std::uintptr_t newInsnAddr = reinterpret_cast<std::uintptr_t>(page) + trampCode.size();
        if (insn.hasRipTarget && nearMode) {
            if (insn.ripDispSize == 4) {
                std::vector<std::uint8_t> tmp(insn.bytes, insn.bytes + insn.length);
                const std::uintptr_t newEnd = newInsnAddr + insn.length;
                const std::int64_t newDisp = static_cast<std::int64_t>(insn.target) - static_cast<std::int64_t>(newEnd);
                if (newDisp < INT32_MIN || newDisp > INT32_MAX) {
                    VirtualFree(page, 0, MEM_RELEASE);
                    return false;
                }
                const std::int32_t d32 = static_cast<std::int32_t>(newDisp);
                std::memcpy(tmp.data() + insn.ripDispOffset, &d32, 4);
                trampCode.insert(trampCode.end(), tmp.begin(), tmp.end());
            } else if (insn.ripDispSize == 1 && insn.isJmp) {
                // Convert EB rel8 -> E9 rel32
                const std::int64_t newDisp = static_cast<std::int64_t>(insn.target) - static_cast<std::int64_t>(newInsnAddr + 5);
                const std::int32_t d32 = static_cast<std::int32_t>(newDisp);
                trampCode.push_back(0xE9);
                const auto* p = reinterpret_cast<const std::uint8_t*>(&d32);
                trampCode.insert(trampCode.end(), p, p + 4);
            } else if (insn.ripDispSize == 1 && insn.isCondJmp) {
                // Convert 7x rel8 -> 0F 8x rel32
                const std::uint8_t jccOp = static_cast<std::uint8_t>(0x80 + (insn.bytes[0] & 0xF));
                const std::int64_t newDisp = static_cast<std::int64_t>(insn.target) - static_cast<std::int64_t>(newInsnAddr + 6);
                const std::int32_t d32 = static_cast<std::int32_t>(newDisp);
                trampCode.push_back(0x0F);
                trampCode.push_back(jccOp);
                const auto* p = reinterpret_cast<const std::uint8_t*>(&d32);
                trampCode.insert(trampCode.end(), p, p + 4);
            } else {
                trampCode.insert(trampCode.end(), insn.bytes, insn.bytes + insn.length);
            }
        } else {
            trampCode.insert(trampCode.end(), insn.bytes, insn.bytes + insn.length);
        }

        copied += insn.length;
    }

    // Append jump back from trampoline to target + copied
    const std::size_t backOff = trampCode.size();
    trampCode.resize(backOff + 14);
    EmitAbsJump64(trampCode.data() + backOff, target + copied);

    // Relay stub at offset 512 inside trampoline page for near E9 jump
    std::uint8_t* pPage = static_cast<std::uint8_t*>(page);
    std::memcpy(pPage, trampCode.data(), trampCode.size());

    std::vector<std::uint8_t> orig(copied);
    if (!Mem_SafeRead(target, orig.data(), copied)) {
        VirtualFree(page, 0, MEM_RELEASE);
        return false;
    }

    if (nearMode) {
        std::uint8_t* relay = pPage + 512;
        EmitAbsJump64(relay, detourTarget);
        const std::int64_t rel = static_cast<std::int64_t>(reinterpret_cast<std::uintptr_t>(relay)) -
                                 static_cast<std::int64_t>(target + 5);
        std::vector<std::uint8_t> patch(copied, 0x90);
        patch[0] = 0xE9;
        const std::int32_t rel32 = static_cast<std::int32_t>(rel);
        std::memcpy(patch.data() + 1, &rel32, 4);
        if (!Mem_SafeWrite(target, patch.data(), patch.size())) {
            VirtualFree(page, 0, MEM_RELEASE);
            return false;
        }
    } else {
        std::vector<std::uint8_t> patch(copied, 0x90);
        EmitAbsJump64(patch.data(), detourTarget);
        if (!Mem_SafeWrite(target, patch.data(), patch.size())) {
            VirtualFree(page, 0, MEM_RELEASE);
            return false;
        }
    }

    FlushInstructionCache(GetCurrentProcess(), page, 1024);
    origBytesOut = std::move(orig);
    trampPageOut = page;
    trampAddrOut = reinterpret_cast<std::uintptr_t>(page);
    return true;
}

int LuaHookFunction(lua_State* L) {
    std::uintptr_t target = 0;
    if (!Mem_GetAddressArg(g_api, L, 1, target) || target == 0) {
        g_api.pushnil(L);
        return 1;
    }

    FfiType retType = FfiType::UInt64;
    if (g_api.type(L, 2) == kLuaTString) {
        std::size_t rlen = 0;
        const char* rs = g_api.tolstring(L, 2, &rlen);
        if (!rs || !Ffi_ParseTypeName(std::string(rs, rlen), retType)) {
            g_api.pushnil(L);
            return 1;
        }
    }

    std::vector<FfiType> argTypes;
    if (g_api.type(L, 3) != kLuaTNil) {
        if (!Ffi_ParseArgTypes(g_api, L, 3, argTypes)) {
            g_api.pushnil(L);
            return 1;
        }
    }

    if (g_api.type(L, 4) != kLuaTFunction) {
        g_api.pushnil(L);
        return 1;
    }

    g_api.pushvalue(L, 4);
    const int luaRef = g_api.ref(L, kLuaRegistryIndex);

    std::uint32_t cbId = 0;
    void* stub = Ffi_CreateCallbackStub(retType, argTypes, luaRef, cbId, 0, false, true);
    if (!stub) {
        g_api.unref(L, kLuaRegistryIndex, luaRef);
        g_api.pushnil(L);
        return 1;
    }

    InlineHook ih{};
    ih.target = target;
    ih.cbId = cbId;
    if (!BuildTrampolineAndPatch(target, reinterpret_cast<std::uintptr_t>(stub),
                                 ih.origBytes, ih.trampPage, ih.trampAddr)) {
        Ffi_FreeCallbackById(cbId);
        g_api.pushnil(L);
        return 1;
    }
    Ffi_SetCallbackFallback(cbId, ih.trampAddr);

    {
        std::lock_guard<std::mutex> lock(g_hookMu);
        ih.id = g_nextHookId++;
        g_inlineHooks.push_back(ih);
    }

    g_api.createtable(L, 0, 4);
    g_api.pushinteger(L, static_cast<long long>(ih.id));
    g_api.setfield(L, -2, "id");
    g_api.pushinteger(L, static_cast<long long>(ih.target));
    g_api.setfield(L, -2, "target");
    g_api.pushinteger(L, static_cast<long long>(ih.trampAddr));
    g_api.setfield(L, -2, "trampoline");
    g_api.pushinteger(L, static_cast<long long>(ih.trampAddr));
    g_api.setfield(L, -2, "original");
    g_api.pushcclosure(L, LuaUnhookFunction, 0);
    g_api.setfield(L, -2, "unhook");
    return 1;
}

// --- VEH & Hardware Breakpoints ---

constexpr ULONGLONG kBpGraceMs = 3000;

void PurgeRetiredBreakpointsLocked(ULONGLONG now) {
    g_bps.erase(std::remove_if(g_bps.begin(), g_bps.end(), [now](const BpEntry& bp) {
        return !bp.active && (now - bp.disabledAtMs) > kBpGraceMs;
    }), g_bps.end());
}

RegId ParseRegId(const std::string& name) {
    std::string t;
    t.reserve(name.size());
    for (char c : name) {
        if (!std::isspace(static_cast<unsigned char>(c)))
            t.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    if (t == "rax") return RegId::Rax;
    if (t == "rbx") return RegId::Rbx;
    if (t == "rcx") return RegId::Rcx;
    if (t == "rdx") return RegId::Rdx;
    if (t == "rsi") return RegId::Rsi;
    if (t == "rdi") return RegId::Rdi;
    if (t == "rbp") return RegId::Rbp;
    if (t == "rsp") return RegId::Rsp;
    if (t == "r8")  return RegId::R8;
    if (t == "r9")  return RegId::R9;
    if (t == "r10") return RegId::R10;
    if (t == "r11") return RegId::R11;
    if (t == "r12") return RegId::R12;
    if (t == "r13") return RegId::R13;
    if (t == "r14") return RegId::R14;
    if (t == "r15") return RegId::R15;
    if (t == "rip") return RegId::Rip;
    return RegId::None;
}

bool ParseRegOffsetExpr(const std::string& expr, RegId& outReg, std::int64_t& outImm) {
    outReg = RegId::None;
    outImm = 0;
    std::string s;
    for (char c : expr) {
        if (!std::isspace(static_cast<unsigned char>(c)))
            s.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    if (s.empty())
        return false;

    std::size_t opPos = std::string::npos;
    bool neg = false;
    for (std::size_t i = 1; i < s.size(); ++i) {
        if (s[i] == '+' || s[i] == '-') {
            opPos = i;
            neg = (s[i] == '-');
            break;
        }
    }

    if (opPos != std::string::npos) {
        const std::string lhs = s.substr(0, opPos);
        const std::string rhs = s.substr(opPos + 1);
        outReg = ParseRegId(lhs);
        if (outReg == RegId::None || rhs.empty())
            return false;
        char* end = nullptr;
        unsigned long long v = std::strtoull(rhs.c_str(), &end, 0);
        if (!end || *end != '\0')
            return false;
        outImm = neg ? -static_cast<std::int64_t>(v) : static_cast<std::int64_t>(v);
        return true;
    }

    RegId r = ParseRegId(s);
    if (r != RegId::None) {
        outReg = r;
        outImm = 0;
        return true;
    }

    char* end = nullptr;
    unsigned long long v = std::strtoull(s.c_str(), &end, 0);
    if (!end || *end != '\0')
        return false;
    outImm = static_cast<std::int64_t>(v);
    return true;
}

std::uint64_t GetCtxRegValue(const CONTEXT* ctx, RegId r) {
    switch (r) {
    case RegId::Rax: return ctx->Rax;
    case RegId::Rbx: return ctx->Rbx;
    case RegId::Rcx: return ctx->Rcx;
    case RegId::Rdx: return ctx->Rdx;
    case RegId::Rsi: return ctx->Rsi;
    case RegId::Rdi: return ctx->Rdi;
    case RegId::Rbp: return ctx->Rbp;
    case RegId::Rsp: return ctx->Rsp;
    case RegId::R8:  return ctx->R8;
    case RegId::R9:  return ctx->R9;
    case RegId::R10: return ctx->R10;
    case RegId::R11: return ctx->R11;
    case RegId::R12: return ctx->R12;
    case RegId::R13: return ctx->R13;
    case RegId::R14: return ctx->R14;
    case RegId::R15: return ctx->R15;
    case RegId::Rip: return ctx->Rip;
    default: return 0;
    }
}

std::vector<HostCapturedBuf> CaptureMemoryForBp(const BpEntry& bp, const CONTEXT* ctx) {
    std::vector<HostCapturedBuf> out;
    if (bp.captures.empty() || !ctx)
        return out;
    out.reserve(bp.captures.size());

    for (const auto& cap : bp.captures) {
        std::uintptr_t addr = 0;
        if (cap.ptrReg == RegId::None) {
            addr = static_cast<std::uintptr_t>(cap.ptrImm);
        } else {
            const std::int64_t base = static_cast<std::int64_t>(GetCtxRegValue(ctx, cap.ptrReg));
            addr = static_cast<std::uintptr_t>(base + cap.ptrImm);
        }
        if (addr == 0)
            continue;

        if (cap.deref) {
            std::uintptr_t ptrVal = 0;
            if (!Mem_SafeRead(addr, &ptrVal, sizeof(ptrVal)) || ptrVal == 0)
                continue;
            addr = static_cast<std::uintptr_t>(static_cast<std::int64_t>(ptrVal) + cap.derefOffset);
            if (addr == 0)
                continue;
        }

        std::size_t wantSize = cap.sizeImm;
        if (cap.sizeReg != RegId::None) {
            const std::uint64_t regSz = GetCtxRegValue(ctx, cap.sizeReg);
            wantSize = (regSz > cap.maxSize) ? cap.maxSize : static_cast<std::size_t>(regSz);
        }
        if (wantSize == 0)
            continue;
        if (wantSize > 65536u)
            wantSize = 65536u;

        HostCapturedBuf buf;
        buf.name = cap.name;
        buf.data.resize(wantSize);
        std::size_t got = 0;
        if (Mem_SafeReadPartial(addr, buf.data.data(), wantSize, got) && got > 0) {
            buf.data.resize(got);
            out.push_back(std::move(buf));
        }
    }
    return out;
}

bool ApplyHwBreakpointAllThreads(int slot, std::uintptr_t addr, BpType type, bool enable) {
    if (slot < 0 || slot > 3)
        return false;
    const DWORD pid = GetCurrentProcessId();
    const DWORD curTid = GetCurrentThreadId();
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE)
        return false;

    THREADENTRY32 te{};
    te.dwSize = sizeof(te);
    if (Thread32First(snap, &te)) {
        do {
            if (te.th32OwnerProcessID != pid || te.th32ThreadID == curTid)
                continue;
            HANDLE th = OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_SUSPEND_RESUME,
                                   FALSE, te.th32ThreadID);
            if (!th)
                continue;
            if (SuspendThread(th) != static_cast<DWORD>(-1)) {
                CONTEXT ctx{};
                ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
                if (GetThreadContext(th, &ctx)) {
                    DWORD64* drs[4] = {&ctx.Dr0, &ctx.Dr1, &ctx.Dr2, &ctx.Dr3};
                    if (enable) {
                        *drs[slot] = static_cast<DWORD64>(addr);
                        ctx.Dr7 |= (1ULL << (slot * 2));
                        const int shift = 16 + slot * 4;
                        ctx.Dr7 &= ~(0xFULL << shift);
                        DWORD64 rwBits = 0;
                        if (type == BpType::HwWrite) rwBits = 1;
                        else if (type == BpType::HwReadWrite) rwBits = 3;
                        DWORD64 lenBits = (type == BpType::HwExec) ? 0ULL : 2ULL;
                        ctx.Dr7 |= ((rwBits | (lenBits << 2)) << shift);
                    } else {
                        *drs[slot] = 0;
                        ctx.Dr7 &= ~(3ULL << (slot * 2));
                        ctx.Dr6 &= ~(1ULL << slot);
                    }
                    SetThreadContext(th, &ctx);
                }
                ResumeThread(th);
            }
            CloseHandle(th);
        } while (Thread32Next(snap, &te));
    }
    CloseHandle(snap);
    return true;
}

void PushContextToLuaTable(lua_State* L, const CONTEXT* ctx) {
    g_api.createtable(L, 0, 19);
    auto setR = [&](const char* k, DWORD64 v) {
        g_api.pushinteger(L, static_cast<long long>(v));
        g_api.setfield(L, -2, k);
    };
    setR("rax", ctx->Rax);
    setR("rbx", ctx->Rbx);
    setR("rcx", ctx->Rcx);
    setR("rdx", ctx->Rdx);
    setR("rsi", ctx->Rsi);
    setR("rdi", ctx->Rdi);
    setR("rbp", ctx->Rbp);
    setR("rsp", ctx->Rsp);
    setR("r8", ctx->R8);
    setR("r9", ctx->R9);
    setR("r10", ctx->R10);
    setR("r11", ctx->R11);
    setR("r12", ctx->R12);
    setR("r13", ctx->R13);
    setR("r14", ctx->R14);
    setR("r15", ctx->R15);
    setR("rip", ctx->Rip);
    setR("eflags", ctx->EFlags);
    setR("tid", GetCurrentThreadId());
}

void ReadBackContextFromLuaTable(lua_State* L, int tblIdx, CONTEXT* ctx) {
    auto getR = [&](const char* k, DWORD64& dst) {
        g_api.getfield(L, tblIdx, k);
        int ok = 0;
        long long v = g_api.tointegerx(L, -1, &ok);
        g_api.settop(L, g_api.gettop(L) - 1);
        if (ok)
            dst = static_cast<DWORD64>(v);
    };
    getR("rax", ctx->Rax);
    getR("rbx", ctx->Rbx);
    getR("rcx", ctx->Rcx);
    getR("rdx", ctx->Rdx);
    getR("rsi", ctx->Rsi);
    getR("rdi", ctx->Rdi);
    getR("rbp", ctx->Rbp);
    getR("rsp", ctx->Rsp);
    getR("r8", ctx->R8);
    getR("r9", ctx->R9);
    getR("rip", ctx->Rip);
}

void TriggerBpAction(const BpEntry& bp, CONTEXT* ctx) {
    if (bp.luaRef == kLuaNoRef) {
        auto captured = CaptureMemoryForBp(bp, ctx);
        LuaHost_PushRegEvent(bp.tag, ctx, {}, std::move(captured));
        return;
    }

    auto* vmMu = LuaHost_GetVmMutex();
    lua_State* L = LuaHost_GetState();
    if (!vmMu || !L || LuaHost_IsShuttingDown())
        return;

    std::lock_guard<std::recursive_mutex> lock(*vmMu);
    if (LuaHost_IsShuttingDown())
        return;

    // Re-verify breakpoint is still active with valid luaRef under VM lock.
    int curLuaRef = kLuaNoRef;
    {
        std::lock_guard<std::mutex> lockBp(g_bpMu);
        for (const auto& entry : g_bps) {
            if (entry.id == bp.id && entry.active) {
                curLuaRef = entry.luaRef;
                break;
            }
        }
    }
    if (curLuaRef == kLuaNoRef)
        return;

    const int topBefore = g_api.gettop(L);
    g_api.rawgeti(L, kLuaRegistryIndex, curLuaRef);
    if (g_api.type(L, -1) != kLuaTFunction) {
        g_api.settop(L, topBefore);
        return;
    }
    PushContextToLuaTable(L, ctx);
    const int tblIdx = g_api.gettop(L);

    g_api.pushvalue(L, tblIdx - 1);
    g_api.pushvalue(L, tblIdx);
    if (g_api.pcallk(L, 1, 0, 0, 0, nullptr) != kLuaOk) {
        std::size_t elen = 0;
        const char* es = g_api.tolstring(L, -1, &elen);
        LuaHost_LogLine(std::string("[Breakpoint Error] ") + (es ? std::string(es, elen) : "unknown"));
    } else {
        ReadBackContextFromLuaTable(L, tblIdx, ctx);
    }
    g_api.settop(L, topBefore);
}

LONG CALLBACK VehHandler(PEXCEPTION_POINTERS ep) {
    if (!ep || !ep->ExceptionRecord || !ep->ContextRecord)
        return EXCEPTION_CONTINUE_SEARCH;

    const DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == STATUS_GUARD_PAGE_VIOLATION) {
        const std::uintptr_t exAddr = reinterpret_cast<std::uintptr_t>(ep->ExceptionRecord->ExceptionAddress);
        const std::uintptr_t dataAddr = (ep->ExceptionRecord->NumberParameters >= 2)
                                            ? static_cast<std::uintptr_t>(ep->ExceptionRecord->ExceptionInformation[1])
                                            : 0;
        BpEntry matched{};
        bool hitPage = false;
        bool hitExact = false;

        {
            std::lock_guard<std::mutex> lock(g_bpMu);
            for (const auto& bp : g_bps) {
                if (!bp.active || bp.type != BpType::PageGuard)
                    continue;
                if ((exAddr >= bp.pageBase && exAddr < bp.pageBase + 4096) ||
                    (dataAddr >= bp.pageBase && dataAddr < bp.pageBase + 4096)) {
                    hitPage = true;
                    g_pendingGuardRearm[GetCurrentThreadId()] = bp.pageBase;
                    if (exAddr == bp.addr || dataAddr == bp.addr) {
                        matched = bp;
                        hitExact = true;
                        break;
                    }
                }
            }
        }
        if (hitPage) {
            if (hitExact)
                TriggerBpAction(matched, ep->ContextRecord);
            ep->ContextRecord->EFlags |= 0x100u;
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    } else if (code == STATUS_SINGLE_STEP) {
        bool handledGuard = false;
        {
            std::lock_guard<std::mutex> lock(g_bpMu);
            auto it = g_pendingGuardRearm.find(GetCurrentThreadId());
            if (it != g_pendingGuardRearm.end()) {
                const std::uintptr_t pg = it->second;
                g_pendingGuardRearm.erase(it);
                handledGuard = true;
                for (const auto& bp : g_bps) {
                    if (bp.active && bp.type == BpType::PageGuard && bp.pageBase == pg) {
                        DWORD tmp = 0;
                        VirtualProtect(reinterpret_cast<void*>(pg), 4096, bp.origProtect | PAGE_GUARD, &tmp);
                        break;
                    }
                }
            }
        }

        BpEntry matched{};
        bool hitActiveHw = false;
        int hitRetiredSlot = -1;
        const DWORD64 dr6 = ep->ContextRecord->Dr6;
        const std::uintptr_t rip = static_cast<std::uintptr_t>(ep->ContextRecord->Rip);

        if (dr6 & 0xFULL) {
            std::lock_guard<std::mutex> lock(g_bpMu);
            const ULONGLONG now = GetTickCount64();
            for (const auto& bp : g_bps) {
                if (!bp.active || bp.type == BpType::PageGuard || bp.drSlot < 0)
                    continue;
                if (dr6 & (1ULL << bp.drSlot)) {
                    if (bp.type == BpType::HwExec && bp.addr != rip)
                        continue;
                    matched = bp;
                    hitActiveHw = true;
                    break;
                }
            }
            if (!hitActiveHw) {
                for (const auto& bp : g_bps) {
                    if (!bp.active && bp.type != BpType::PageGuard && bp.drSlot >= 0 &&
                        (dr6 & (1ULL << bp.drSlot))) {
                        hitRetiredSlot = bp.drSlot;
                        break;
                    }
                }
            }
            PurgeRetiredBreakpointsLocked(now);
        }

        if (hitActiveHw) {
            ep->ContextRecord->Dr6 &= ~0xFULL;
            ep->ContextRecord->EFlags |= 0x10000u; // RF
            TriggerBpAction(matched, ep->ContextRecord);

            bool stillActive = false;
            {
                std::lock_guard<std::mutex> lock(g_bpMu);
                for (const auto& bp : g_bps) {
                    if (bp.id == matched.id && bp.active) {
                        stillActive = true;
                        break;
                    }
                }
            }
            if (!stillActive && matched.drSlot >= 0 && matched.drSlot < 4) {
                DWORD64* drs[4] = {
                    &ep->ContextRecord->Dr0, &ep->ContextRecord->Dr1,
                    &ep->ContextRecord->Dr2, &ep->ContextRecord->Dr3
                };
                *drs[matched.drSlot] = 0;
                ep->ContextRecord->Dr7 &= ~(3ULL << (matched.drSlot * 2));
            }
            return EXCEPTION_CONTINUE_EXECUTION;
        }

        if (hitRetiredSlot >= 0 && hitRetiredSlot < 4) {
            DWORD64* drs[4] = {
                &ep->ContextRecord->Dr0, &ep->ContextRecord->Dr1,
                &ep->ContextRecord->Dr2, &ep->ContextRecord->Dr3
            };
            *drs[hitRetiredSlot] = 0;
            ep->ContextRecord->Dr7 &= ~(3ULL << (hitRetiredSlot * 2));
            ep->ContextRecord->Dr6 &= ~(1ULL << hitRetiredSlot);
            ep->ContextRecord->EFlags |= 0x10000u; // RF
            return EXCEPTION_CONTINUE_EXECUTION;
        }

        if (handledGuard) {
            ep->ContextRecord->EFlags &= ~0x100u;
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }

    return EXCEPTION_CONTINUE_SEARCH;
}

void EnsureVehInstalled() {
    if (!g_vehHandle)
        g_vehHandle = AddVectoredExceptionHandler(1, VehHandler);
}

bool RemoveBreakpointByIdOrAddr(std::uint32_t id, std::uintptr_t addr, lua_State* L) {
    BpEntry bp{};
    bool found = false;
    bool keepPageGuard = false;
    int luaRefToFree = kLuaNoRef;

    {
        std::lock_guard<std::mutex> lock(g_bpMu);
        const ULONGLONG now = GetTickCount64();
        PurgeRetiredBreakpointsLocked(now);

        for (auto& entry : g_bps) {
            if (entry.active && ((id != 0 && entry.id == id) || (addr != 0 && entry.addr == addr))) {
                entry.active = false;
                entry.disabledAtMs = now;
                luaRefToFree = entry.luaRef;
                entry.luaRef = kLuaNoRef;
                bp = entry;
                found = true;
                break;
            }
        }
        if (found && bp.type == BpType::PageGuard) {
            for (const auto& entry : g_bps) {
                if (entry.active && entry.type == BpType::PageGuard && entry.pageBase == bp.pageBase) {
                    keepPageGuard = true;
                    break;
                }
            }
        }
    }
    if (!found)
        return false;

    if (bp.type == BpType::PageGuard) {
        if (!keepPageGuard) {
            DWORD tmp = 0;
            VirtualProtect(reinterpret_cast<void*>(bp.pageBase), 4096, bp.origProtect, &tmp);
        }
    } else if (bp.drSlot >= 0) {
        ApplyHwBreakpointAllThreads(bp.drSlot, 0, bp.type, false);
    }

    if (L && luaRefToFree != kLuaNoRef && g_api.unref)
        g_api.unref(L, kLuaRegistryIndex, luaRefToFree);
    return true;
}

bool ParseCaptureEntry(lua_State* L, int tblIdx, std::size_t index, CaptureSpec& out) {
    out = {};
    out.name = "cap_" + std::to_string(index);

    g_api.getfield(L, tblIdx, "name");
    if (g_api.type(L, -1) == kLuaTString) {
        std::size_t len = 0;
        const char* s = g_api.tolstring(L, -1, &len);
        if (s && len > 0)
            out.name.assign(s, len);
    }
    g_api.settop(L, g_api.gettop(L) - 1);

    bool hasPtr = false;
    g_api.getfield(L, tblIdx, "ptr");
    const int ptrType = g_api.type(L, -1);
    if (ptrType == kLuaTNumber) {
        int ok = 0;
        long long v = g_api.tointegerx(L, -1, &ok);
        if (ok) {
            out.ptrReg = RegId::None;
            out.ptrImm = static_cast<std::int64_t>(v);
            hasPtr = true;
        }
    } else if (ptrType == kLuaTString) {
        std::size_t len = 0;
        const char* s = g_api.tolstring(L, -1, &len);
        if (s && ParseRegOffsetExpr(std::string(s, len), out.ptrReg, out.ptrImm))
            hasPtr = true;
    }
    g_api.settop(L, g_api.gettop(L) - 1);
    if (!hasPtr)
        return false;

    g_api.getfield(L, tblIdx, "deref");
    if (g_api.type(L, -1) == kLuaTBoolean)
        out.deref = (g_api.toboolean(L, -1) != 0);
    g_api.settop(L, g_api.gettop(L) - 1);

    g_api.getfield(L, tblIdx, "offset");
    if (g_api.type(L, -1) == kLuaTNumber) {
        int ok = 0;
        long long v = g_api.tointegerx(L, -1, &ok);
        if (ok)
            out.derefOffset = static_cast<std::int64_t>(v);
    }
    g_api.settop(L, g_api.gettop(L) - 1);

    g_api.getfield(L, tblIdx, "derefOffset");
    if (g_api.type(L, -1) == kLuaTNumber) {
        int ok = 0;
        long long v = g_api.tointegerx(L, -1, &ok);
        if (ok)
            out.derefOffset = static_cast<std::int64_t>(v);
    }
    g_api.settop(L, g_api.gettop(L) - 1);

    g_api.getfield(L, tblIdx, "maxSize");
    if (g_api.type(L, -1) == kLuaTNumber) {
        int ok = 0;
        long long v = g_api.tointegerx(L, -1, &ok);
        if (ok && v > 0)
            out.maxSize = (v > 65536) ? 65536u : static_cast<std::size_t>(v);
    }
    g_api.settop(L, g_api.gettop(L) - 1);

    g_api.getfield(L, tblIdx, "size");
    const int szType = g_api.type(L, -1);
    if (szType == kLuaTNumber) {
        int ok = 0;
        long long v = g_api.tointegerx(L, -1, &ok);
        if (ok && v > 0)
            out.sizeImm = (v > 65536) ? 65536u : static_cast<std::size_t>(v);
    } else if (szType == kLuaTString) {
        std::size_t len = 0;
        const char* s = g_api.tolstring(L, -1, &len);
        if (s)
            out.sizeReg = ParseRegId(std::string(s, len));
    }
    g_api.settop(L, g_api.gettop(L) - 1);
    return true;
}

int LuaSetBreakpoint(lua_State* L) {
    std::uintptr_t addr = 0;
    if (!Mem_GetAddressArg(g_api, L, 1, addr) || addr == 0) {
        g_api.pushnil(L);
        return 1;
    }

    std::string typeStr = "HW_EXEC";
    if (g_api.gettop(L) >= 2 && g_api.type(L, 2) == kLuaTString) {
        std::size_t tlen = 0;
        const char* ts = g_api.tolstring(L, 2, &tlen);
        if (ts) typeStr.assign(ts, tlen);
    }
    for (char& c : typeStr)
        c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));

    BpType bpType = BpType::HwExec;
    if (typeStr == "HW_EXEC" || typeStr == "EXEC") bpType = BpType::HwExec;
    else if (typeStr == "HW_WRITE" || typeStr == "WRITE") bpType = BpType::HwWrite;
    else if (typeStr == "HW_READWRITE" || typeStr == "RW") bpType = BpType::HwReadWrite;
    else if (typeStr == "PAGE_GUARD" || typeStr == "GUARD") bpType = BpType::PageGuard;
    else {
        g_api.pushnil(L);
        g_api.pushstring(L, "unknown breakpoint type");
        return 2;
    }

    int luaRef = kLuaNoRef;
    std::string tag = "bp";
    std::vector<CaptureSpec> captures;

    const int arg3Type = g_api.type(L, 3);
    if (arg3Type == kLuaTFunction) {
        g_api.pushvalue(L, 3);
        luaRef = g_api.ref(L, kLuaRegistryIndex);
    } else if (arg3Type == kLuaTString) {
        std::size_t len = 0;
        const char* s = g_api.tolstring(L, 3, &len);
        if (s) tag.assign(s, len);
    } else if (arg3Type == kLuaTTable) {
        g_api.getfield(L, 3, "tag");
        if (g_api.type(L, -1) == kLuaTString) {
            std::size_t len = 0;
            const char* s = g_api.tolstring(L, -1, &len);
            if (s) tag.assign(s, len);
        }
        g_api.settop(L, g_api.gettop(L) - 1);

        g_api.getfield(L, 3, "capture");
        if (g_api.type(L, -1) == kLuaTTable) {
            const int capTblIdx = g_api.gettop(L);
            const std::size_t n = g_api.rawlen(L, capTblIdx);
            for (std::size_t i = 1; i <= n; ++i) {
                g_api.rawgeti(L, capTblIdx, static_cast<long long>(i));
                if (g_api.type(L, -1) == kLuaTTable) {
                    CaptureSpec cs;
                    if (ParseCaptureEntry(L, g_api.gettop(L), i, cs))
                        captures.push_back(std::move(cs));
                }
                g_api.settop(L, capTblIdx);
            }
        }
        g_api.settop(L, g_api.gettop(L) - 1);
    }

    BpEntry bp{};
    bp.addr = addr;
    bp.type = bpType;
    bp.tag = tag;
    bp.luaRef = luaRef;
    bp.captures = std::move(captures);
    bp.active = true;

    {
        std::lock_guard<std::mutex> lock(g_bpMu);
        PurgeRetiredBreakpointsLocked(GetTickCount64());
        EnsureVehInstalled();
        if (bpType != BpType::PageGuard) {
            bool used[4]{};
            for (const auto& existing : g_bps) {
                if (existing.active && existing.type != BpType::PageGuard &&
                    existing.drSlot >= 0 && existing.drSlot < 4)
                    used[existing.drSlot] = true;
            }
            int freeSlot = -1;
            for (int s = 0; s < 4; ++s) {
                if (!used[s]) {
                    freeSlot = s;
                    break;
                }
            }
            if (freeSlot < 0) {
                if (luaRef != kLuaNoRef)
                    g_api.unref(L, kLuaRegistryIndex, luaRef);
                g_api.pushnil(L);
                g_api.pushstring(L, "all 4 hardware debug registers (DR0..DR3) are busy");
                return 2;
            }
            bp.drSlot = freeSlot;
        } else {
            bp.pageBase = addr & ~0xFFFULL;
            MEMORY_BASIC_INFORMATION mbi{};
            if (VirtualQuery(reinterpret_cast<LPCVOID>(bp.pageBase), &mbi, sizeof(mbi)) == 0) {
                if (luaRef != kLuaNoRef)
                    g_api.unref(L, kLuaRegistryIndex, luaRef);
                g_api.pushnil(L);
                return 1;
            }
            bp.origProtect = mbi.Protect & ~PAGE_GUARD;
            DWORD tmp = 0;
            if (!VirtualProtect(reinterpret_cast<void*>(bp.pageBase), 4096, bp.origProtect | PAGE_GUARD, &tmp)) {
                if (luaRef != kLuaNoRef)
                    g_api.unref(L, kLuaRegistryIndex, luaRef);
                g_api.pushnil(L);
                return 1;
            }
        }
        bp.id = g_nextBpId++;
        g_bps.push_back(bp);
    }

    if (bpType != BpType::PageGuard)
        ApplyHwBreakpointAllThreads(bp.drSlot, addr, bpType, true);

    g_api.pushinteger(L, static_cast<long long>(bp.id));
    return 1;
}

int LuaRemoveBreakpoint(lua_State* L) {
    int ok = 0;
    long long v = g_api.tointegerx(L, 1, &ok);
    if (!ok || v <= 0) {
        g_api.pushboolean(L, 0);
        return 1;
    }
    const bool byId = RemoveBreakpointByIdOrAddr(static_cast<std::uint32_t>(v), 0, L);
    const bool byAddr = byId ? true : RemoveBreakpointByIdOrAddr(0, static_cast<std::uintptr_t>(v), L);
    g_api.pushboolean(L, byAddr ? 1 : 0);
    return 1;
}

int LuaClearBreakpoints(lua_State* L) {
    std::vector<std::uint32_t> bpIds;
    {
        std::lock_guard<std::mutex> lock(g_bpMu);
        for (const auto& b : g_bps) {
            if (b.active)
                bpIds.push_back(b.id);
        }
    }
    for (std::uint32_t id : bpIds)
        RemoveBreakpointByIdOrAddr(id, 0, L);
    return 0;
}

void RegFn(lua_State* L, const char* name, lua_CFunction fn) {
    g_api.pushcclosure(L, fn, 0);
    g_api.setglobal(L, name);
}

} // namespace

void LuaHooks_Register(const LuaApi& api, lua_State* L) {
    g_api = api;

    RegFn(L, "hookVTable", LuaHookVTable);
    RegFn(L, "hookVTableOffset", LuaHookVTableOffset);
    RegFn(L, "unhookVTable", LuaUnhookVTable);
    RegFn(L, "hookFunction", LuaHookFunction);
    RegFn(L, "unhookFunction", LuaUnhookFunction);
    RegFn(L, "setBreakpoint", LuaSetBreakpoint);
    RegFn(L, "removeBreakpoint", LuaRemoveBreakpoint);
    RegFn(L, "clearBreakpoints", LuaClearBreakpoints);
}

void LuaHooks_CleanupAll(lua_State* L, bool removeVeh) {
    std::vector<std::uint32_t> vtIds;
    std::vector<std::uint32_t> inIds;
    {
        std::lock_guard<std::mutex> lock(g_hookMu);
        for (const auto& v : g_vtHooks) vtIds.push_back(v.id);
        for (const auto& i : g_inlineHooks) inIds.push_back(i.id);
    }
    for (std::uint32_t id : vtIds) RemoveVTableHookById(id);
    for (std::uint32_t id : inIds) RemoveInlineHookById(id);

    std::vector<std::uint32_t> bpIds;
    {
        std::lock_guard<std::mutex> lock(g_bpMu);
        for (const auto& b : g_bps) {
            if (b.active)
                bpIds.push_back(b.id);
        }
    }
    for (std::uint32_t id : bpIds) RemoveBreakpointByIdOrAddr(id, 0, L);

    if (removeVeh) {
        std::lock_guard<std::mutex> lock(g_bpMu);
        g_pendingGuardRearm.clear();
        g_bps.clear();
        if (g_vehHandle) {
            RemoveVectoredExceptionHandler(g_vehHandle);
            g_vehHandle = nullptr;
        }
    }
}
