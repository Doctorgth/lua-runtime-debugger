#include "lua_ffi.h"

#include "lua_host.h"
#include "lua_mem_utils.h"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

extern "C" {
std::uint64_t CallNativeAsm(void* fn, const std::uint64_t* args, std::size_t count, double* outXmm0);
void CallbackEntryAsm();
}

struct CallbackFrame {
    std::uint64_t gpr[4];
    std::uint64_t xmm[4];
    std::uint64_t* stackArgs;
    std::uint64_t outXmm0;
};

struct CallbackInfo {
    std::uint32_t id = 0;
    FfiType retType = FfiType::Void;
    std::vector<FfiType> argTypes;
    int luaRef = kLuaNoRef;
    void* stubMem = nullptr;
    std::uintptr_t fallbackAddr = 0;
    bool disableOnError = false;
    bool logOnce = true;
    bool disabled = false;
    bool errorLogged = false;
};

namespace {

LuaApi g_api{};
std::mutex g_cbMu;
std::vector<std::unique_ptr<CallbackInfo>> g_callbacks;
std::uint32_t g_nextCbId = 1;

bool SehCallNative(void* fn, const std::uint64_t* args, std::size_t count, double* outXmm0, std::uint64_t* outRax) {
    __try {
        *outRax = CallNativeAsm(fn, args, count, outXmm0);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

std::string Lower(std::string s) {
    for (char& c : s)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

void PushFfiValueToLua(lua_State* L, FfiType tp, std::uint64_t raw) {
    switch (tp) {
    case FfiType::Void:
        g_api.pushnil(L);
        break;
    case FfiType::Int8:
        g_api.pushinteger(L, static_cast<long long>(static_cast<std::int8_t>(raw & 0xFF)));
        break;
    case FfiType::UInt8:
        g_api.pushinteger(L, static_cast<long long>(raw & 0xFF));
        break;
    case FfiType::Int16:
        g_api.pushinteger(L, static_cast<long long>(static_cast<std::int16_t>(raw & 0xFFFF)));
        break;
    case FfiType::UInt16:
        g_api.pushinteger(L, static_cast<long long>(raw & 0xFFFF));
        break;
    case FfiType::Int32:
        g_api.pushinteger(L, static_cast<long long>(static_cast<std::int32_t>(raw & 0xFFFFFFFFu)));
        break;
    case FfiType::UInt32:
        g_api.pushinteger(L, static_cast<long long>(raw & 0xFFFFFFFFu));
        break;
    case FfiType::Int64:
    case FfiType::UInt64:
    case FfiType::Ptr:
        g_api.pushinteger(L, static_cast<long long>(raw));
        break;
    case FfiType::Bool:
        g_api.pushboolean(L, (raw & 0xFF) ? 1 : 0);
        break;
    case FfiType::Float: {
        std::uint32_t bits = static_cast<std::uint32_t>(raw & 0xFFFFFFFFu);
        float f = 0.0f;
        std::memcpy(&f, &bits, sizeof(f));
        g_api.pushnumber(L, static_cast<double>(f));
        break;
    }
    case FfiType::Double: {
        double d = 0.0;
        std::memcpy(&d, &raw, sizeof(d));
        g_api.pushnumber(L, d);
        break;
    }
    case FfiType::CStr: {
        if (!raw || !Mem_IsRangeReadable(static_cast<std::uintptr_t>(raw), 1)) {
            g_api.pushnil(L);
        } else {
            std::string s;
            for (std::size_t i = 0; i < 4096; ++i) {
                char c = 0;
                if (!Mem_SafeRead(static_cast<std::uintptr_t>(raw) + i, &c, 1) || c == '\0')
                    break;
                s.push_back(c);
            }
            g_api.pushlstring(L, s.data(), s.size());
        }
        break;
    }
    case FfiType::WStr: {
        if (!raw || !Mem_IsRangeReadable(static_cast<std::uintptr_t>(raw), 2)) {
            g_api.pushnil(L);
        } else {
            std::wstring ws;
            for (std::size_t i = 0; i < 4096; ++i) {
                wchar_t c = 0;
                if (!Mem_SafeRead(static_cast<std::uintptr_t>(raw) + i * 2, &c, 2) || c == L'\0')
                    break;
                ws.push_back(c);
            }
            std::string u8 = Mem_WideToUtf8(ws.c_str());
            g_api.pushlstring(L, u8.data(), u8.size());
        }
        break;
    }
    }
}

bool LuaArgToSlot(lua_State* L, int idx, FfiType tp, std::uint64_t& outSlot,
                  std::vector<std::string>& strKeep, std::vector<std::wstring>& wstrKeep) {
    outSlot = 0;
    switch (tp) {
    case FfiType::Bool:
        outSlot = g_api.toboolean(L, idx) ? 1 : 0;
        return true;
    case FfiType::Float: {
        int ok = 0;
        float f = static_cast<float>(g_api.tonumberx(L, idx, &ok));
        if (!ok) return false;
        std::uint32_t bits = 0;
        std::memcpy(&bits, &f, 4);
        outSlot = bits;
        return true;
    }
    case FfiType::Double: {
        int ok = 0;
        double d = g_api.tonumberx(L, idx, &ok);
        if (!ok) return false;
        std::memcpy(&outSlot, &d, 8);
        return true;
    }
    case FfiType::CStr: {
        if (g_api.type(L, idx) == kLuaTNil) {
            outSlot = 0;
            return true;
        }
        if (g_api.type(L, idx) == kLuaTNumber) {
            outSlot = static_cast<std::uint64_t>(g_api.tointegerx(L, idx, nullptr));
            return true;
        }
        std::size_t len = 0;
        const char* s = g_api.tolstring(L, idx, &len);
        if (!s) return false;
        strKeep.emplace_back(s, len);
        outSlot = reinterpret_cast<std::uintptr_t>(strKeep.back().c_str());
        return true;
    }
    case FfiType::WStr: {
        if (g_api.type(L, idx) == kLuaTNil) {
            outSlot = 0;
            return true;
        }
        if (g_api.type(L, idx) == kLuaTNumber) {
            outSlot = static_cast<std::uint64_t>(g_api.tointegerx(L, idx, nullptr));
            return true;
        }
        std::size_t len = 0;
        const char* s = g_api.tolstring(L, idx, &len);
        if (!s) return false;
        wstrKeep.push_back(Mem_Utf8ToWide(std::string(s, len)));
        outSlot = reinterpret_cast<std::uintptr_t>(wstrKeep.back().c_str());
        return true;
    }
    case FfiType::Ptr: {
        if (g_api.type(L, idx) == kLuaTNil) {
            outSlot = 0;
            return true;
        }
        std::uintptr_t addr = 0;
        if (Mem_GetAddressArg(g_api, L, idx, addr)) {
            outSlot = static_cast<std::uint64_t>(addr);
            return true;
        }
        return false;
    }
    default: {
        if (g_api.type(L, idx) == kLuaTBoolean) {
            outSlot = g_api.toboolean(L, idx) ? 1 : 0;
            return true;
        }
        int ok = 0;
        long long v = g_api.tointegerx(L, idx, &ok);
        if (!ok) return false;
        outSlot = static_cast<std::uint64_t>(v);
        return true;
    }
    }
}

int LuaCallNativeImpl(lua_State* L, std::uintptr_t fnAddr, FfiType retType,
                      const std::vector<FfiType>& argTypes, int firstArgIdx) {
    if (fnAddr == 0) {
        g_api.pushnil(L);
        g_api.pushstring(L, "null function address");
        return 2;
    }

    const int top = g_api.gettop(L);
    const std::size_t provided = (top >= firstArgIdx) ? static_cast<std::size_t>(top - firstArgIdx + 1) : 0;
    const std::size_t count = argTypes.size();
    std::vector<std::uint64_t> slots(count, 0);
    std::vector<std::string> strKeep;
    std::vector<std::wstring> wstrKeep;
    strKeep.reserve(count);
    wstrKeep.reserve(count);

    for (std::size_t i = 0; i < count; ++i) {
        if (i < provided) {
            if (!LuaArgToSlot(L, firstArgIdx + static_cast<int>(i), argTypes[i], slots[i], strKeep, wstrKeep)) {
                g_api.pushnil(L);
                g_api.pushstring(L, "invalid argument type");
                return 2;
            }
        }
    }

    double outXmm = 0.0;
    std::uint64_t outRax = 0;
    const bool ok = SehCallNative(reinterpret_cast<void*>(fnAddr),
                                  slots.empty() ? nullptr : slots.data(),
                                  slots.size(), &outXmm, &outRax);
    if (!ok) {
        g_api.pushnil(L);
        g_api.pushstring(L, "SEH exception during native call");
        return 2;
    }

    if (retType == FfiType::Void)
        return 0;
    if (retType == FfiType::Float || retType == FfiType::Double) {
        std::uint64_t bits = 0;
        std::memcpy(&bits, &outXmm, 8);
        if (retType == FfiType::Float) {
            // float is in low 32 bits of xmm0
            PushFfiValueToLua(L, FfiType::Float, bits & 0xFFFFFFFFu);
        } else {
            PushFfiValueToLua(L, FfiType::Double, bits);
        }
        return 1;
    }
    PushFfiValueToLua(L, retType, outRax);
    return 1;
}

int LuaCallNative(lua_State* L) {
    std::uintptr_t fnAddr = 0;
    if (!Mem_GetAddressArg(g_api, L, 1, fnAddr)) {
        g_api.pushnil(L);
        g_api.pushstring(L, "invalid function address");
        return 2;
    }

    FfiType retType = FfiType::Void;
    if (g_api.gettop(L) >= 2 && g_api.type(L, 2) == kLuaTString) {
        std::size_t rlen = 0;
        const char* rs = g_api.tolstring(L, 2, &rlen);
        if (!rs || !Ffi_ParseTypeName(std::string(rs, rlen), retType)) {
            g_api.pushnil(L);
            g_api.pushstring(L, "unknown return type");
            return 2;
        }
    }

    std::vector<FfiType> argTypes;
    if (g_api.gettop(L) >= 3 && g_api.type(L, 3) != kLuaTNil) {
        if (!Ffi_ParseArgTypes(g_api, L, 3, argTypes)) {
            g_api.pushnil(L);
            g_api.pushstring(L, "invalid argTypes");
            return 2;
        }
    }

    return LuaCallNativeImpl(L, fnAddr, retType, argTypes, 4);
}

struct BoundFnData {
    std::uintptr_t addr;
    FfiType retType;
    std::vector<FfiType> argTypes;
};
std::mutex g_boundMu;
std::vector<std::unique_ptr<BoundFnData>> g_boundFns;

int LuaBindDispatch(lua_State* L) {
    // Upvalue 1 is lightuserdata pointing to BoundFnData*
    // In Lua, upvalue pseudo-index is LUA_REGISTRYINDEX - i = -1001000 - i
    const auto* bd = reinterpret_cast<const BoundFnData*>(
        static_cast<std::uintptr_t>(g_api.tointegerx(L, kLuaRegistryIndex - 1, nullptr)));
    if (!bd) {
        g_api.pushnil(L);
        return 1;
    }
    return LuaCallNativeImpl(L, bd->addr, bd->retType, bd->argTypes, 1);
}

int LuaBindFunction(lua_State* L) {
    std::uintptr_t fnAddr = 0;
    if (!Mem_GetAddressArg(g_api, L, 1, fnAddr)) {
        g_api.pushnil(L);
        return 1;
    }

    FfiType retType = FfiType::UInt64;
    if (g_api.gettop(L) >= 2 && g_api.type(L, 2) == kLuaTString) {
        std::size_t rlen = 0;
        const char* rs = g_api.tolstring(L, 2, &rlen);
        if (!rs || !Ffi_ParseTypeName(std::string(rs, rlen), retType)) {
            g_api.pushnil(L);
            return 1;
        }
    }

    std::vector<FfiType> argTypes;
    if (g_api.gettop(L) >= 3 && g_api.type(L, 3) != kLuaTNil) {
        if (!Ffi_ParseArgTypes(g_api, L, 3, argTypes)) {
            g_api.pushnil(L);
            return 1;
        }
    }

    auto bd = std::make_unique<BoundFnData>();
    bd->addr = fnAddr;
    bd->retType = retType;
    bd->argTypes = std::move(argTypes);
    const BoundFnData* raw = bd.get();
    {
        std::lock_guard<std::mutex> lock(g_boundMu);
        g_boundFns.push_back(std::move(bd));
    }

    g_api.pushinteger(L, static_cast<long long>(reinterpret_cast<std::uintptr_t>(raw)));
    g_api.pushcclosure(L, LuaBindDispatch, 1);
    return 1;
}

int LuaCreateCallback(lua_State* L) {
    FfiType retType = FfiType::Void;
    if (g_api.type(L, 1) == kLuaTString) {
        std::size_t rlen = 0;
        const char* rs = g_api.tolstring(L, 1, &rlen);
        if (!rs || !Ffi_ParseTypeName(std::string(rs, rlen), retType)) {
            g_api.pushnil(L);
            return 1;
        }
    }

    std::vector<FfiType> argTypes;
    if (g_api.type(L, 2) != kLuaTNil) {
        if (!Ffi_ParseArgTypes(g_api, L, 2, argTypes)) {
            g_api.pushnil(L);
            return 1;
        }
    }

    if (g_api.type(L, 3) != kLuaTFunction) {
        g_api.pushnil(L);
        return 1;
    }

    std::uintptr_t fallbackAddr = 0;
    bool disableOnError = false;
    bool logOnce = true;
    if (g_api.gettop(L) >= 4 && g_api.type(L, 4) != kLuaTNil) {
        if (g_api.type(L, 4) == kLuaTTable) {
            g_api.getfield(L, 4, "fallback");
            if (g_api.type(L, -1) != kLuaTNil)
                Mem_GetAddressArg(g_api, L, -1, fallbackAddr);
            g_api.settop(L, g_api.gettop(L) - 1);

            g_api.getfield(L, 4, "disableOnError");
            if (g_api.type(L, -1) == kLuaTBoolean)
                disableOnError = (g_api.toboolean(L, -1) != 0);
            g_api.settop(L, g_api.gettop(L) - 1);

            g_api.getfield(L, 4, "logOnce");
            if (g_api.type(L, -1) == kLuaTBoolean)
                logOnce = (g_api.toboolean(L, -1) != 0);
            g_api.settop(L, g_api.gettop(L) - 1);
        } else {
            Mem_GetAddressArg(g_api, L, 4, fallbackAddr);
        }
    }

    g_api.pushvalue(L, 3);
    const int luaRef = g_api.ref(L, kLuaRegistryIndex);

    std::uint32_t cbId = 0;
    void* stub = Ffi_CreateCallbackStub(retType, argTypes, luaRef, cbId, fallbackAddr, disableOnError, logOnce);
    if (!stub) {
        g_api.unref(L, kLuaRegistryIndex, luaRef);
        g_api.pushnil(L);
        return 1;
    }

    g_api.pushinteger(L, static_cast<long long>(reinterpret_cast<std::uintptr_t>(stub)));
    g_api.pushinteger(L, static_cast<long long>(cbId));
    return 2;
}

int LuaFreeCallback(lua_State* L) {
    int ok = 0;
    long long id = g_api.tointegerx(L, 1, &ok);
    if (!ok || id <= 0) {
        g_api.pushboolean(L, 0);
        return 1;
    }
    g_api.pushboolean(L, Ffi_FreeCallbackById(static_cast<std::uint32_t>(id)) ? 1 : 0);
    return 1;
}

void RegFn(lua_State* L, const char* name, lua_CFunction fn) {
    g_api.pushcclosure(L, fn, 0);
    g_api.setglobal(L, name);
}

} // namespace

namespace {

std::uint64_t InvokeFallbackRaw(CallbackFrame* frame, std::uintptr_t fallbackAddr,
                                const std::vector<FfiType>& argTypes) {
    if (!frame || fallbackAddr == 0)
        return 0;
    const std::size_t n = argTypes.size();
    const std::size_t slotCount = n > 4 ? n : 4;
    std::vector<std::uint64_t> slots(slotCount, 0);
    for (std::size_t i = 0; i < slotCount; ++i) {
        if (i < 4) {
            if (i < n && (argTypes[i] == FfiType::Float || argTypes[i] == FfiType::Double))
                slots[i] = frame->xmm[i];
            else
                slots[i] = frame->gpr[i];
        } else {
            slots[i] = frame->stackArgs[i - 4];
        }
    }
    double outXmm = 0.0;
    std::uint64_t outRax = 0;
    if (SehCallNative(reinterpret_cast<void*>(fallbackAddr), slots.data(), slots.size(), &outXmm, &outRax)) {
        std::memcpy(&frame->outXmm0, &outXmm, 8);
        return outRax;
    }
    return 0;
}

} // namespace

extern "C" std::uint64_t CallbackDispatch(CallbackFrame* frame, void* infoPtr) {
    if (!frame || !infoPtr || LuaHost_IsShuttingDown())
        return 0;

    std::uintptr_t fallbackAddr = 0;
    std::vector<FfiType> argTypes;
    FfiType retType = FfiType::Void;
    int luaRef = kLuaNoRef;
    bool disableOnError = false;
    bool logOnce = true;
    bool alreadyDisabled = false;
    bool alreadyLogged = false;
    std::uint32_t cbId = 0;

    {
        std::lock_guard<std::mutex> lock(g_cbMu);
        CallbackInfo* found = nullptr;
        for (const auto& c : g_callbacks) {
            if (c.get() == infoPtr) {
                found = c.get();
                break;
            }
        }
        if (!found)
            return 0;
        cbId = found->id;
        fallbackAddr = found->fallbackAddr;
        argTypes = found->argTypes;
        retType = found->retType;
        luaRef = found->luaRef;
        disableOnError = found->disableOnError;
        logOnce = found->logOnce;
        alreadyDisabled = found->disabled;
        alreadyLogged = found->errorLogged;
    }

    if (alreadyDisabled)
        return InvokeFallbackRaw(frame, fallbackAddr, argTypes);

    auto* vmMu = LuaHost_GetVmMutex();
    lua_State* L = LuaHost_GetState();
    if (!vmMu || !L)
        return InvokeFallbackRaw(frame, fallbackAddr, argTypes);

    std::lock_guard<std::recursive_mutex> lock(*vmMu);
    if (LuaHost_IsShuttingDown() || luaRef == kLuaNoRef)
        return InvokeFallbackRaw(frame, fallbackAddr, argTypes);

    const int topBefore = g_api.gettop(L);
    g_api.rawgeti(L, kLuaRegistryIndex, luaRef);
    if (g_api.type(L, -1) != kLuaTFunction) {
        g_api.settop(L, topBefore);
        return InvokeFallbackRaw(frame, fallbackAddr, argTypes);
    }

    const int nargs = static_cast<int>(argTypes.size());
    for (int i = 0; i < nargs; ++i) {
        const FfiType tp = argTypes[static_cast<std::size_t>(i)];
        std::uint64_t raw = 0;
        if (i < 4) {
            raw = (tp == FfiType::Float || tp == FfiType::Double) ? frame->xmm[i] : frame->gpr[i];
        } else {
            raw = frame->stackArgs[i - 4];
        }
        PushFfiValueToLua(L, tp, raw);
    }

    const int rc = g_api.pcallk(L, nargs, 1, 0, 0, nullptr);
    std::uint64_t retVal = 0;
    if (rc != kLuaOk) {
        std::size_t elen = 0;
        const char* es = g_api.tolstring(L, -1, &elen);
        const std::string errText = es ? std::string(es, elen) : "unknown";
        g_api.settop(L, topBefore);

        {
            std::lock_guard<std::mutex> lockCb(g_cbMu);
            for (const auto& c : g_callbacks) {
                if (c->id == cbId) {
                    if (disableOnError)
                        c->disabled = true;
                    if (!logOnce || !c->errorLogged)
                        c->errorLogged = true;
                    break;
                }
            }
        }

        if (!logOnce || !alreadyLogged) {
            std::string msg = "[Callback Error] " + errText;
            if (fallbackAddr != 0)
                msg += " (calling fallback)";
            LuaHost_LogLine(msg);
        }
        return InvokeFallbackRaw(frame, fallbackAddr, argTypes);
    }

    if (retType != FfiType::Void && g_api.gettop(L) > topBefore) {
        if (retType == FfiType::Float) {
            float f = static_cast<float>(g_api.tonumberx(L, -1, nullptr));
            std::uint32_t bits = 0;
            std::memcpy(&bits, &f, 4);
            frame->outXmm0 = bits;
            retVal = bits;
        } else if (retType == FfiType::Double) {
            double d = g_api.tonumberx(L, -1, nullptr);
            std::memcpy(&frame->outXmm0, &d, 8);
            retVal = frame->outXmm0;
        } else if (retType == FfiType::Bool) {
            retVal = g_api.toboolean(L, -1) ? 1 : 0;
        } else {
            retVal = static_cast<std::uint64_t>(g_api.tointegerx(L, -1, nullptr));
        }
    }

    g_api.settop(L, topBefore);
    return retVal;
}

bool Ffi_ParseTypeName(const std::string& name, FfiType& out) {
    const std::string t = Lower(name);
    if (t == "void") { out = FfiType::Void; return true; }
    if (t == "int8" || t == "i8") { out = FfiType::Int8; return true; }
    if (t == "uint8" || t == "u8" || t == "byte") { out = FfiType::UInt8; return true; }
    if (t == "int16" || t == "i16" || t == "short") { out = FfiType::Int16; return true; }
    if (t == "uint16" || t == "u16" || t == "word") { out = FfiType::UInt16; return true; }
    if (t == "int32" || t == "i32" || t == "int") { out = FfiType::Int32; return true; }
    if (t == "uint32" || t == "u32" || t == "dword") { out = FfiType::UInt32; return true; }
    if (t == "int64" || t == "i64") { out = FfiType::Int64; return true; }
    if (t == "uint64" || t == "u64" || t == "qword") { out = FfiType::UInt64; return true; }
    if (t == "ptr" || t == "pointer" || t == "void*" || t == "handle") { out = FfiType::Ptr; return true; }
    if (t == "bool") { out = FfiType::Bool; return true; }
    if (t == "float" || t == "f32") { out = FfiType::Float; return true; }
    if (t == "double" || t == "f64") { out = FfiType::Double; return true; }
    if (t == "cstr" || t == "str" || t == "char*") { out = FfiType::CStr; return true; }
    if (t == "wstr" || t == "wchar_t*") { out = FfiType::WStr; return true; }
    return false;
}

bool Ffi_ParseArgTypes(const LuaApi& api, lua_State* L, int idx, std::vector<FfiType>& out) {
    out.clear();
    if (api.type(L, idx) == kLuaTTable) {
        const std::size_t n = api.rawlen(L, idx);
        for (std::size_t i = 1; i <= n; ++i) {
            api.rawgeti(L, idx, static_cast<long long>(i));
            std::size_t len = 0;
            const char* s = api.tolstring(L, -1, &len);
            FfiType tp{};
            const bool ok = s && Ffi_ParseTypeName(std::string(s, len), tp);
            api.settop(L, api.gettop(L) - 1);
            if (!ok) return false;
            out.push_back(tp);
        }
        return true;
    }
    if (api.type(L, idx) == kLuaTString) {
        std::size_t len = 0;
        const char* s = api.tolstring(L, idx, &len);
        if (!s) return false;
        std::string all(s, len);
        std::size_t pos = 0;
        while (pos < all.size()) {
            while (pos < all.size() && (all[pos] == ',' || std::isspace(static_cast<unsigned char>(all[pos]))))
                ++pos;
            if (pos >= all.size()) break;
            std::size_t end = pos;
            while (end < all.size() && all[end] != ',' && !std::isspace(static_cast<unsigned char>(all[end])))
                ++end;
            FfiType tp{};
            if (!Ffi_ParseTypeName(all.substr(pos, end - pos), tp))
                return false;
            out.push_back(tp);
            pos = end;
        }
        return true;
    }
    return false;
}

std::uint64_t Ffi_CallNative(void* fn, const std::vector<std::uint64_t>& args, FfiType, double& outXmm0) {
    std::uint64_t rax = 0;
    SehCallNative(fn, args.empty() ? nullptr : args.data(), args.size(), &outXmm0, &rax);
    return rax;
}

void* Ffi_CreateCallbackStub(FfiType retType, const std::vector<FfiType>& argTypes, int luaRef, std::uint32_t& outId,
                             std::uintptr_t fallbackAddr, bool disableOnError, bool logOnce) {
    void* stub = VirtualAlloc(nullptr, 64, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!stub)
        return nullptr;

    auto info = std::make_unique<CallbackInfo>();
    info->retType = retType;
    info->argTypes = argTypes;
    info->luaRef = luaRef;
    info->stubMem = stub;
    info->fallbackAddr = fallbackAddr;
    info->disableOnError = disableOnError;
    info->logOnce = logOnce;

    auto* code = static_cast<std::uint8_t*>(stub);
    const std::uint64_t infoPtr = reinterpret_cast<std::uintptr_t>(info.get());
    const std::uint64_t entryPtr = reinterpret_cast<std::uintptr_t>(&CallbackEntryAsm);

    // 49 BB <imm64 infoPtr>   (mov r11, infoPtr)
    code[0] = 0x49;
    code[1] = 0xBB;
    std::memcpy(code + 2, &infoPtr, 8);
    // 48 B8 <imm64 entryPtr>  (mov rax, entryPtr)
    code[10] = 0x48;
    code[11] = 0xB8;
    std::memcpy(code + 12, &entryPtr, 8);
    // FF E0                   (jmp rax)
    code[20] = 0xFF;
    code[21] = 0xE0;
    FlushInstructionCache(GetCurrentProcess(), stub, 22);

    std::lock_guard<std::mutex> lock(g_cbMu);
    info->id = g_nextCbId++;
    outId = info->id;
    g_callbacks.push_back(std::move(info));
    return stub;
}

void Ffi_SetCallbackFallback(std::uint32_t id, std::uintptr_t fallbackAddr) {
    std::lock_guard<std::mutex> lock(g_cbMu);
    for (const auto& c : g_callbacks) {
        if (c->id == id) {
            c->fallbackAddr = fallbackAddr;
            break;
        }
    }
}

bool Ffi_FreeCallbackById(std::uint32_t id) {
    std::unique_ptr<CallbackInfo> victim;
    {
        std::lock_guard<std::mutex> lock(g_cbMu);
        for (auto it = g_callbacks.begin(); it != g_callbacks.end(); ++it) {
            if ((*it)->id == id) {
                victim = std::move(*it);
                g_callbacks.erase(it);
                break;
            }
        }
    }
    if (!victim)
        return false;
    if (victim->stubMem)
        VirtualFree(victim->stubMem, 0, MEM_RELEASE);
    lua_State* L = LuaHost_GetState();
    if (L && victim->luaRef != kLuaNoRef && g_api.unref)
        g_api.unref(L, kLuaRegistryIndex, victim->luaRef);
    return true;
}

void LuaFfi_Register(const LuaApi& api, lua_State* L) {
    g_api = api;

    RegFn(L, "callNative", LuaCallNative);
    RegFn(L, "executeCode", LuaCallNative);
    RegFn(L, "bindFunction", LuaBindFunction);
    RegFn(L, "createCallback", LuaCreateCallback);
    RegFn(L, "freeCallback", LuaFreeCallback);
}

void LuaFfi_CleanupAll(lua_State* L) {
    std::vector<std::unique_ptr<CallbackInfo>> cbs;
    {
        std::lock_guard<std::mutex> lock(g_cbMu);
        cbs.swap(g_callbacks);
    }
    for (auto& cb : cbs) {
        if (cb->stubMem)
            VirtualFree(cb->stubMem, 0, MEM_RELEASE);
        if (L && cb->luaRef != kLuaNoRef && g_api.unref)
            g_api.unref(L, kLuaRegistryIndex, cb->luaRef);
    }
    {
        std::lock_guard<std::mutex> lock(g_boundMu);
        g_boundFns.clear();
    }
}
