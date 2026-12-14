#pragma once

#include "lua_api.h"

#include <cstdint>
#include <string>
#include <vector>

enum class FfiType : std::uint8_t {
    Void = 0,
    Int8,
    UInt8,
    Int16,
    UInt16,
    Int32,
    UInt32,
    Int64,
    UInt64,
    Ptr,
    Bool,
    Float,
    Double,
    CStr,
    WStr
};

bool Ffi_ParseTypeName(const std::string& name, FfiType& out);
bool Ffi_ParseArgTypes(const LuaApi& api, lua_State* L, int idx, std::vector<FfiType>& out);

std::uint64_t Ffi_CallNative(void* fn, const std::vector<std::uint64_t>& args, FfiType retType, double& outXmm0);

void* Ffi_CreateCallbackStub(FfiType retType, const std::vector<FfiType>& argTypes, int luaRef, std::uint32_t& outId,
                             std::uintptr_t fallbackAddr = 0, bool disableOnError = false, bool logOnce = true);
void Ffi_SetCallbackFallback(std::uint32_t id, std::uintptr_t fallbackAddr);
bool Ffi_FreeCallbackById(std::uint32_t id);

void LuaFfi_Register(const LuaApi& api, lua_State* L);
void LuaFfi_CleanupAll(lua_State* L);
