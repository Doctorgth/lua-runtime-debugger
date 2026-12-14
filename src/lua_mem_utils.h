#pragma once

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include "lua_api.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

struct MemModInfo {
    std::string name;
    std::string path;
    std::uintptr_t base = 0;
    std::size_t size = 0;
};

struct MemSectionInfo {
    std::string name;
    std::uintptr_t base = 0;
    std::uint32_t rva = 0;
    std::uint32_t size = 0;
    std::uint32_t characteristics = 0;
    bool exec = false;
    bool write = false;
};

bool Mem_SehRead(const void* src, void* dst, std::size_t n);
bool Mem_SehWrite(void* dst, const void* src, std::size_t n);
bool Mem_IsReadableProtect(DWORD prot);
bool Mem_IsExecProtect(DWORD prot);
bool Mem_IsRangeReadable(std::uintptr_t addr, std::size_t len);
bool Mem_SafeRead(std::uintptr_t addr, void* dst, std::size_t len);
bool Mem_SafeReadPartial(std::uintptr_t addr, void* dst, std::size_t maxLen, std::size_t& outRead);
bool Mem_SafeWrite(std::uintptr_t addr, const void* src, std::size_t len);

bool Mem_GetModuleSections(std::uintptr_t modBase, std::vector<MemSectionInfo>& out);
bool Mem_FindModuleSection(std::uintptr_t modBase, const std::string& secName, MemSectionInfo& out);

std::string Mem_WideToUtf8(const wchar_t* s);
std::wstring Mem_Utf8ToWide(const std::string& s);

std::vector<MemModInfo> Mem_CollectModules();
bool Mem_FindModuleByName(const std::string& name, MemModInfo& out);
bool Mem_FindModuleByAddr(std::uintptr_t addr, MemModInfo& out);
bool Mem_ResolveAddressExpr(const std::string& expr, std::uintptr_t& out);
bool Mem_GetAddressArg(const LuaApi& api, lua_State* L, int idx, std::uintptr_t& out);
