#pragma once

#include "lua_api.h"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

struct X64Insn {
    std::uintptr_t addr = 0;
    std::size_t length = 0;
    std::uint8_t bytes[15]{};
    std::string mnemonic;
    std::string opStr;
    bool isCall = false;
    bool isJmp = false;
    bool isCondJmp = false;
    bool isRet = false;
    bool hasRipTarget = false;
    std::size_t ripDispOffset = 0; // offset inside instruction of rel8/rel32 disp
    std::size_t ripDispSize = 0;   // 1 or 4
    std::uintptr_t target = 0;
};

bool X64_Decode(std::uintptr_t addr, const std::uint8_t* code, std::size_t maxLen, X64Insn& out);
std::size_t X64_GetInstructionLength(std::uintptr_t addr);
bool X64_AssembleLines(const std::string& text, std::uintptr_t baseAddr,
                       std::vector<std::uint8_t>& outBytes, std::string& errOut);

void LuaDisasm_Register(const LuaApi& api, lua_State* L, const std::atomic<bool>* abortFlag);
