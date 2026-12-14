#pragma once

#include "protocol.h"

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include <cstdint>
#include <mutex>
#include <string>

#include <vector>

struct lua_State;

struct HostCapturedBuf {
    std::string name;
    std::vector<std::uint8_t> data;
};

void LuaHost_Init(HMODULE selfModule);
void LuaHost_Shutdown();

// Thread-safety & helper API for FFI callbacks / VEH hooks
std::recursive_mutex* LuaHost_GetVmMutex();
lua_State* LuaHost_GetState();
bool LuaHost_IsShuttingDown();
void LuaHost_LogLine(const std::string& line);
void LuaHost_PushRegEvent(const std::string& tag, const CONTEXT* ctx, const std::string& data = {},
                          std::vector<HostCapturedBuf> captured = {});

// Non-blocking status check for IPC_LUA_PING.
std::uint32_t LuaHost_Ping(std::uint32_t& outLuaState, std::string& outInfo);

// Starts asynchronous script execution on dedicated Lua worker thread.
std::uint32_t LuaHost_StartExec(const char* code, std::uint32_t codeBytes,
                                std::uint32_t& outExecId, std::uint32_t& outLuaState,
                                std::string& outInfo);

// Non-blocking poll for accumulated output and completion flags.
std::uint32_t LuaHost_PollExec(std::uint32_t execId, IpcLuaPollResp& outHdr,
                               std::string& outChunk, std::uint32_t& outLuaState);

// Requests immediate interruption of currently executing Lua code via lua_sethook.
std::uint32_t LuaHost_AbortExec(std::uint32_t& outExecId, std::uint32_t& outLuaState,
                                std::string& outInfo);