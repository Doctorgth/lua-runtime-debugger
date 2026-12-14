#pragma once

#include "lua_api.h"

#include <atomic>

void LuaMem_Register(const LuaApi& api, lua_State* L, const std::atomic<bool>* abortFlag);
