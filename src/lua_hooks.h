#pragma once

#include "lua_api.h"

void LuaHooks_Register(const LuaApi& api, lua_State* L);
void LuaHooks_CleanupAll(lua_State* L, bool removeVeh = false);
