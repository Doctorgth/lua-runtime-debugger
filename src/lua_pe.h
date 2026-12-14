#pragma once

#include "lua_api.h"

void LuaPe_Register(const LuaApi& api, lua_State* L);
void LuaPe_CleanupAll();
