#pragma once

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include <cstddef>

struct lua_State;
struct lua_Debug;
using lua_CFunction = int (*)(lua_State* L);
using lua_Hook = void (*)(lua_State* L, lua_Debug* ar);
using lua_KContext = std::ptrdiff_t;
using lua_KFunction = int (*)(lua_State* L, int status, lua_KContext ctx);

constexpr int kLuaOk = 0;
constexpr int kLuaTNil = 0;
constexpr int kLuaTBoolean = 1;
constexpr int kLuaTLightUserData = 2;
constexpr int kLuaTNumber = 3;
constexpr int kLuaTString = 4;
constexpr int kLuaTTable = 5;
constexpr int kLuaTFunction = 6;
constexpr int kLuaRegistryIndex = -1001000;
constexpr int kLuaNoRef = -2;

constexpr int kLuaMaskCall = 1 << 0;
constexpr int kLuaMaskRet = 1 << 1;
constexpr int kLuaMaskLine = 1 << 2;
constexpr int kLuaMaskCount = 1 << 3;

struct LuaApi {
    HMODULE mod = nullptr;
    lua_State* (*newstate)() = nullptr;
    void (*close)(lua_State* L) = nullptr;
    void (*openlibs)(lua_State* L) = nullptr;
    int (*gettop)(lua_State* L) = nullptr;
    void (*settop)(lua_State* L, int idx) = nullptr;
    void (*pushvalue)(lua_State* L, int idx) = nullptr;
    void (*pushnil)(lua_State* L) = nullptr;
    void (*pushboolean)(lua_State* L, int b) = nullptr;
    void (*pushinteger)(lua_State* L, long long n) = nullptr;
    void (*pushnumber)(lua_State* L, double n) = nullptr;
    const char* (*pushlstring)(lua_State* L, const char* s, std::size_t len) = nullptr;
    const char* (*pushstring)(lua_State* L, const char* s) = nullptr;
    void (*pushcclosure)(lua_State* L, lua_CFunction fn, int n) = nullptr;
    void (*createtable)(lua_State* L, int narr, int nrec) = nullptr;
    void (*setglobal)(lua_State* L, const char* name) = nullptr;
    int (*getglobal)(lua_State* L, const char* name) = nullptr;
    int (*getfield)(lua_State* L, int idx, const char* k) = nullptr;
    void (*setfield)(lua_State* L, int idx, const char* k) = nullptr;
    void (*rawseti)(lua_State* L, int idx, long long n) = nullptr;
    int (*rawgeti)(lua_State* L, int idx, long long n) = nullptr;
    std::size_t (*rawlen)(lua_State* L, int idx) = nullptr;
    int (*type)(lua_State* L, int idx) = nullptr;
    int (*isinteger)(lua_State* L, int idx) = nullptr;
    const char* (*tolstring)(lua_State* L, int idx, std::size_t* len) = nullptr;
    int (*toboolean)(lua_State* L, int idx) = nullptr;
    long long (*tointegerx)(lua_State* L, int idx, int* isnum) = nullptr;
    double (*tonumberx)(lua_State* L, int idx, int* isnum) = nullptr;
    int (*loadbufferx)(lua_State* L, const char* buff, std::size_t sz, const char* name, const char* mode) = nullptr;
    int (*pcallk)(lua_State* L, int nargs, int nresults, int errfunc, lua_KContext ctx, lua_KFunction k) = nullptr;
    void (*sethook)(lua_State* L, lua_Hook func, int mask, int count) = nullptr;
    int (*error)(lua_State* L, const char* fmt, ...) = nullptr;
    int (*ref)(lua_State* L, int t) = nullptr;
    void (*unref)(lua_State* L, int t, int ref) = nullptr;
};
