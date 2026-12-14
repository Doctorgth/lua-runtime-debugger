#include "lua_host.h"

#include "lua_api.h"
#include "lua_ffi.h"
#include "lua_hooks.h"
#include "lua_mem.h"
#include "lua_pe.h"
#include "x64_disasm.h"

#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstring>
#include <deque>
#include <mutex>
#include <string>
#include <vector>

namespace {

LuaApi g_lua;
lua_State* g_L = nullptr;

HMODULE g_selfModule = nullptr;
HANDLE g_workerThread = nullptr;
std::mutex g_mu;
std::condition_variable g_cv;
std::recursive_mutex g_vmMu;

std::atomic<bool> g_stop{false};
std::atomic<bool> g_loaded{false};
std::atomic<bool> g_running{false};
std::atomic<bool> g_abortRequested{false};

std::string g_versionText = "lua54.dll not loaded";
std::string g_pendingScript;
bool g_hasPendingJob = false;

std::uint32_t g_currentExecId = 0;
std::string g_outputBuf;
bool g_execFinished = false;
bool g_execAborted = false;
bool g_execHasError = false;

struct HostRegs {
    std::uint64_t rax, rbx, rcx, rdx, rsi, rdi, rbp, rsp;
    std::uint64_t r8, r9, r10, r11, r12, r13, r14, r15, rip;
    std::uint32_t eflags;
};

struct HostEvent {
    std::uint64_t timeMs = 0;
    std::uint32_t tid = 0;
    std::string tag;
    bool hasRegs = false;
    HostRegs regs{};
    std::string data;
    std::vector<HostCapturedBuf> captured;
};

std::mutex g_evMu;
std::deque<HostEvent> g_events;
constexpr std::size_t kMaxEvents = 4096;

template <typename Fn>
bool Resolve(HMODULE mod, const char* name, Fn& out) {
    FARPROC p = GetProcAddress(mod, name);
    if (!p)
        return false;
    out = reinterpret_cast<Fn>(p);
    return true;
}

void AppendOutput(const char* text, std::size_t len) {
    if (!text || len == 0)
        return;
    std::lock_guard<std::mutex> lock(g_mu);
    constexpr std::size_t kMaxBuf = 2u * 1024u * 1024u;
    if (g_outputBuf.size() + len > kMaxBuf) {
        const std::size_t drop = (g_outputBuf.size() + len) - kMaxBuf;
        if (drop < g_outputBuf.size())
            g_outputBuf.erase(0, drop);
        else
            g_outputBuf.clear();
    }
    g_outputBuf.append(text, len);
}

void AppendOutputLine(const std::string& line) {
    std::string tmp = line;
    tmp.push_back('\n');
    AppendOutput(tmp.data(), tmp.size());
}

void CleanupAllResources(bool isShutdown = false) {
    LuaHooks_CleanupAll(g_L, isShutdown);
    LuaFfi_CleanupAll(g_L);
    LuaPe_CleanupAll();
    std::lock_guard<std::mutex> lock(g_evMu);
    g_events.clear();
}

void AbortHook(lua_State* L, lua_Debug*) {
    if (g_abortRequested.load(std::memory_order_acquire) && g_lua.error) {
        g_lua.error(L, "execution aborted by user");
    }
}

int LuaFormatArgs(lua_State* L, bool addNewline, bool tabSeparated) {
    if (g_abortRequested.load(std::memory_order_acquire))
        return g_lua.error(L, "execution aborted by user");

    const int n = g_lua.gettop(L);
    std::string out;
    for (int i = 1; i <= n; ++i) {
        if (tabSeparated && i > 1)
            out.push_back('\t');
        g_lua.getglobal(L, "tostring");
        g_lua.pushvalue(L, i);
        if (g_lua.pcallk(L, 1, 1, 0, 0, nullptr) == kLuaOk) {
            std::size_t len = 0;
            const char* s = g_lua.tolstring(L, -1, &len);
            if (s)
                out.append(s, len);
            else
                out.append("nil");
        } else {
            out.append("<tostring error>");
        }
        g_lua.settop(L, n);
    }
    if (addNewline)
        out.push_back('\n');
    AppendOutput(out.data(), out.size());
    return 0;
}

int LuaHostPrint(lua_State* L) {
    return LuaFormatArgs(L, true, true);
}

int LuaHostIoWrite(lua_State* L) {
    return LuaFormatArgs(L, false, false);
}

int LuaHostSleep(lua_State* L) {
    int isNum = 0;
    long long ms = g_lua.tointegerx(L, 1, &isNum);
    if (!isNum || ms < 0)
        ms = 0;
    long long elapsed = 0;
    while (elapsed < ms) {
        if (g_stop.load(std::memory_order_acquire) || g_abortRequested.load(std::memory_order_acquire))
            return g_lua.error(L, "execution aborted by user");
        const DWORD step = (ms - elapsed) > 10 ? 10 : static_cast<DWORD>(ms - elapsed);
        // Release VM lock while sleeping so native callbacks/hooks can run without deadlocking.
        g_vmMu.unlock();
        Sleep(step);
        g_vmMu.lock();
        elapsed += step;
    }
    return 0;
}

int LuaPushEvent(lua_State* L) {
    std::size_t tlen = 0;
    const char* ts = g_lua.tolstring(L, 1, &tlen);
    std::string tag = ts ? std::string(ts, tlen) : "event";
    std::string data;
    if (g_lua.gettop(L) >= 2 && g_lua.type(L, 2) != kLuaTNil) {
        std::size_t dlen = 0;
        const char* ds = g_lua.tolstring(L, 2, &dlen);
        if (ds)
            data.assign(ds, dlen);
    }
    LuaHost_PushRegEvent(tag, nullptr, data);
    return 0;
}

int LuaPollEvents(lua_State* L) {
    std::size_t maxCount = 256;
    if (g_lua.gettop(L) >= 1 && g_lua.type(L, 1) == kLuaTNumber) {
        int ok = 0;
        long long m = g_lua.tointegerx(L, 1, &ok);
        if (ok && m > 0)
            maxCount = static_cast<std::size_t>(m);
    }

    std::vector<HostEvent> batch;
    {
        std::lock_guard<std::mutex> lock(g_evMu);
        const std::size_t take = g_events.size() < maxCount ? g_events.size() : maxCount;
        batch.reserve(take);
        for (std::size_t i = 0; i < take; ++i) {
            batch.push_back(std::move(g_events.front()));
            g_events.pop_front();
        }
    }

    g_lua.createtable(L, static_cast<int>(batch.size()), 0);
    for (std::size_t i = 0; i < batch.size(); ++i) {
        const auto& ev = batch[i];
        g_lua.createtable(L, 0, 6);
        g_lua.pushlstring(L, ev.tag.data(), ev.tag.size());
        g_lua.setfield(L, -2, "tag");
        g_lua.pushinteger(L, static_cast<long long>(ev.timeMs));
        g_lua.setfield(L, -2, "time");
        g_lua.pushinteger(L, static_cast<long long>(ev.tid));
        g_lua.setfield(L, -2, "tid");
        if (!ev.data.empty()) {
            g_lua.pushlstring(L, ev.data.data(), ev.data.size());
            g_lua.setfield(L, -2, "data");
        }
        if (ev.hasRegs) {
            g_lua.createtable(L, 0, 18);
            auto setR = [&](const char* k, std::uint64_t v) {
                g_lua.pushinteger(L, static_cast<long long>(v));
                g_lua.setfield(L, -2, k);
            };
            setR("rax", ev.regs.rax);
            setR("rbx", ev.regs.rbx);
            setR("rcx", ev.regs.rcx);
            setR("rdx", ev.regs.rdx);
            setR("rsi", ev.regs.rsi);
            setR("rdi", ev.regs.rdi);
            setR("rbp", ev.regs.rbp);
            setR("rsp", ev.regs.rsp);
            setR("r8", ev.regs.r8);
            setR("r9", ev.regs.r9);
            setR("r10", ev.regs.r10);
            setR("r11", ev.regs.r11);
            setR("r12", ev.regs.r12);
            setR("r13", ev.regs.r13);
            setR("r14", ev.regs.r14);
            setR("r15", ev.regs.r15);
            setR("rip", ev.regs.rip);
            setR("eflags", ev.regs.eflags);
            g_lua.setfield(L, -2, "regs");
        }
        if (!ev.captured.empty()) {
            g_lua.createtable(L, 0, static_cast<int>(ev.captured.size()));
            for (const auto& cap : ev.captured) {
                g_lua.pushlstring(L, reinterpret_cast<const char*>(cap.data.data()), cap.data.size());
                g_lua.setfield(L, -2, cap.name.c_str());
            }
            g_lua.setfield(L, -2, "captured");
        }
        g_lua.rawseti(L, -2, static_cast<long long>(i + 1));
    }
    return 1;
}

int LuaClearEvents(lua_State*) {
    std::lock_guard<std::mutex> lock(g_evMu);
    g_events.clear();
    return 0;
}

int LuaCleanupAll(lua_State*) {
    CleanupAllResources();
    return 0;
}

bool LoadLuaDll() {
    if (g_loaded.load(std::memory_order_acquire))
        return true;

    HMODULE mod = nullptr;
    if (g_selfModule) {
        wchar_t dir[MAX_PATH]{};
        DWORD len = GetModuleFileNameW(g_selfModule, dir, MAX_PATH);
        if (len > 0 && len < MAX_PATH) {
            for (DWORD i = len; i > 0; --i) {
                if (dir[i - 1] == L'\\' || dir[i - 1] == L'/') {
                    dir[i] = 0;
                    break;
                }
            }
            if (wcslen(dir) + 12 < MAX_PATH) {
                wcscat_s(dir, L"lua54.dll");
                mod = LoadLibraryW(dir);
            }
        }
    }
    if (!mod)
        mod = LoadLibraryW(L"lua54.dll");
    if (!mod) {
        std::lock_guard<std::mutex> lock(g_mu);
        g_versionText = "lua54.dll not found";
        return false;
    }

    LuaApi api{};
    api.mod = mod;
    bool ok = true;
    ok &= Resolve(mod, "luaL_newstate", api.newstate);
    ok &= Resolve(mod, "lua_close", api.close);
    ok &= Resolve(mod, "luaL_openlibs", api.openlibs);
    ok &= Resolve(mod, "lua_gettop", api.gettop);
    ok &= Resolve(mod, "lua_settop", api.settop);
    ok &= Resolve(mod, "lua_pushvalue", api.pushvalue);
    ok &= Resolve(mod, "lua_pushnil", api.pushnil);
    ok &= Resolve(mod, "lua_pushboolean", api.pushboolean);
    ok &= Resolve(mod, "lua_pushinteger", api.pushinteger);
    ok &= Resolve(mod, "lua_pushnumber", api.pushnumber);
    ok &= Resolve(mod, "lua_pushlstring", api.pushlstring);
    ok &= Resolve(mod, "lua_pushstring", api.pushstring);
    ok &= Resolve(mod, "lua_pushcclosure", api.pushcclosure);
    ok &= Resolve(mod, "lua_createtable", api.createtable);
    ok &= Resolve(mod, "lua_setglobal", api.setglobal);
    ok &= Resolve(mod, "lua_getglobal", api.getglobal);
    ok &= Resolve(mod, "lua_getfield", api.getfield);
    ok &= Resolve(mod, "lua_setfield", api.setfield);
    ok &= Resolve(mod, "lua_rawseti", api.rawseti);
    ok &= Resolve(mod, "lua_rawgeti", api.rawgeti);
    ok &= Resolve(mod, "lua_rawlen", api.rawlen);
    ok &= Resolve(mod, "lua_type", api.type);
    ok &= Resolve(mod, "lua_isinteger", api.isinteger);
    ok &= Resolve(mod, "lua_tolstring", api.tolstring);
    ok &= Resolve(mod, "lua_toboolean", api.toboolean);
    ok &= Resolve(mod, "lua_tointegerx", api.tointegerx);
    ok &= Resolve(mod, "lua_tonumberx", api.tonumberx);
    ok &= Resolve(mod, "luaL_loadbufferx", api.loadbufferx);
    ok &= Resolve(mod, "lua_pcallk", api.pcallk);
    ok &= Resolve(mod, "lua_sethook", api.sethook);
    ok &= Resolve(mod, "luaL_error", api.error);
    ok &= Resolve(mod, "luaL_ref", api.ref);
    ok &= Resolve(mod, "luaL_unref", api.unref);

    if (!ok) {
        FreeLibrary(mod);
        std::lock_guard<std::mutex> lock(g_mu);
        g_versionText = "lua54.dll ABI mismatch";
        return false;
    }

    lua_State* L = api.newstate();
    if (!L) {
        FreeLibrary(mod);
        std::lock_guard<std::mutex> lock(g_mu);
        g_versionText = "luaL_newstate failed";
        return false;
    }
    api.openlibs(L);

    api.pushcclosure(L, LuaHostPrint, 0);
    api.setglobal(L, "print");

    if (api.getglobal(L, "io") == kLuaTTable) {
        api.pushcclosure(L, LuaHostIoWrite, 0);
        api.setfield(L, -2, "write");
    }
    api.settop(L, 0);

    api.pushcclosure(L, LuaHostSleep, 0);
    api.setglobal(L, "sleep");
    api.pushcclosure(L, LuaPushEvent, 0);
    api.setglobal(L, "pushEvent");
    api.pushcclosure(L, LuaPollEvents, 0);
    api.setglobal(L, "pollEvents");
    api.pushcclosure(L, LuaClearEvents, 0);
    api.setglobal(L, "clearEvents");
    api.pushcclosure(L, LuaCleanupAll, 0);
    api.setglobal(L, "cleanupAll");

    LuaMem_Register(api, L, &g_abortRequested);
    LuaPe_Register(api, L);
    LuaDisasm_Register(api, L, &g_abortRequested);
    LuaFfi_Register(api, L);
    LuaHooks_Register(api, L);

    std::string ver = "Lua 5.4";
    api.getglobal(L, "_VERSION");
    std::size_t vlen = 0;
    const char* vs = api.tolstring(L, -1, &vlen);
    if (vs && vlen > 0)
        ver.assign(vs, vlen);
    api.settop(L, 0);

    g_lua = api;
    g_L = L;
    {
        std::lock_guard<std::mutex> lock(g_mu);
        g_versionText = ver;
    }
    g_loaded.store(true, std::memory_order_release);
    return true;
}

void RunOneScript(const std::string& code) {
    g_abortRequested.store(false, std::memory_order_release);

    bool aborted = false;
    bool hasError = false;

    {
        std::lock_guard<std::recursive_mutex> vmLock(g_vmMu);
        g_lua.settop(g_L, 0);
        g_lua.sethook(g_L, nullptr, 0, 0);

        const int loadRes = g_lua.loadbufferx(g_L, code.data(), code.size(), "=user_script", nullptr);
        if (loadRes != kLuaOk) {
            std::size_t len = 0;
            const char* err = g_lua.tolstring(g_L, -1, &len);
            AppendOutputLine(std::string("[Syntax Error] ") + (err ? std::string(err, len) : "unknown error"));
            g_lua.settop(g_L, 0);
            std::lock_guard<std::mutex> lock(g_mu);
            g_execHasError = true;
            g_execFinished = true;
            return;
        }

        g_lua.sethook(g_L, AbortHook, kLuaMaskCount, 4096);
        const int callRes = g_lua.pcallk(g_L, 0, -1, 0, 0, nullptr);
        g_lua.sethook(g_L, nullptr, 0, 0);

        aborted = g_abortRequested.load(std::memory_order_acquire);

        if (callRes != kLuaOk) {
            hasError = true;
            std::size_t len = 0;
            const char* err = g_lua.tolstring(g_L, -1, &len);
            if (aborted)
                AppendOutputLine("[Aborted]");
            else
                AppendOutputLine(std::string("[Runtime Error] ") + (err ? std::string(err, len) : "unknown error"));
        } else {
            const int nres = g_lua.gettop(g_L);
            if (nres > 0) {
                std::string retLine = "=> ";
                for (int i = 1; i <= nres; ++i) {
                    if (i > 1)
                        retLine += ", ";
                    g_lua.getglobal(g_L, "tostring");
                    g_lua.pushvalue(g_L, i);
                    if (g_lua.pcallk(g_L, 1, 1, 0, 0, nullptr) == kLuaOk) {
                        std::size_t len = 0;
                        const char* s = g_lua.tolstring(g_L, -1, &len);
                        retLine.append(s ? std::string(s, len) : "<nil>");
                    } else {
                        retLine += "<?>";
                    }
                    g_lua.settop(g_L, nres);
                }
                AppendOutputLine(retLine);
            }
        }

        g_lua.settop(g_L, 0);
        if (aborted)
            CleanupAllResources();
    }

    std::lock_guard<std::mutex> lock(g_mu);
    g_execAborted = aborted;
    g_execHasError = hasError;
    g_execFinished = true;
}

DWORD WINAPI LuaWorkerProc(LPVOID) {
    LoadLuaDll();

    for (;;) {
        std::string script;
        {
            std::unique_lock<std::mutex> lock(g_mu);
            g_cv.wait(lock, [] { return g_stop.load(std::memory_order_acquire) || g_hasPendingJob; });
            if (g_stop.load(std::memory_order_acquire))
                break;
            script.swap(g_pendingScript);
            g_hasPendingJob = false;
            g_running.store(true, std::memory_order_release);
        }

        if (!g_loaded.load(std::memory_order_acquire)) {
            LoadLuaDll();
        }

        if (!g_loaded.load(std::memory_order_acquire) || !g_L) {
            AppendOutputLine("[Error] lua54.dll is not loaded");
            std::lock_guard<std::mutex> lock(g_mu);
            g_execHasError = true;
            g_execFinished = true;
        } else {
            RunOneScript(script);
        }

        g_running.store(false, std::memory_order_release);
    }

    {
        std::lock_guard<std::recursive_mutex> vmLock(g_vmMu);
        CleanupAllResources(true);
        if (g_L && g_lua.close) {
            g_lua.close(g_L);
            g_L = nullptr;
        }
    }
    if (g_lua.mod) {
        FreeLibrary(g_lua.mod);
        g_lua = {};
    }
    g_loaded.store(false, std::memory_order_release);
    return 0;
}

std::uint32_t CurrentLuaState() {
    if (!g_loaded.load(std::memory_order_acquire))
        return LUA_RT_UNLOADED;
    if (g_running.load(std::memory_order_acquire))
        return LUA_RT_RUNNING;
    return LUA_RT_READY;
}

} // namespace

std::recursive_mutex* LuaHost_GetVmMutex() {
    return &g_vmMu;
}

lua_State* LuaHost_GetState() {
    return g_L;
}

bool LuaHost_IsShuttingDown() {
    return g_stop.load(std::memory_order_acquire);
}

void LuaHost_LogLine(const std::string& line) {
    AppendOutputLine(line);
}

void LuaHost_PushRegEvent(const std::string& tag, const CONTEXT* ctx, const std::string& data,
                          std::vector<HostCapturedBuf> captured) {
    HostEvent ev{};
    ev.timeMs = GetTickCount64();
    ev.tid = GetCurrentThreadId();
    ev.tag = tag;
    ev.data = data;
    ev.captured = std::move(captured);
    if (ctx) {
        ev.hasRegs = true;
        ev.regs.rax = ctx->Rax;
        ev.regs.rbx = ctx->Rbx;
        ev.regs.rcx = ctx->Rcx;
        ev.regs.rdx = ctx->Rdx;
        ev.regs.rsi = ctx->Rsi;
        ev.regs.rdi = ctx->Rdi;
        ev.regs.rbp = ctx->Rbp;
        ev.regs.rsp = ctx->Rsp;
        ev.regs.r8 = ctx->R8;
        ev.regs.r9 = ctx->R9;
        ev.regs.r10 = ctx->R10;
        ev.regs.r11 = ctx->R11;
        ev.regs.r12 = ctx->R12;
        ev.regs.r13 = ctx->R13;
        ev.regs.r14 = ctx->R14;
        ev.regs.r15 = ctx->R15;
        ev.regs.rip = ctx->Rip;
        ev.regs.eflags = ctx->EFlags;
    }

    std::lock_guard<std::mutex> lock(g_evMu);
    if (g_events.size() >= kMaxEvents)
        g_events.pop_front();
    g_events.push_back(std::move(ev));
}

void LuaHost_Init(HMODULE selfModule) {
    g_selfModule = selfModule;
    g_stop.store(false, std::memory_order_release);
    g_workerThread = CreateThread(nullptr, 0, LuaWorkerProc, nullptr, 0, nullptr);
}

void LuaHost_Shutdown() {
    g_stop.store(true, std::memory_order_release);
    g_abortRequested.store(true, std::memory_order_release);
    if (g_running.load(std::memory_order_acquire) && g_L && g_lua.sethook) {
        g_lua.sethook(g_L, AbortHook, kLuaMaskCall | kLuaMaskRet | kLuaMaskLine | kLuaMaskCount, 1);
    }
    g_cv.notify_all();
    if (g_workerThread) {
        WaitForSingleObject(g_workerThread, 5000);
        CloseHandle(g_workerThread);
        g_workerThread = nullptr;
    }
}

std::uint32_t LuaHost_Ping(std::uint32_t& outLuaState, std::string& outInfo) {
    outLuaState = CurrentLuaState();
    {
        std::lock_guard<std::mutex> lock(g_mu);
        outInfo = g_versionText;
    }
    if (outLuaState == LUA_RT_UNLOADED)
        return ST_LUA_NOT_LOADED;
    return ST_OK;
}

std::uint32_t LuaHost_StartExec(const char* code, std::uint32_t codeBytes,
                                std::uint32_t& outExecId, std::uint32_t& outLuaState,
                                std::string& outInfo) {
    if (!code && codeBytes > 0)
        return ST_BAD_REQUEST;
    if (!g_loaded.load(std::memory_order_acquire)) {
        outLuaState = LUA_RT_UNLOADED;
        std::lock_guard<std::mutex> lock(g_mu);
        outInfo = g_versionText;
        return ST_LUA_NOT_LOADED;
    }

    std::lock_guard<std::mutex> lock(g_mu);
    if (g_running.load(std::memory_order_acquire) || g_hasPendingJob) {
        outLuaState = LUA_RT_RUNNING;
        outExecId = g_currentExecId;
        outInfo = "already running";
        return ST_LUA_BUSY;
    }

    ++g_currentExecId;
    if (g_currentExecId == 0)
        g_currentExecId = 1;
    outExecId = g_currentExecId;

    g_pendingScript.assign(code ? code : "", codeBytes);
    g_outputBuf.clear();
    g_execFinished = false;
    g_execAborted = false;
    g_execHasError = false;
    g_hasPendingJob = true;
    g_abortRequested.store(false, std::memory_order_release);

    outLuaState = LUA_RT_RUNNING;
    outInfo = "started";
    g_cv.notify_one();
    return ST_OK;
}

std::uint32_t LuaHost_PollExec(std::uint32_t execId, IpcLuaPollResp& outHdr,
                               std::string& outChunk, std::uint32_t& outLuaState) {
    outChunk.clear();
    std::memset(&outHdr, 0, sizeof(outHdr));

    std::lock_guard<std::mutex> lock(g_mu);
    outLuaState = CurrentLuaState();
    outHdr.execId = g_currentExecId;
    if (execId != 0 && execId != g_currentExecId)
        return ST_BAD_REQUEST;

    const std::size_t take = g_outputBuf.size() > kMaxPollChunk ? kMaxPollChunk : g_outputBuf.size();
    if (take > 0) {
        outChunk.assign(g_outputBuf.data(), take);
        g_outputBuf.erase(0, take);
    }

    std::uint32_t flags = 0;
    if (g_running.load(std::memory_order_acquire) || g_hasPendingJob)
        flags |= PF_RUNNING;
    if (g_execFinished && !g_hasPendingJob)
        flags |= PF_FINISHED;
    if (g_execAborted)
        flags |= PF_ABORTED;
    if (g_execHasError)
        flags |= PF_HAS_ERROR;
    if (!g_outputBuf.empty())
        flags |= PF_MORE_OUTPUT;

    outHdr.flags = flags;
    outHdr.textBytes = static_cast<std::uint32_t>(outChunk.size());
    return ST_OK;
}

std::uint32_t LuaHost_AbortExec(std::uint32_t& outExecId, std::uint32_t& outLuaState,
                                std::string& outInfo) {
    std::lock_guard<std::mutex> lock(g_mu);
    outExecId = g_currentExecId;
    if (!g_loaded.load(std::memory_order_acquire)) {
        outLuaState = LUA_RT_UNLOADED;
        outInfo = g_versionText;
        return ST_LUA_NOT_LOADED;
    }
    if (!g_running.load(std::memory_order_acquire) && !g_hasPendingJob) {
        outLuaState = LUA_RT_READY;
        outInfo = "not running";
        return ST_LUA_NOT_RUNNING;
    }

    g_abortRequested.store(true, std::memory_order_release);
    if (g_L && g_lua.sethook) {
        g_lua.sethook(g_L, AbortHook, kLuaMaskCall | kLuaMaskRet | kLuaMaskLine | kLuaMaskCount, 1);
    }
    outLuaState = LUA_RT_RUNNING;
    outInfo = "abort requested";
    return ST_OK;
}