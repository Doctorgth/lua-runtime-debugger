#include "ipc_server.h"

#include "lua_host.h"
#include "protocol.h"

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <sddl.h>

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace {

HANDLE g_stop = nullptr;
HMODULE g_self = nullptr;
std::atomic<int> g_activeClients{0};

bool Stopping() {
    return g_stop && WaitForSingleObject(g_stop, 0) == WAIT_OBJECT_0;
}

void CopyInfo(char* dst, std::size_t cap, const std::string& src) {
    if (!cap)
        return;
    std::size_t n = src.size() < cap - 1 ? src.size() : cap - 1;
    if (n)
        std::memcpy(dst, src.data(), n);
    dst[n] = 0;
}

void AbandonIo(HANDLE pipe, OVERLAPPED& ov) {
    CancelIoEx(pipe, &ov);
    if (ov.hEvent)
        WaitForSingleObject(ov.hEvent, 2000);
    DWORD unused = 0;
    GetOverlappedResult(pipe, &ov, &unused, FALSE);
}

bool WriteMsg(HANDLE pipe, const void* data, DWORD n) {
    OVERLAPPED ov{};
    ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!ov.hEvent)
        return false;
    DWORD wrote = 0;
    BOOL ok = WriteFile(pipe, data, n, &wrote, &ov);
    if (!ok && GetLastError() == ERROR_IO_PENDING) {
        HANDLE waits[2] = {ov.hEvent, g_stop};
        DWORD w = g_stop ? WaitForMultipleObjects(2, waits, FALSE, 2000) : WaitForSingleObject(ov.hEvent, 2000);
        if (w != WAIT_OBJECT_0) {
            AbandonIo(pipe, ov);
            CloseHandle(ov.hEvent);
            return false;
        }
        ok = GetOverlappedResult(pipe, &ov, &wrote, FALSE);
    }
    CloseHandle(ov.hEvent);
    return ok && wrote == n;
}

bool SendReply(HANDLE pipe, std::uint32_t op, std::uint32_t status, std::uint32_t luaState,
               std::uint32_t execId, const std::string& info, const void* extra, std::uint32_t extraSize) {
    if (sizeof(IpcResponse) + extraSize > kIpcMaxMessage)
        return false;
    std::vector<std::uint8_t> buf(sizeof(IpcResponse) + extraSize);
    IpcResponse resp{};
    resp.magic = kIpcMagic;
    resp.op = op;
    resp.status = status;
    resp.luaState = luaState;
    resp.execId = execId;
    resp.payloadSize = extraSize;
    CopyInfo(resp.info, sizeof(resp.info), info);
    std::memcpy(buf.data(), &resp, sizeof(resp));
    if (extraSize > 0 && extra)
        std::memcpy(buf.data() + sizeof(resp), extra, extraSize);
    return WriteMsg(pipe, buf.data(), static_cast<DWORD>(buf.size()));
}

bool HandleMessage(HANDLE pipe, const std::uint8_t* buf, DWORD n) {
    if (n < sizeof(IpcHeader))
        return false;
    IpcHeader hdr{};
    std::memcpy(&hdr, buf, sizeof(hdr));
    if (hdr.magic != kIpcMagic || hdr.size > kIpcMaxPayload || sizeof(IpcHeader) + hdr.size != n)
        return SendReply(pipe, hdr.op, ST_BAD_REQUEST, 0, 0, "bad request", nullptr, 0);

    const std::uint8_t* payload = buf + sizeof(IpcHeader);
    std::uint32_t luaState = 0;
    std::uint32_t execId = 0;
    std::string info;

    switch (hdr.op) {
    case IPC_PING: {
        LuaHost_Ping(luaState, info);
        return SendReply(pipe, IPC_PING, ST_OK, luaState, 0, "version.dll proxy alive", nullptr, 0);
    }
    case IPC_LUA_PING: {
        const std::uint32_t st = LuaHost_Ping(luaState, info);
        return SendReply(pipe, IPC_LUA_PING, st, luaState, 0, info, nullptr, 0);
    }
    case IPC_LUA_EXEC: {
        if (hdr.size < sizeof(IpcLuaExecReq))
            return SendReply(pipe, IPC_LUA_EXEC, ST_BAD_REQUEST, 0, 0, "short exec req", nullptr, 0);
        IpcLuaExecReq req{};
        std::memcpy(&req, payload, sizeof(req));
        if (sizeof(IpcLuaExecReq) + req.codeBytes != hdr.size)
            return SendReply(pipe, IPC_LUA_EXEC, ST_BAD_REQUEST, 0, 0, "size mismatch", nullptr, 0);
        const char* code = reinterpret_cast<const char*>(payload + sizeof(IpcLuaExecReq));
        const std::uint32_t st = LuaHost_StartExec(code, req.codeBytes, execId, luaState, info);
        return SendReply(pipe, IPC_LUA_EXEC, st, luaState, execId, info, nullptr, 0);
    }
    case IPC_LUA_POLL: {
        IpcLuaPollReq req{};
        if (hdr.size == sizeof(IpcLuaPollReq))
            std::memcpy(&req, payload, sizeof(req));
        else if (hdr.size != 0)
            return SendReply(pipe, IPC_LUA_POLL, ST_BAD_REQUEST, 0, 0, "bad poll req", nullptr, 0);

        IpcLuaPollResp pollResp{};
        std::string chunk;
        const std::uint32_t st = LuaHost_PollExec(req.execId, pollResp, chunk, luaState);
        if (st != ST_OK)
            return SendReply(pipe, IPC_LUA_POLL, st, luaState, req.execId, "poll error", nullptr, 0);

        std::vector<std::uint8_t> extra(sizeof(IpcLuaPollResp) + chunk.size());
        std::memcpy(extra.data(), &pollResp, sizeof(pollResp));
        if (!chunk.empty())
            std::memcpy(extra.data() + sizeof(pollResp), chunk.data(), chunk.size());
        return SendReply(pipe, IPC_LUA_POLL, ST_OK, luaState, pollResp.execId, "ok",
                         extra.data(), static_cast<std::uint32_t>(extra.size()));
    }
    case IPC_LUA_ABORT: {
        const std::uint32_t st = LuaHost_AbortExec(execId, luaState, info);
        return SendReply(pipe, IPC_LUA_ABORT, st, luaState, execId, info, nullptr, 0);
    }
    default:
        return SendReply(pipe, hdr.op, ST_BAD_REQUEST, 0, 0, "unknown op", nullptr, 0);
    }
}

bool Serve(HANDLE pipe) {
    std::vector<std::uint8_t> buf(kIpcMaxMessage);
    for (;;) {
        if (Stopping())
            return false;
        OVERLAPPED ov{};
        ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!ov.hEvent)
            return false;
        DWORD got = 0;
        BOOL ok = ReadFile(pipe, buf.data(), static_cast<DWORD>(buf.size()), &got, &ov);
        if (!ok && GetLastError() != ERROR_IO_PENDING) {
            CloseHandle(ov.hEvent);
            return false;
        }
        if (!ok) {
            HANDLE waits[2] = {ov.hEvent, g_stop};
            DWORD w = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
            if (w != WAIT_OBJECT_0) {
                AbandonIo(pipe, ov);
                CloseHandle(ov.hEvent);
                return false;
            }
            if (!GetOverlappedResult(pipe, &ov, &got, FALSE)) {
                CloseHandle(ov.hEvent);
                return false;
            }
        }
        CloseHandle(ov.hEvent);
        if (got == 0)
            return false;
        if (!HandleMessage(pipe, buf.data(), got))
            return false;
    }
}

bool WaitForClient(HANDLE pipe) {
    OVERLAPPED ov{};
    ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!ov.hEvent)
        return false;
    BOOL ok = ConnectNamedPipe(pipe, &ov);
    DWORD err = GetLastError();
    if (ok || err == ERROR_PIPE_CONNECTED) {
        CloseHandle(ov.hEvent);
        return true;
    }
    if (err != ERROR_IO_PENDING) {
        CloseHandle(ov.hEvent);
        return false;
    }
    HANDLE waits[2] = {ov.hEvent, g_stop};
    DWORD w = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
    if (w != WAIT_OBJECT_0) {
        AbandonIo(pipe, ov);
        CloseHandle(ov.hEvent);
        return false;
    }
    DWORD unused = 0;
    ok = GetOverlappedResult(pipe, &ov, &unused, FALSE);
    CloseHandle(ov.hEvent);
    return ok == TRUE;
}

bool BuildPipeSecurityAttributes(SECURITY_ATTRIBUTES& sa, PSECURITY_DESCRIPTOR& outSd) {
    outSd = nullptr;
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
        return false;

    DWORD needed = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &needed);
    if (needed == 0 || needed > 1024) {
        CloseHandle(token);
        return false;
    }

    std::uint8_t buf[1024]{};
    if (!GetTokenInformation(token, TokenUser, buf, needed, &needed)) {
        CloseHandle(token);
        return false;
    }
    CloseHandle(token);

    auto* user = reinterpret_cast<TOKEN_USER*>(buf);
    LPWSTR sidStr = nullptr;
    if (!ConvertSidToStringSidW(user->User.Sid, &sidStr) || !sidStr)
        return false;

    wchar_t sddl[256]{};
    int n = _snwprintf_s(sddl, _TRUNCATE, L"D:(A;;GA;;;%ls)S:(ML;;NW;;;LW)", sidStr);
    BOOL ok = FALSE;
    if (n > 0)
        ok = ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &outSd, nullptr);
    if (!ok) {
        n = _snwprintf_s(sddl, _TRUNCATE, L"D:(A;;GA;;;%ls)", sidStr);
        if (n > 0)
            ok = ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &outSd, nullptr);
    }
    LocalFree(sidStr);

    if (!ok || !outSd) {
        outSd = nullptr;
        return false;
    }
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = outSd;
    sa.bInheritHandle = FALSE;
    return true;
}

HANDLE MakePipe(const wchar_t* name) {
    SECURITY_ATTRIBUTES sa{};
    PSECURITY_DESCRIPTOR sd = nullptr;
    SECURITY_ATTRIBUTES* psa = BuildPipeSecurityAttributes(sa, sd) ? &sa : nullptr;
    HANDLE pipe = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                   PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                                   PIPE_UNLIMITED_INSTANCES,
                                   kIpcMaxMessage, kIpcMaxMessage, 0, psa);
    if (sd)
        LocalFree(sd);
    return pipe;
}

DWORD WINAPI ClientPipeThread(LPVOID param) {
    HANDLE pipe = static_cast<HANDLE>(param);
    Serve(pipe);
    DisconnectNamedPipe(pipe);
    CloseHandle(pipe);
    g_activeClients.fetch_sub(1, std::memory_order_release);
    return 0;
}

} // namespace

void Ipc_SetRuntime(HMODULE self, HANDLE stopEvent) {
    g_self = self;
    g_stop = stopEvent;
}

void Ipc_Stop() {
    if (g_stop)
        SetEvent(g_stop);
}

DWORD WINAPI Ipc_Thread(LPVOID) {
    for (;;) {
        if (Stopping())
            break;

        wchar_t name[64]{};
        FormatPipeName(GetCurrentProcessId(), name, sizeof(name) / sizeof(name[0]));
        HANDLE pipe = MakePipe(name);
        if (!pipe || pipe == INVALID_HANDLE_VALUE) {
            if (g_stop && WaitForSingleObject(g_stop, 500) == WAIT_OBJECT_0)
                break;
            continue;
        }

        if (!WaitForClient(pipe)) {
            CloseHandle(pipe);
            if (Stopping())
                break;
            continue;
        }

        g_activeClients.fetch_add(1, std::memory_order_acq_rel);
        HANDLE th = CreateThread(nullptr, 0, ClientPipeThread, pipe, 0, nullptr);
        if (th) {
            CloseHandle(th);
        } else {
            Serve(pipe);
            DisconnectNamedPipe(pipe);
            CloseHandle(pipe);
            g_activeClients.fetch_sub(1, std::memory_order_release);
        }

        if (Stopping())
            break;
    }

    for (int i = 0; i < 40 && g_activeClients.load(std::memory_order_acquire) > 0; ++i)
        Sleep(50);
    return 0;
}
