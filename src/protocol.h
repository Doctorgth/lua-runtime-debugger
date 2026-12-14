#pragma once

#include <cstddef>
#include <cstdint>

constexpr std::uint32_t kIpcMagic = 0xB74E29A1u;
constexpr std::uint32_t kIpcMaxMessage = 262144u; // 256 KB
constexpr std::uint32_t kIpcMaxPayload = kIpcMaxMessage - 64u;
constexpr std::uint32_t kMaxPollChunk = 65536u;

inline void FormatPipeName(std::uint32_t pid, wchar_t* out, std::size_t cap) {
    if (!out || cap < 48) {
        if (out && cap)
            out[0] = 0;
        return;
    }

    std::uint64_t z1 = (static_cast<std::uint64_t>(pid) ^ 0x9E3779B97F4A7C15ull) + 0xBF58476D1CE4E5B9ull;
    z1 = (z1 ^ (z1 >> 30)) * 0xBF58476D1CE4E5B9ull;
    z1 = (z1 ^ (z1 >> 27)) * 0x94D049BB133111EBull;
    z1 = z1 ^ (z1 >> 31);

    std::uint64_t z2 = (static_cast<std::uint64_t>(pid) + 0x94D049BB133111EBull) ^ 0x517CC1B727220A95ull;
    z2 = (z2 ^ (z2 >> 30)) * 0xBF58476D1CE4E5B9ull;
    z2 = (z2 ^ (z2 >> 27)) * 0x94D049BB133111EBull;
    z2 = z2 ^ (z2 >> 31);

    const wchar_t prefix[] = L"\\\\.\\pipe\\{";
    std::size_t pos = 0;
    for (std::size_t i = 0; prefix[i]; ++i)
        out[pos++] = prefix[i];

    auto putHex = [&](std::uint64_t val, int nibbles) {
        const wchar_t hex[] = L"0123456789ABCDEF";
        for (int i = nibbles - 1; i >= 0; --i)
            out[pos++] = hex[(val >> (i * 4)) & 0xFu];
    };

    putHex(z1 >> 32, 8);
    out[pos++] = L'-';
    putHex((z1 >> 16) & 0xFFFFu, 4);
    out[pos++] = L'-';
    putHex(0x4000u | (z1 & 0x0FFFu), 4);
    out[pos++] = L'-';
    putHex(0x8000u | ((z2 >> 48) & 0x3FFFu), 4);
    out[pos++] = L'-';
    putHex(z2 & 0xFFFFFFFFFFFFull, 12);
    out[pos++] = L'}';
    out[pos] = 0;
}

enum IpcOp : std::uint32_t {
    IPC_PING = 1,
    IPC_LUA_PING = 2,
    IPC_LUA_EXEC = 3,
    IPC_LUA_POLL = 4,
    IPC_LUA_ABORT = 5
};

enum IpcStatus : std::uint32_t {
    ST_OK = 0,
    ST_BAD_REQUEST = 1,
    ST_LUA_NOT_LOADED = 2,
    ST_LUA_BUSY = 3,
    ST_LUA_NOT_RUNNING = 4,
    ST_INTERNAL_ERROR = 5
};

enum LuaRuntimeState : std::uint32_t {
    LUA_RT_UNLOADED = 0,
    LUA_RT_READY = 1,
    LUA_RT_RUNNING = 2,
    LUA_RT_ERROR = 3
};

enum PollFlags : std::uint32_t {
    PF_RUNNING = 1u << 0,
    PF_FINISHED = 1u << 1,
    PF_ABORTED = 1u << 2,
    PF_HAS_ERROR = 1u << 3,
    PF_MORE_OUTPUT = 1u << 4
};

#pragma pack(push, 1)

struct IpcHeader {
    std::uint32_t magic;
    std::uint32_t op;
    std::uint32_t size;
};

struct IpcResponse {
    std::uint32_t magic;
    std::uint32_t op;
    std::uint32_t status;
    std::uint32_t luaState; // LuaRuntimeState
    std::uint32_t execId;
    std::uint32_t payloadSize;
    char info[64];
};

struct IpcLuaExecReq {
    std::uint32_t codeBytes; // followed immediately by UTF-8 Lua code
};

struct IpcLuaPollReq {
    std::uint32_t execId;
};

struct IpcLuaPollResp {
    std::uint32_t execId;
    std::uint32_t flags;     // PollFlags
    std::uint32_t textBytes; // followed immediately by UTF-8 output chunk
};

#pragma pack(pop)

static_assert(sizeof(IpcHeader) == 12, "IpcHeader");
static_assert(sizeof(IpcResponse) == 88, "IpcResponse");
static_assert(sizeof(IpcLuaExecReq) == 4, "IpcLuaExecReq");
static_assert(sizeof(IpcLuaPollReq) == 4, "IpcLuaPollReq");
static_assert(sizeof(IpcLuaPollResp) == 12, "IpcLuaPollResp");

// TCP Remote Relay protocol between two LuaRunnerClient.exe instances.
constexpr std::uint32_t kNetMagic = 0x524D5431u; // "RMT1"
constexpr std::uint16_t kDefaultRemotePort = 1729u;
constexpr std::uint32_t kNetMaxFrame = 1024u * 1024u; // 1 MB

enum NetOp : std::uint32_t {
    NET_LIST_PROCS = 100,
    NET_IPC_FORWARD = 101
};

#pragma pack(push, 1)

struct NetFrameHeader {
    std::uint32_t magic;
    std::uint32_t netOp;
    std::uint32_t targetPid;
    std::uint32_t payloadSize;
};

struct NetRespHeader {
    std::uint32_t magic;
    std::uint32_t netOp;
    std::uint32_t ok;
    std::uint32_t payloadSize;
};

struct NetProcItemHdr {
    std::uint32_t pid;
    std::uint16_t nameBytes;
};

#pragma pack(pop)

static_assert(sizeof(NetFrameHeader) == 16, "NetFrameHeader");
static_assert(sizeof(NetRespHeader) == 16, "NetRespHeader");
static_assert(sizeof(NetProcItemHdr) == 6, "NetProcItemHdr");
