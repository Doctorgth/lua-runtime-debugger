#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <commctrl.h>
#include <tlhelp32.h>

#include "protocol.h"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace {

enum ControlId : int {
    IDC_RADIO_LOCAL = 100,
    IDC_RADIO_REMOTE = 101,
    IDC_EDIT_IP = 102,
    IDC_EDIT_RPORT = 103,
    IDC_CHK_LISTEN = 104,
    IDC_EDIT_LPORT = 105,
    IDC_EDIT_FILTER = 106,
    IDC_PROC_COMBO = 107,
    IDC_BTN_REFRESH = 108,
    IDC_BTN_PING = 109,
    IDC_LBL_STATUS = 110,
    IDC_LBL_SRV_STATUS = 111,
    IDC_LBL_CODE = 112,
    IDC_EDIT_CODE = 113,
    IDC_LBL_OUTPUT = 114,
    IDC_EDIT_OUTPUT = 115,
    IDC_BTN_EXEC = 116,
    IDC_BTN_ABORT = 117,
    IDC_BTN_CLEAR = 118
};

enum AppMsg : UINT {
    WM_APP_PING_DONE = WM_APP + 1,
    WM_APP_POLL_CHUNK = WM_APP + 2,
    WM_APP_ABORT_SENT = WM_APP + 3,
    WM_APP_REMOTE_PROCS = WM_APP + 4,
    WM_APP_SRV_STATUS = WM_APP + 5
};

struct ProcEntry {
    DWORD pid = 0;
    std::wstring name;
};

struct PingResult {
    DWORD pid = 0;
    bool pipeOk = false;
    bool proxyOk = false;
    bool luaOk = false;
    std::uint32_t luaState = 0;
    std::string luaInfo;
    std::string errMsg;
};

struct PollChunkMsg {
    std::wstring text;
    bool hasError = false;
    bool aborted = false;
    bool finished = false;
};

struct RemoteProcsMsg {
    bool ok = false;
    std::vector<ProcEntry> procs;
    std::string errMsg;
};

HWND g_hwnd = nullptr;
HWND g_radioLocal = nullptr;
HWND g_radioRemote = nullptr;
HWND g_lblIp = nullptr;
HWND g_editIp = nullptr;
HWND g_lblRPort = nullptr;
HWND g_editRPort = nullptr;
HWND g_chkListen = nullptr;
HWND g_editLPort = nullptr;

HWND g_editFilter = nullptr;
HWND g_combo = nullptr;
HWND g_btnRefresh = nullptr;
HWND g_btnPing = nullptr;
HWND g_lblStatus = nullptr;
HWND g_lblSrvStatus = nullptr;
HWND g_lblCode = nullptr;
HWND g_editCode = nullptr;
HWND g_lblOutput = nullptr;
HWND g_editOutput = nullptr;
HWND g_btnExec = nullptr;
HWND g_btnAbort = nullptr;
HWND g_btnClear = nullptr;

HFONT g_uiFont = nullptr;
HFONT g_monoFont = nullptr;

WNDPROC g_origFilterProc = nullptr;
WNDPROC g_origCodeProc = nullptr;
WNDPROC g_origOutProc = nullptr;

std::vector<ProcEntry> g_allProcs;

// Outgoing connection state (local Named Pipe OR remote TCP socket).
std::mutex g_connMu;
bool g_remoteMode = false;
HANDLE g_pipe = INVALID_HANDLE_VALUE;
DWORD g_connectedPid = 0;
SOCKET g_remoteSock = INVALID_SOCKET;
std::string g_remoteHost;
std::uint16_t g_remotePort = kDefaultRemotePort;

// Execution poller state.
std::atomic<bool> g_isRunning{false};
std::atomic<bool> g_stopPoller{false};
std::thread g_pollThread;

// Incoming TCP relay listener state.
std::atomic<bool> g_listenStop{false};
SOCKET g_listenSock = INVALID_SOCKET;
std::thread g_listenThread;
std::mutex g_clientSocksMu;
std::vector<SOCKET> g_clientSocks;
std::mutex g_relayPipeMu;
HANDLE g_relayPipe = INVALID_HANDLE_VALUE;
DWORD g_relayPid = 0;

std::wstring Utf8ToWide(const std::string& s) {
    if (s.empty())
        return {};
    int len = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (len <= 0)
        return {};
    std::wstring out(static_cast<std::size_t>(len), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), &out[0], len);
    return out;
}

std::string WideToUtf8(const std::wstring& s) {
    if (s.empty())
        return {};
    int len = WideCharToMultiByte(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0, nullptr, nullptr);
    if (len <= 0)
        return {};
    std::string out(static_cast<std::size_t>(len), '\0');
    WideCharToMultiByte(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), &out[0], len, nullptr, nullptr);
    return out;
}

std::wstring GetControlText(HWND hwnd) {
    int len = GetWindowTextLengthW(hwnd);
    if (len <= 0)
        return {};
    std::wstring s(static_cast<std::size_t>(len), L'\0');
    GetWindowTextW(hwnd, &s[0], len + 1);
    return s;
}

std::uint16_t ParsePortControl(HWND hwnd, std::uint16_t fallback) {
    std::wstring ws = GetControlText(hwnd);
    if (ws.empty())
        return fallback;
    unsigned long v = wcstoul(ws.c_str(), nullptr, 10);
    if (v == 0 || v > 65535)
        return fallback;
    return static_cast<std::uint16_t>(v);
}

std::wstring NormalizeCrLf(const std::wstring& in) {
    std::wstring out;
    out.reserve(in.size() + 16);
    for (std::size_t i = 0; i < in.size(); ++i) {
        if (in[i] == L'\n' && (i == 0 || in[i - 1] != L'\r'))
            out.push_back(L'\r');
        out.push_back(in[i]);
    }
    return out;
}

void AppendOutputUi(const std::wstring& text) {
    if (!g_editOutput || text.empty())
        return;
    const std::wstring crlf = NormalizeCrLf(text);
    const int len = GetWindowTextLengthW(g_editOutput);
    SendMessageW(g_editOutput, EM_SETSEL, static_cast<WPARAM>(len), static_cast<LPARAM>(len));
    SendMessageW(g_editOutput, EM_REPLACESEL, FALSE, reinterpret_cast<LPARAM>(crlf.c_str()));
    SendMessageW(g_editOutput, EM_SCROLLCARET, 0, 0);
}

std::vector<ProcEntry> EnumerateLocalProcesses() {
    std::vector<ProcEntry> list;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE)
        return list;

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            if (pe.th32ProcessID == 0)
                continue;
            list.push_back({pe.th32ProcessID, pe.szExeFile});
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);

    std::sort(list.begin(), list.end(), [](const ProcEntry& a, const ProcEntry& b) {
        int cmp = _wcsicmp(a.name.c_str(), b.name.c_str());
        if (cmp != 0)
            return cmp < 0;
        return a.pid < b.pid;
    });
    return list;
}

// --- Local Named Pipe helpers ---

void ClosePipeHandle(HANDLE& p, DWORD& pid) {
    if (p != INVALID_HANDLE_VALUE) {
        CloseHandle(p);
        p = INVALID_HANDLE_VALUE;
    }
    pid = 0;
}

bool EnsurePipeHandle(DWORD pid, HANDLE& pipeRef, DWORD& pidRef, std::string& errOut) {
    if (pipeRef != INVALID_HANDLE_VALUE && pidRef == pid)
        return true;
    ClosePipeHandle(pipeRef, pidRef);

    wchar_t name[64]{};
    FormatPipeName(pid, name, sizeof(name) / sizeof(name[0]));
    HANDLE p = INVALID_HANDLE_VALUE;
    DWORD lastErr = 0;
    for (int attempt = 0; attempt < 3; ++attempt) {
        p = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
        if (p != INVALID_HANDLE_VALUE)
            break;
        lastErr = GetLastError();
        if (lastErr == ERROR_PIPE_BUSY) {
            WaitNamedPipeW(name, 1000);
            continue;
        }
        break;
    }
    if (p == INVALID_HANDLE_VALUE) {
        char buf[128]{};
        _snprintf_s(buf, sizeof(buf), _TRUNCATE, "CreateFile failed (err=%lu)", lastErr);
        errOut = buf;
        return false;
    }
    DWORD mode = PIPE_READMODE_MESSAGE;
    if (!SetNamedPipeHandleState(p, &mode, nullptr, nullptr)) {
        char buf[128]{};
        _snprintf_s(buf, sizeof(buf), _TRUNCATE, "SetNamedPipeHandleState failed (err=%lu)", GetLastError());
        CloseHandle(p);
        errOut = buf;
        return false;
    }
    pipeRef = p;
    pidRef = pid;
    return true;
}

bool RawPipeExchange(HANDLE& pipeRef, DWORD& pidRef, const void* reqBytes, DWORD reqLen,
                     std::vector<std::uint8_t>& respBytes, std::string& errOut) {
    DWORD wrote = 0;
    if (!WriteFile(pipeRef, reqBytes, reqLen, &wrote, nullptr) || wrote != reqLen) {
        char buf[128]{};
        _snprintf_s(buf, sizeof(buf), _TRUNCATE, "WriteFile failed (err=%lu)", GetLastError());
        ClosePipeHandle(pipeRef, pidRef);
        errOut = buf;
        return false;
    }

    respBytes.resize(kIpcMaxMessage);
    DWORD got = 0;
    if (!ReadFile(pipeRef, respBytes.data(), static_cast<DWORD>(respBytes.size()), &got, nullptr) ||
        got < sizeof(IpcResponse)) {
        char buf[128]{};
        _snprintf_s(buf, sizeof(buf), _TRUNCATE, "ReadFile failed (err=%lu)", GetLastError());
        ClosePipeHandle(pipeRef, pidRef);
        errOut = buf;
        return false;
    }
    respBytes.resize(got);
    return true;
}

// --- Winsock2 TCP helpers ---

bool TcpSendAll(SOCKET s, const void* data, std::size_t len) {
    const auto* p = static_cast<const char*>(data);
    std::size_t sent = 0;
    while (sent < len) {
        int n = send(s, p + sent, static_cast<int>(len - sent), 0);
        if (n <= 0)
            return false;
        sent += static_cast<std::size_t>(n);
    }
    return true;
}

bool TcpRecvAll(SOCKET s, void* data, std::size_t len) {
    auto* p = static_cast<char*>(data);
    std::size_t got = 0;
    while (got < len) {
        int n = recv(s, p + got, static_cast<int>(len - got), 0);
        if (n <= 0)
            return false;
        got += static_cast<std::size_t>(n);
    }
    return true;
}

void ConfigureClientSocket(SOCKET s, bool isServerSession) {
    BOOL nodelay = TRUE;
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&nodelay), sizeof(nodelay));
    BOOL keepAlive = TRUE;
    setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, reinterpret_cast<const char*>(&keepAlive), sizeof(keepAlive));
    DWORD sndTimeoutMs = 8000;
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&sndTimeoutMs), sizeof(sndTimeoutMs));
    if (!isServerSession) {
        DWORD rcvTimeoutMs = 15000;
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&rcvTimeoutMs), sizeof(rcvTimeoutMs));
    }
}

void CloseRemoteSocketLocked() {
    if (g_remoteSock != INVALID_SOCKET) {
        closesocket(g_remoteSock);
        g_remoteSock = INVALID_SOCKET;
    }
    g_remoteHost.clear();
    g_remotePort = kDefaultRemotePort;
}

bool EnsureRemoteSocketLocked(const std::string& host, std::uint16_t port, std::string& errOut) {
    if (host.empty()) {
        errOut = "empty remote IP";
        return false;
    }
    if (g_remoteSock != INVALID_SOCKET && g_remoteHost == host && g_remotePort == port)
        return true;

    CloseRemoteSocketLocked();

    char portStr[16]{};
    _snprintf_s(portStr, sizeof(portStr), _TRUNCATE, "%u", static_cast<unsigned>(port));

    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    addrinfo* res = nullptr;
    int rc = getaddrinfo(host.c_str(), portStr, &hints, &res);
    if (rc != 0 || !res) {
        char buf[128]{};
        _snprintf_s(buf, sizeof(buf), _TRUNCATE, "getaddrinfo failed (%d)", rc);
        errOut = buf;
        return false;
    }

    SOCKET s = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (s == INVALID_SOCKET) {
        freeaddrinfo(res);
        errOut = "socket() failed";
        return false;
    }

    ConfigureClientSocket(s, false);
    if (connect(s, res->ai_addr, static_cast<int>(res->ai_addrlen)) != 0) {
        int werr = WSAGetLastError();
        closesocket(s);
        freeaddrinfo(res);
        char buf[128]{};
        _snprintf_s(buf, sizeof(buf), _TRUNCATE, "connect %s:%u failed (wsa=%d)", host.c_str(), port, werr);
        errOut = buf;
        return false;
    }
    freeaddrinfo(res);

    g_remoteSock = s;
    g_remoteHost = host;
    g_remotePort = port;
    return true;
}

bool SendNetFrameLocked(std::uint32_t netOp, DWORD targetPid, const void* payload, std::uint32_t size,
                        std::vector<std::uint8_t>& respPayload, std::string& errOut) {
    respPayload.clear();
    if (g_remoteSock == INVALID_SOCKET) {
        errOut = "remote socket not connected";
        return false;
    }
    if (size > kNetMaxFrame) {
        errOut = "frame too large";
        return false;
    }

    NetFrameHeader fh{kNetMagic, netOp, targetPid, size};
    if (!TcpSendAll(g_remoteSock, &fh, sizeof(fh)) ||
        (size > 0 && payload && !TcpSendAll(g_remoteSock, payload, size))) {
        CloseRemoteSocketLocked();
        errOut = "TCP send failed";
        return false;
    }

    NetRespHeader rh{};
    if (!TcpRecvAll(g_remoteSock, &rh, sizeof(rh)) || rh.magic != kNetMagic || rh.payloadSize > kNetMaxFrame) {
        CloseRemoteSocketLocked();
        errOut = "TCP recv header failed";
        return false;
    }

    if (rh.payloadSize > 0) {
        respPayload.resize(rh.payloadSize);
        if (!TcpRecvAll(g_remoteSock, respPayload.data(), rh.payloadSize)) {
            CloseRemoteSocketLocked();
            errOut = "TCP recv payload failed";
            return false;
        }
    }

    if (!rh.ok) {
        errOut.assign(reinterpret_cast<const char*>(respPayload.data()), respPayload.size());
        if (errOut.empty())
            errOut = "remote error";
        return false;
    }
    return true;
}

// Unified RPC sender (automatically routes local Named Pipe or remote TCP).
bool SendRpcUnified(DWORD pid, const std::string& rHost, std::uint16_t rPort, bool remoteMode,
                    std::uint32_t op, const void* payload, std::uint32_t size,
                    IpcResponse& resp, std::vector<std::uint8_t>& extraOut, std::string& errOut) {
    extraOut.clear();
    if (size > kIpcMaxPayload) {
        errOut = "payload too large";
        return false;
    }

    std::vector<std::uint8_t> req(sizeof(IpcHeader) + size);
    IpcHeader hdr{kIpcMagic, op, size};
    std::memcpy(req.data(), &hdr, sizeof(hdr));
    if (size > 0 && payload)
        std::memcpy(req.data() + sizeof(hdr), payload, size);

    std::vector<std::uint8_t> rawResp;
    {
        std::lock_guard<std::mutex> lock(g_connMu);
        if (!remoteMode) {
            if (!EnsurePipeHandle(pid, g_pipe, g_connectedPid, errOut))
                return false;
            if (!RawPipeExchange(g_pipe, g_connectedPid, req.data(), static_cast<DWORD>(req.size()), rawResp, errOut))
                return false;
            if (op == IPC_PING || op == IPC_LUA_PING)
                ClosePipeHandle(g_pipe, g_connectedPid);
        } else {
            bool ok = false;
            for (int attempt = 0; attempt < 2; ++attempt) {
                if (!EnsureRemoteSocketLocked(rHost, rPort, errOut))
                    return false;
                if (SendNetFrameLocked(NET_IPC_FORWARD, pid, req.data(), static_cast<std::uint32_t>(req.size()),
                                       rawResp, errOut)) {
                    ok = true;
                    break;
                }
                // Retry once only if TCP transport closed (e.g. stale socket), not on remote app error.
                if (g_remoteSock != INVALID_SOCKET)
                    break;
            }
            if (!ok)
                return false;
        }
    }

    if (rawResp.size() < sizeof(IpcResponse)) {
        errOut = "short IPC response";
        return false;
    }
    std::memcpy(&resp, rawResp.data(), sizeof(resp));
    if (resp.magic != kIpcMagic) {
        errOut = "bad IPC magic";
        return false;
    }
    resp.info[sizeof(resp.info) - 1] = 0;
    if (rawResp.size() > sizeof(IpcResponse))
        extraOut.assign(rawResp.data() + sizeof(IpcResponse), rawResp.data() + rawResp.size());
    return true;
}

// --- Incoming TCP Relay Server (when "Слушать порт" is checked) ---

void SendNetError(SOCKET clientSock, std::uint32_t netOp, const std::string& msg) {
    NetRespHeader rh{kNetMagic, netOp, 0, static_cast<std::uint32_t>(msg.size())};
    TcpSendAll(clientSock, &rh, sizeof(rh));
    if (!msg.empty())
        TcpSendAll(clientSock, msg.data(), msg.size());
}

void HandleRemoteClientSession(SOCKET clientSock) {
    {
        std::lock_guard<std::mutex> lock(g_clientSocksMu);
        g_clientSocks.push_back(clientSock);
    }
    ConfigureClientSocket(clientSock, true);
    for (;;) {
        NetFrameHeader fh{};
        if (!TcpRecvAll(clientSock, &fh, sizeof(fh)))
            break;
        if (fh.magic != kNetMagic || fh.payloadSize > kNetMaxFrame)
            break;

        std::vector<std::uint8_t> payload(fh.payloadSize);
        if (fh.payloadSize > 0 && !TcpRecvAll(clientSock, payload.data(), fh.payloadSize))
            break;

        if (fh.netOp == NET_LIST_PROCS) {
            auto procs = EnumerateLocalProcesses();
            std::vector<std::uint8_t> out;
            out.reserve(procs.size() * 32 + 4);
            const std::uint32_t cnt = static_cast<std::uint32_t>(procs.size());
            out.insert(out.end(), reinterpret_cast<const std::uint8_t*>(&cnt),
                       reinterpret_cast<const std::uint8_t*>(&cnt) + sizeof(cnt));
            for (const auto& p : procs) {
                std::string u8 = WideToUtf8(p.name);
                if (u8.size() > 512)
                    u8.resize(512);
                NetProcItemHdr ih{p.pid, static_cast<std::uint16_t>(u8.size())};
                out.insert(out.end(), reinterpret_cast<const std::uint8_t*>(&ih),
                           reinterpret_cast<const std::uint8_t*>(&ih) + sizeof(ih));
                out.insert(out.end(), reinterpret_cast<const std::uint8_t*>(u8.data()),
                           reinterpret_cast<const std::uint8_t*>(u8.data()) + u8.size());
            }
            if (out.size() > kNetMaxFrame) {
                SendNetError(clientSock, fh.netOp, "process list too large");
                continue;
            }
            NetRespHeader rh{kNetMagic, fh.netOp, 1, static_cast<std::uint32_t>(out.size())};
            if (!TcpSendAll(clientSock, &rh, sizeof(rh)) || !TcpSendAll(clientSock, out.data(), out.size()))
                break;
        } else if (fh.netOp == NET_IPC_FORWARD) {
            if (fh.payloadSize < sizeof(IpcHeader) || fh.payloadSize > kIpcMaxMessage) {
                SendNetError(clientSock, fh.netOp, "invalid IPC frame");
                continue;
            }
            IpcHeader ih{};
            std::memcpy(&ih, payload.data(), sizeof(ih));
            std::vector<std::uint8_t> ipcResp;
            std::string err;
            bool ok = false;
            {
                std::lock_guard<std::mutex> lock(g_relayPipeMu);
                if (EnsurePipeHandle(fh.targetPid, g_relayPipe, g_relayPid, err)) {
                    ok = RawPipeExchange(g_relayPipe, g_relayPid, payload.data(),
                                         static_cast<DWORD>(payload.size()), ipcResp, err);
                    if (ih.op == IPC_PING || ih.op == IPC_LUA_PING)
                        ClosePipeHandle(g_relayPipe, g_relayPid);
                }
            }
            if (!ok) {
                SendNetError(clientSock, fh.netOp, err);
                continue;
            }
            NetRespHeader rh{kNetMagic, fh.netOp, 1, static_cast<std::uint32_t>(ipcResp.size())};
            if (!TcpSendAll(clientSock, &rh, sizeof(rh)) ||
                (!ipcResp.empty() && !TcpSendAll(clientSock, ipcResp.data(), ipcResp.size())))
                break;
        } else {
            SendNetError(clientSock, fh.netOp, "unknown netOp");
        }
    }
    {
        std::lock_guard<std::mutex> lock(g_clientSocksMu);
        g_clientSocks.erase(std::remove(g_clientSocks.begin(), g_clientSocks.end(), clientSock),
                            g_clientSocks.end());
    }
    closesocket(clientSock);
}

void PostSrvStatus(const std::wstring& msg) {
    if (!g_hwnd)
        return;
    auto* s = new std::wstring(msg);
    PostMessageW(g_hwnd, WM_APP_SRV_STATUS, 0, reinterpret_cast<LPARAM>(s));
}

void StopListener() {
    g_listenStop.store(true, std::memory_order_release);
    if (g_listenSock != INVALID_SOCKET) {
        closesocket(g_listenSock);
        g_listenSock = INVALID_SOCKET;
    }
    {
        std::lock_guard<std::mutex> lock(g_clientSocksMu);
        for (SOCKET cs : g_clientSocks)
            closesocket(cs);
        g_clientSocks.clear();
    }
    if (g_listenThread.joinable())
        g_listenThread.join();
    {
        std::lock_guard<std::mutex> lock(g_relayPipeMu);
        ClosePipeHandle(g_relayPipe, g_relayPid);
    }
    PostSrvStatus(L"Сервер: выкл");
}

void StartListener(std::uint16_t port) {
    StopListener();
    g_listenStop.store(false, std::memory_order_release);

    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (ls == INVALID_SOCKET) {
        PostSrvStatus(L"Сервер: ошибка socket()");
        return;
    }
    BOOL reuse = TRUE;
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&reuse), sizeof(reuse));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(port);

    if (bind(ls, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0 || listen(ls, 4) != 0) {
        int err = WSAGetLastError();
        closesocket(ls);
        wchar_t buf[96]{};
        _snwprintf_s(buf, _TRUNCATE, L"Сервер: ошибка порта %u (wsa=%d)", port, err);
        PostSrvStatus(buf);
        SendMessageW(g_chkListen, BM_SETCHECK, BST_UNCHECKED, 0);
        return;
    }

    g_listenSock = ls;
    {
        wchar_t buf[64]{};
        _snwprintf_s(buf, _TRUNCATE, L"Сервер: слушает :%u", port);
        PostSrvStatus(buf);
    }

    g_listenThread = std::thread([ls]() {
        while (!g_listenStop.load(std::memory_order_acquire)) {
            SOCKET cs = accept(ls, nullptr, nullptr);
            if (cs == INVALID_SOCKET)
                break;
            std::thread(HandleRemoteClientSession, cs).detach();
        }
    });
}

// --- Process Combo & Filtering ---

DWORD GetSelectedPid() {
    int sel = static_cast<int>(SendMessageW(g_combo, CB_GETCURSEL, 0, 0));
    if (sel == CB_ERR)
        return 0;
    return static_cast<DWORD>(SendMessageW(g_combo, CB_GETITEMDATA, static_cast<WPARAM>(sel), 0));
}

bool ContainsICase(const std::wstring& hay, const std::wstring& needle) {
    if (needle.empty())
        return true;
    auto toLow = [](wchar_t c) -> wchar_t {
        return static_cast<wchar_t>(reinterpret_cast<std::uintptr_t>(
            CharLowerW(reinterpret_cast<LPWSTR>(static_cast<std::uintptr_t>(c)))));
    };
    if (needle.size() > hay.size())
        return false;
    for (std::size_t i = 0; i <= hay.size() - needle.size(); ++i) {
        bool match = true;
        for (std::size_t j = 0; j < needle.size(); ++j) {
            if (toLow(hay[i + j]) != toLow(needle[j])) {
                match = false;
                break;
            }
        }
        if (match)
            return true;
    }
    return false;
}

void ApplyProcessFilter(DWORD preferPid) {
    wchar_t filterBuf[128]{};
    if (g_editFilter)
        GetWindowTextW(g_editFilter, filterBuf, static_cast<int>(sizeof(filterBuf) / sizeof(filterBuf[0])));
    std::wstring filter(filterBuf);

    SendMessageW(g_combo, WM_SETREDRAW, FALSE, 0);
    SendMessageW(g_combo, CB_RESETCONTENT, 0, 0);

    int restoreIdx = -1;
    int count = 0;
    for (const auto& p : g_allProcs) {
        if (!filter.empty()) {
            wchar_t pidStr[32]{};
            _snwprintf_s(pidStr, _TRUNCATE, L"%lu", p.pid);
            if (!ContainsICase(p.name, filter) && !ContainsICase(pidStr, filter))
                continue;
        }
        wchar_t item[320]{};
        _snwprintf_s(item, _TRUNCATE, L"%ls  [PID: %lu]", p.name.c_str(), p.pid);
        int idx = static_cast<int>(SendMessageW(g_combo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(item)));
        if (idx >= 0) {
            SendMessageW(g_combo, CB_SETITEMDATA, static_cast<WPARAM>(idx), static_cast<LPARAM>(p.pid));
            if (p.pid == preferPid)
                restoreIdx = idx;
            ++count;
        }
    }

    if (restoreIdx >= 0)
        SendMessageW(g_combo, CB_SETCURSEL, static_cast<WPARAM>(restoreIdx), 0);
    else if (count > 0)
        SendMessageW(g_combo, CB_SETCURSEL, 0, 0);

    SendMessageW(g_combo, WM_SETREDRAW, TRUE, 0);
    InvalidateRect(g_combo, nullptr, TRUE);
}

void GetCurrentTargetEndpoint(bool& outRemote, std::string& outHost, std::uint16_t& outPort) {
    outRemote = g_remoteMode;
    outHost = WideToUtf8(GetControlText(g_editIp));
    outPort = ParsePortControl(g_editRPort, kDefaultRemotePort);
}

void RefreshProcesses() {
    if (!g_remoteMode) {
        const DWORD prevPid = GetSelectedPid();
        g_allProcs = EnumerateLocalProcesses();
        ApplyProcessFilter(prevPid);
        return;
    }

    std::string host = WideToUtf8(GetControlText(g_editIp));
    std::uint16_t port = ParsePortControl(g_editRPort, kDefaultRemotePort);
    SetWindowTextW(g_lblStatus, L"Статус: запрос списка процессов с удаленного ПК...");

    std::thread([host, port]() {
        auto* msg = new RemoteProcsMsg();
        std::vector<std::uint8_t> raw;
        {
            std::lock_guard<std::mutex> lock(g_connMu);
            if (EnsureRemoteSocketLocked(host, port, msg->errMsg)) {
                msg->ok = SendNetFrameLocked(NET_LIST_PROCS, 0, nullptr, 0, raw, msg->errMsg);
            }
        }
        if (msg->ok) {
            if (raw.size() < 4) {
                msg->ok = false;
                msg->errMsg = "bad process list";
            } else {
                std::uint32_t cnt = 0;
                std::memcpy(&cnt, raw.data(), 4);
                std::size_t off = 4;
                for (std::uint32_t i = 0; i < cnt && off + sizeof(NetProcItemHdr) <= raw.size(); ++i) {
                    NetProcItemHdr ih{};
                    std::memcpy(&ih, raw.data() + off, sizeof(ih));
                    off += sizeof(ih);
                    if (off + ih.nameBytes > raw.size())
                        break;
                    std::string u8(reinterpret_cast<const char*>(raw.data() + off), ih.nameBytes);
                    off += ih.nameBytes;
                    msg->procs.push_back({ih.pid, Utf8ToWide(u8)});
                }
            }
        }
        if (g_hwnd)
            PostMessageW(g_hwnd, WM_APP_REMOTE_PROCS, 0, reinterpret_cast<LPARAM>(msg));
        else
            delete msg;
    }).detach();
}

void UpdateModeUi() {
    EnableWindow(g_editIp, g_remoteMode ? TRUE : FALSE);
    EnableWindow(g_editRPort, g_remoteMode ? TRUE : FALSE);
    const bool listening = (SendMessageW(g_chkListen, BM_GETCHECK, 0, 0) == BST_CHECKED);
    EnableWindow(g_editLPort, listening ? FALSE : TRUE);
}

void UpdateButtonStates() {
    const bool running = g_isRunning.load(std::memory_order_acquire);
    EnableWindow(g_btnExec, running ? FALSE : TRUE);
    EnableWindow(g_btnAbort, running ? TRUE : FALSE);
}

void StartPingAsync(DWORD pid) {
    if (pid == 0)
        return;
    bool remote = false;
    std::string host;
    std::uint16_t port = kDefaultRemotePort;
    GetCurrentTargetEndpoint(remote, host, port);

    SetWindowTextW(g_lblStatus, L"Статус: проверка соединения...");
    std::thread([pid, remote, host, port]() {
        auto* res = new PingResult();
        res->pid = pid;
        IpcResponse r1{};
        std::vector<std::uint8_t> extra;
        if (SendRpcUnified(pid, host, port, remote, IPC_PING, nullptr, 0, r1, extra, res->errMsg)) {
            res->pipeOk = true;
            res->proxyOk = (r1.status == ST_OK);
        }
        if (res->proxyOk) {
            IpcResponse r2{};
            if (SendRpcUnified(pid, host, port, remote, IPC_LUA_PING, nullptr, 0, r2, extra, res->errMsg)) {
                res->luaOk = (r2.status == ST_OK);
                res->luaState = r2.luaState;
                res->luaInfo = r2.info;
            }
        }
        if (g_hwnd)
            PostMessageW(g_hwnd, WM_APP_PING_DONE, 0, reinterpret_cast<LPARAM>(res));
        else
            delete res;
    }).detach();
}

void StopPollerThread() {
    g_stopPoller.store(true, std::memory_order_release);
    if (g_pollThread.joinable())
        g_pollThread.join();
}

void StartExecAsync() {
    if (g_isRunning.load(std::memory_order_acquire))
        return;
    const DWORD pid = GetSelectedPid();
    if (pid == 0) {
        AppendOutputUi(L"[Ошибка] Выберите процесс из списка.\n");
        return;
    }

    int len = GetWindowTextLengthW(g_editCode);
    std::wstring wcode(static_cast<std::size_t>(len), L'\0');
    if (len > 0)
        GetWindowTextW(g_editCode, &wcode[0], len + 1);
    std::string utf8Code = WideToUtf8(wcode);
    if (utf8Code.size() > kIpcMaxPayload - sizeof(IpcLuaExecReq)) {
        AppendOutputUi(L"[Ошибка] Скрипт слишком большой (лимит 250 КБ).\n");
        return;
    }

    bool remote = false;
    std::string host;
    std::uint16_t port = kDefaultRemotePort;
    GetCurrentTargetEndpoint(remote, host, port);

    StopPollerThread();
    g_stopPoller.store(false, std::memory_order_release);
    g_isRunning.store(true, std::memory_order_release);
    UpdateButtonStates();

    g_pollThread = std::thread([pid, remote, host, port, utf8Code]() {
        std::uint32_t execId = 0;
        {
            std::vector<std::uint8_t> payload(sizeof(IpcLuaExecReq) + utf8Code.size());
            IpcLuaExecReq req{static_cast<std::uint32_t>(utf8Code.size())};
            std::memcpy(payload.data(), &req, sizeof(req));
            if (!utf8Code.empty())
                std::memcpy(payload.data() + sizeof(req), utf8Code.data(), utf8Code.size());

            IpcResponse resp{};
            std::vector<std::uint8_t> extra;
            std::string err;
            if (!SendRpcUnified(pid, host, port, remote, IPC_LUA_EXEC,
                                payload.data(), static_cast<std::uint32_t>(payload.size()),
                                resp, extra, err)) {
                auto* msg = new PollChunkMsg();
                msg->text = L"[Ошибка связи] " + Utf8ToWide(err) + L"\n";
                msg->hasError = true;
                msg->finished = true;
                PostMessageW(g_hwnd, WM_APP_POLL_CHUNK, 0, reinterpret_cast<LPARAM>(msg));
                return;
            }
            if (resp.status != ST_OK) {
                auto* msg = new PollChunkMsg();
                msg->text = L"[Ошибка запуска] " + Utf8ToWide(resp.info) + L"\n";
                msg->hasError = true;
                msg->finished = true;
                PostMessageW(g_hwnd, WM_APP_POLL_CHUNK, 0, reinterpret_cast<LPARAM>(msg));
                return;
            }
            execId = resp.execId;
        }

        while (!g_stopPoller.load(std::memory_order_acquire)) {
            IpcLuaPollReq preq{execId};
            IpcResponse presp{};
            std::vector<std::uint8_t> extra;
            std::string err;
            bool ok = SendRpcUnified(pid, host, port, remote, IPC_LUA_POLL,
                                     &preq, sizeof(preq), presp, extra, err);
            if (!ok || presp.status != ST_OK || extra.size() < sizeof(IpcLuaPollResp)) {
                auto* msg = new PollChunkMsg();
                msg->text = L"[Ошибка опроса] " + Utf8ToWide(ok ? presp.info : err) + L"\n";
                msg->hasError = true;
                msg->finished = true;
                PostMessageW(g_hwnd, WM_APP_POLL_CHUNK, 0, reinterpret_cast<LPARAM>(msg));
                return;
            }

            IpcLuaPollResp hdr{};
            std::memcpy(&hdr, extra.data(), sizeof(hdr));
            std::string chunk;
            if (hdr.textBytes > 0 && extra.size() >= sizeof(IpcLuaPollResp) + hdr.textBytes) {
                chunk.assign(reinterpret_cast<const char*>(extra.data() + sizeof(IpcLuaPollResp)), hdr.textBytes);
            }

            const bool finished = (hdr.flags & PF_FINISHED) != 0 && (hdr.flags & PF_MORE_OUTPUT) == 0;
            if (!chunk.empty() || finished) {
                auto* msg = new PollChunkMsg();
                msg->text = Utf8ToWide(chunk);
                msg->hasError = (hdr.flags & PF_HAS_ERROR) != 0;
                msg->aborted = (hdr.flags & PF_ABORTED) != 0;
                msg->finished = finished;
                PostMessageW(g_hwnd, WM_APP_POLL_CHUNK, 0, reinterpret_cast<LPARAM>(msg));
            }

            if (finished)
                return;

            if ((hdr.flags & PF_MORE_OUTPUT) == 0)
                Sleep(40);
        }
    });
}

void AbortExecAsync() {
    if (!g_isRunning.load(std::memory_order_acquire))
        return;
    const DWORD pid = GetSelectedPid();
    bool remote = false;
    std::string host;
    std::uint16_t port = kDefaultRemotePort;
    GetCurrentTargetEndpoint(remote, host, port);

    std::thread([pid, remote, host, port]() {
        IpcResponse resp{};
        std::vector<std::uint8_t> extra;
        std::string err;
        SendRpcUnified(pid, host, port, remote, IPC_LUA_ABORT, nullptr, 0, resp, extra, err);
        if (g_hwnd)
            PostMessageW(g_hwnd, WM_APP_ABORT_SENT, 0, 0);
    }).detach();
}

LRESULT CALLBACK EditSubclassProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp, WNDPROC origProc, bool allowCtrlEnter) {
    if (msg == WM_KEYDOWN) {
        const bool ctrl = (GetKeyState(VK_CONTROL) & 0x8000) != 0;
        if (ctrl && (wp == 'A' || wp == 'a')) {
            SendMessageW(hwnd, EM_SETSEL, 0, -1);
            return 0;
        }
        if (allowCtrlEnter && ctrl && wp == VK_RETURN) {
            StartExecAsync();
            return 0;
        }
    }
    return CallWindowProcW(origProc, hwnd, msg, wp, lp);
}

LRESULT CALLBACK CodeEditProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    return EditSubclassProc(hwnd, msg, wp, lp, g_origCodeProc, true);
}

LRESULT CALLBACK OutEditProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    return EditSubclassProc(hwnd, msg, wp, lp, g_origOutProc, false);
}

LRESULT CALLBACK FilterEditProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == WM_KEYDOWN) {
        const bool ctrl = (GetKeyState(VK_CONTROL) & 0x8000) != 0;
        if (ctrl && (wp == 'A' || wp == 'a')) {
            SendMessageW(hwnd, EM_SETSEL, 0, -1);
            return 0;
        }
        if (wp == VK_RETURN) {
            StartPingAsync(GetSelectedPid());
            return 0;
        }
    }
    return CallWindowProcW(g_origFilterProc, hwnd, msg, wp, lp);
}

void LayoutControls(int w, int h) {
    const int m = 10;
    const int row1H = 24;
    const int topRowH = 26;
    const int statusH = 20;
    const int btnRowH = 30;
    const int lblH = 18;

    int y = m;
    int x = m;
    MoveWindow(g_radioLocal, x, y, 96, row1H, TRUE);
    x += 100;
    MoveWindow(g_radioRemote, x, y, 98, row1H, TRUE);
    x += 104;
    MoveWindow(g_lblIp, x, y + 3, 22, 18, TRUE);
    x += 24;
    MoveWindow(g_editIp, x, y, 125, row1H, TRUE);
    x += 131;
    MoveWindow(g_lblRPort, x, y + 3, 40, 18, TRUE);
    x += 42;
    MoveWindow(g_editRPort, x, y, 56, row1H, TRUE);
    x += 68;

    MoveWindow(g_chkListen, x, y, 195, row1H, TRUE);
    x += 199;
    MoveWindow(g_editLPort, x, y, 56, row1H, TRUE);
    y += row1H + 8;

    const int filterW = std::max(160, std::min(250, (w - m * 5) / 3));
    const int btnPingW = 135;
    const int btnRefW = 90;
    const int comboW = std::max(180, w - m * 5 - filterW - btnRefW - btnPingW);

    MoveWindow(g_editFilter, m, y, filterW, topRowH, TRUE);
    MoveWindow(g_combo, m * 2 + filterW, y, comboW, 300, TRUE);
    MoveWindow(g_btnRefresh, m * 3 + filterW + comboW, y, btnRefW, topRowH, TRUE);
    MoveWindow(g_btnPing, m * 4 + filterW + comboW + btnRefW, y, btnPingW, topRowH, TRUE);
    y += topRowH + 6;

    const int srvW = 230;
    const int stW = std::max(200, w - m * 3 - srvW);
    MoveWindow(g_lblStatus, m, y, stW, statusH, TRUE);
    MoveWindow(g_lblSrvStatus, m * 2 + stW, y, srvW, statusH, TRUE);
    y += statusH + 6;

    const int availH = std::max(150, h - y - m - btnRowH - 10 - (lblH * 2 + 8));
    const int codeH = (availH * 55) / 100;
    const int outH = availH - codeH;

    MoveWindow(g_lblCode, m, y, w - m * 2, lblH, TRUE);
    y += lblH + 2;
    MoveWindow(g_editCode, m, y, w - m * 2, codeH, TRUE);
    y += codeH + 8;

    MoveWindow(g_lblOutput, m, y, w - m * 2, lblH, TRUE);
    y += lblH + 2;
    MoveWindow(g_editOutput, m, y, w - m * 2, outH, TRUE);
    y += outH + 8;

    MoveWindow(g_btnExec, m, y, 130, btnRowH, TRUE);
    MoveWindow(g_btnAbort, m + 140, y, 130, btnRowH, TRUE);
    MoveWindow(g_btnClear, w - m - 130, y, 130, btnRowH, TRUE);
}

LRESULT CALLBACK MainWndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE: {
        g_uiFont = CreateFontW(-14, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                               OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                               DEFAULT_PITCH | FF_SWISS, L"Segoe UI");
        g_monoFont = CreateFontW(-14, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                 OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                                 FIXED_PITCH | FF_MODERN, L"Consolas");

        g_radioLocal = CreateWindowExW(0, L"BUTTON", L"Локальный",
                                       WS_CHILD | WS_VISIBLE | BS_AUTORADIOBUTTON | WS_GROUP,
                                       0, 0, 96, 24, hwnd, reinterpret_cast<HMENU>(IDC_RADIO_LOCAL), nullptr, nullptr);
        g_radioRemote = CreateWindowExW(0, L"BUTTON", L"Удаленный",
                                        WS_CHILD | WS_VISIBLE | BS_AUTORADIOBUTTON,
                                        0, 0, 98, 24, hwnd, reinterpret_cast<HMENU>(IDC_RADIO_REMOTE), nullptr, nullptr);
        SendMessageW(g_radioLocal, BM_SETCHECK, BST_CHECKED, 0);

        g_lblIp = CreateWindowExW(0, L"STATIC", L"IP:", WS_CHILD | WS_VISIBLE,
                                  0, 0, 22, 18, hwnd, nullptr, nullptr, nullptr);
        g_editIp = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"127.0.0.1",
                                   WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL,
                                   0, 0, 125, 24, hwnd, reinterpret_cast<HMENU>(IDC_EDIT_IP), nullptr, nullptr);
        g_lblRPort = CreateWindowExW(0, L"STATIC", L"Порт:", WS_CHILD | WS_VISIBLE,
                                     0, 0, 40, 18, hwnd, nullptr, nullptr, nullptr);
        g_editRPort = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"1729",
                                      WS_CHILD | WS_VISIBLE | ES_NUMBER,
                                      0, 0, 56, 24, hwnd, reinterpret_cast<HMENU>(IDC_EDIT_RPORT), nullptr, nullptr);

        g_chkListen = CreateWindowExW(0, L"BUTTON", L"Слушать удаленно (порт):",
                                      WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
                                      0, 0, 195, 24, hwnd, reinterpret_cast<HMENU>(IDC_CHK_LISTEN), nullptr, nullptr);
        g_editLPort = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"1729",
                                      WS_CHILD | WS_VISIBLE | ES_NUMBER,
                                      0, 0, 56, 24, hwnd, reinterpret_cast<HMENU>(IDC_EDIT_LPORT), nullptr, nullptr);

        g_editFilter = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                                       WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL,
                                       0, 0, 200, 26, hwnd, reinterpret_cast<HMENU>(IDC_EDIT_FILTER), nullptr, nullptr);
        g_combo = CreateWindowExW(0, L"COMBOBOX", L"",
                                  WS_CHILD | WS_VISIBLE | WS_VSCROLL | CBS_DROPDOWNLIST,
                                  0, 0, 100, 300, hwnd, reinterpret_cast<HMENU>(IDC_PROC_COMBO), nullptr, nullptr);
        g_btnRefresh = CreateWindowExW(0, L"BUTTON", L"Обновить", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                                       0, 0, 90, 26, hwnd, reinterpret_cast<HMENU>(IDC_BTN_REFRESH), nullptr, nullptr);
        g_btnPing = CreateWindowExW(0, L"BUTTON", L"Пинг процесса", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                                    0, 0, 135, 26, hwnd, reinterpret_cast<HMENU>(IDC_BTN_PING), nullptr, nullptr);

        g_lblStatus = CreateWindowExW(0, L"STATIC", L"Статус: выберите процесс для проверки version.dll и Lua",
                                      WS_CHILD | WS_VISIBLE | SS_LEFT,
                                      0, 0, 100, 20, hwnd, reinterpret_cast<HMENU>(IDC_LBL_STATUS), nullptr, nullptr);
        g_lblSrvStatus = CreateWindowExW(0, L"STATIC", L"Сервер: выкл",
                                         WS_CHILD | WS_VISIBLE | SS_RIGHT,
                                         0, 0, 200, 20, hwnd, reinterpret_cast<HMENU>(IDC_LBL_SRV_STATUS), nullptr, nullptr);

        g_lblCode = CreateWindowExW(0, L"STATIC", L"Код Lua (Ctrl+Enter — выполнить):",
                                    WS_CHILD | WS_VISIBLE | SS_LEFT,
                                    0, 0, 100, 18, hwnd, reinterpret_cast<HMENU>(IDC_LBL_CODE), nullptr, nullptr);
        g_editCode = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                                     WS_CHILD | WS_VISIBLE | WS_VSCROLL | WS_HSCROLL |
                                     ES_MULTILINE | ES_AUTOVSCROLL | ES_AUTOHSCROLL | ES_WANTRETURN,
                                     0, 0, 100, 100, hwnd, reinterpret_cast<HMENU>(IDC_EDIT_CODE), nullptr, nullptr);

        g_lblOutput = CreateWindowExW(0, L"STATIC", L"Вывод:",
                                      WS_CHILD | WS_VISIBLE | SS_LEFT,
                                      0, 0, 100, 18, hwnd, reinterpret_cast<HMENU>(IDC_LBL_OUTPUT), nullptr, nullptr);
        g_editOutput = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                                       WS_CHILD | WS_VISIBLE | WS_VSCROLL | WS_HSCROLL |
                                       ES_MULTILINE | ES_AUTOVSCROLL | ES_AUTOHSCROLL | ES_READONLY,
                                       0, 0, 100, 100, hwnd, reinterpret_cast<HMENU>(IDC_EDIT_OUTPUT), nullptr, nullptr);

        g_btnExec = CreateWindowExW(0, L"BUTTON", L"Выполнить", WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON,
                                    0, 0, 130, 30, hwnd, reinterpret_cast<HMENU>(IDC_BTN_EXEC), nullptr, nullptr);
        g_btnAbort = CreateWindowExW(0, L"BUTTON", L"Прервать", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                                     0, 0, 130, 30, hwnd, reinterpret_cast<HMENU>(IDC_BTN_ABORT), nullptr, nullptr);
        g_btnClear = CreateWindowExW(0, L"BUTTON", L"Очистить вывод", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                                     0, 0, 130, 30, hwnd, reinterpret_cast<HMENU>(IDC_BTN_CLEAR), nullptr, nullptr);

        HWND uiCtrls[] = {
            g_radioLocal, g_radioRemote, g_lblIp, g_editIp, g_lblRPort, g_editRPort,
            g_chkListen, g_editLPort, g_editFilter, g_combo, g_btnRefresh, g_btnPing,
            g_lblStatus, g_lblSrvStatus, g_lblCode, g_lblOutput, g_btnExec, g_btnAbort, g_btnClear
        };
        for (HWND c : uiCtrls)
            SendMessageW(c, WM_SETFONT, reinterpret_cast<WPARAM>(g_uiFont), TRUE);

        SendMessageW(g_editFilter, EM_SETCUEBANNER, TRUE,
                     reinterpret_cast<LPARAM>(L"Поиск процесса (имя или PID)..."));
        SendMessageW(g_editCode, WM_SETFONT, reinterpret_cast<WPARAM>(g_monoFont), TRUE);
        SendMessageW(g_editOutput, WM_SETFONT, reinterpret_cast<WPARAM>(g_monoFont), TRUE);
        SendMessageW(g_editCode, EM_SETLIMITTEXT, 250000, 0);
        SendMessageW(g_editOutput, EM_SETLIMITTEXT, 1000000, 0);

        g_origFilterProc = reinterpret_cast<WNDPROC>(
            SetWindowLongPtrW(g_editFilter, GWLP_WNDPROC, reinterpret_cast<LONG_PTR>(FilterEditProc)));
        g_origCodeProc = reinterpret_cast<WNDPROC>(
            SetWindowLongPtrW(g_editCode, GWLP_WNDPROC, reinterpret_cast<LONG_PTR>(CodeEditProc)));
        g_origOutProc = reinterpret_cast<WNDPROC>(
            SetWindowLongPtrW(g_editOutput, GWLP_WNDPROC, reinterpret_cast<LONG_PTR>(OutEditProc)));

        UpdateModeUi();
        RefreshProcesses();
        UpdateButtonStates();
        return 0;
    }
    case WM_SIZE:
        LayoutControls(LOWORD(lp), HIWORD(lp));
        return 0;
    case WM_GETMINMAXINFO: {
        auto* mmi = reinterpret_cast<MINMAXINFO*>(lp);
        mmi->ptMinTrackSize.x = 760;
        mmi->ptMinTrackSize.y = 540;
        return 0;
    }
    case WM_COMMAND: {
        const int id = LOWORD(wp);
        const int code = HIWORD(wp);
        if (id == IDC_RADIO_LOCAL || id == IDC_RADIO_REMOTE) {
            const bool newRemote = (id == IDC_RADIO_REMOTE);
            if (newRemote != g_remoteMode) {
                g_remoteMode = newRemote;
                {
                    std::lock_guard<std::mutex> lock(g_connMu);
                    ClosePipeHandle(g_pipe, g_connectedPid);
                    CloseRemoteSocketLocked();
                }
                UpdateModeUi();
                g_allProcs.clear();
                ApplyProcessFilter(0);
                RefreshProcesses();
            }
        } else if (id == IDC_CHK_LISTEN) {
            const bool wantListen = (SendMessageW(g_chkListen, BM_GETCHECK, 0, 0) == BST_CHECKED);
            if (wantListen)
                StartListener(ParsePortControl(g_editLPort, kDefaultRemotePort));
            else
                StopListener();
            UpdateModeUi();
        } else if ((id == IDC_EDIT_IP || id == IDC_EDIT_RPORT) && code == EN_CHANGE) {
            std::lock_guard<std::mutex> lock(g_connMu);
            CloseRemoteSocketLocked();
        } else if (id == IDC_EDIT_FILTER && code == EN_CHANGE) {
            ApplyProcessFilter(GetSelectedPid());
        } else if (id == IDC_BTN_REFRESH) {
            RefreshProcesses();
        } else if (id == IDC_BTN_PING || (id == IDC_PROC_COMBO && code == CBN_SELCHANGE)) {
            StartPingAsync(GetSelectedPid());
        } else if (id == IDC_BTN_EXEC) {
            StartExecAsync();
        } else if (id == IDC_BTN_ABORT) {
            AbortExecAsync();
        } else if (id == IDC_BTN_CLEAR) {
            SetWindowTextW(g_editOutput, L"");
        }
        return 0;
    }
    case WM_APP_REMOTE_PROCS: {
        auto* msgPtr = reinterpret_cast<RemoteProcsMsg*>(lp);
        if (msgPtr->ok) {
            const DWORD prevPid = GetSelectedPid();
            g_allProcs = std::move(msgPtr->procs);
            ApplyProcessFilter(prevPid);
            wchar_t st[128]{};
            _snwprintf_s(st, _TRUNCATE, L"Удаленный режим: загружено %zu процессов", g_allProcs.size());
            SetWindowTextW(g_lblStatus, st);
        } else {
            SetWindowTextW(g_lblStatus, (L"Удаленный режим: ошибка (" + Utf8ToWide(msgPtr->errMsg) + L")").c_str());
        }
        delete msgPtr;
        return 0;
    }
    case WM_APP_SRV_STATUS: {
        auto* s = reinterpret_cast<std::wstring*>(lp);
        SetWindowTextW(g_lblSrvStatus, s->c_str());
        delete s;
        return 0;
    }
    case WM_APP_PING_DONE: {
        auto* res = reinterpret_cast<PingResult*>(lp);
        wchar_t statusBuf[256]{};
        const wchar_t* modeTag = g_remoteMode ? L"[RMT] " : L"";
        if (!res->pipeOk || !res->proxyOk) {
            _snwprintf_s(statusBuf, _TRUNCATE,
                         L"%lsPID %lu | version.dll: НЕ НАЙДЕНА (%ls)",
                         modeTag, res->pid, Utf8ToWide(res->errMsg).c_str());
        } else if (!res->luaOk) {
            _snwprintf_s(statusBuf, _TRUNCATE,
                         L"%lsPID %lu | version.dll: OK | Lua: ОШИБКА (%ls)",
                         modeTag, res->pid, Utf8ToWide(res->luaInfo).c_str());
        } else {
            const wchar_t* stateStr = (res->luaState == LUA_RT_RUNNING) ? L"выполняется" : L"готов";
            _snwprintf_s(statusBuf, _TRUNCATE,
                         L"%lsPID %lu | version.dll: OK | Lua: OK (%ls, %ls)",
                         modeTag, res->pid, Utf8ToWide(res->luaInfo).c_str(), stateStr);
        }
        SetWindowTextW(g_lblStatus, statusBuf);
        delete res;
        return 0;
    }
    case WM_APP_POLL_CHUNK: {
        auto* msgPtr = reinterpret_cast<PollChunkMsg*>(lp);
        if (!msgPtr->text.empty())
            AppendOutputUi(msgPtr->text);
        if (msgPtr->finished) {
            g_isRunning.store(false, std::memory_order_release);
            UpdateButtonStates();
            if (msgPtr->aborted)
                SetWindowTextW(g_lblStatus, L"Статус: выполнение прервано пользователем");
            else if (msgPtr->hasError)
                SetWindowTextW(g_lblStatus, L"Статус: завершено с ошибкой");
            else
                SetWindowTextW(g_lblStatus, L"Статус: выполнено успешно");
        }
        delete msgPtr;
        return 0;
    }
    case WM_APP_ABORT_SENT:
        SetWindowTextW(g_lblStatus, L"Статус: отправлен запрос на прерывание...");
        return 0;
    case WM_DESTROY:
        StopPollerThread();
        StopListener();
        {
            std::lock_guard<std::mutex> lock(g_connMu);
            ClosePipeHandle(g_pipe, g_connectedPid);
            CloseRemoteSocketLocked();
        }
        if (g_uiFont)
            DeleteObject(g_uiFont);
        if (g_monoFont)
            DeleteObject(g_monoFont);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

} // namespace

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, PWSTR, int nCmdShow) {
    WSADATA wsa{};
    WSAStartup(MAKEWORD(2, 2), &wsa);

    INITCOMMONCONTROLSEX icc{sizeof(icc), ICC_STANDARD_CLASSES};
    InitCommonControlsEx(&icc);

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = MainWndProc;
    wc.hInstance = hInstance;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
    wc.lpszClassName = L"LuaProxyRunnerWnd";
    RegisterClassExW(&wc);

    g_hwnd = CreateWindowExW(0, wc.lpszClassName, L"Lua In-Process Runner (version.dll proxy)",
                             WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT, 960, 680,
                             nullptr, nullptr, hInstance, nullptr);
    if (!g_hwnd) {
        WSACleanup();
        return 1;
    }

    ShowWindow(g_hwnd, nCmdShow);
    UpdateWindow(g_hwnd);

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    WSACleanup();
    return static_cast<int>(msg.wParam);
}