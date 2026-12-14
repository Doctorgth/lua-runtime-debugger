# Lua In-Process Runner (`version.dll` proxy + `lua54.dll`)

A lightweight in-process Lua 5.4 runtime, dynamic instrumentation, and debugging toolkit for x64 Windows applications. Designed for researching software behavior, developing and debugging mods/plugins, inspecting runtime state, and testing live fixes without rebuilding or restarting the target process.

---

## Overview

The toolkit consists of two main components:

1. **`version.dll` (In-Process Proxy & Debugging Engine)**
   - Acts as a transparent Win64 proxy for the system `version.dll` (forwarding all 17 standard exports).
   - Loads `lua54.dll` inside the target process and exposes a comprehensive debugging and instrumentation toolkit:
     - Safe SEH-protected memory reading/writing and AOB/string/XREF scanning.
     - PE section, export/import table, MSVC RTTI, VTable, and `.pdata` stack unwinding inspection.
     - Built-in x64 disassembler and compact assembler / auto-assembler.
     - Win64 ABI FFI bridge (`callNative`, `bindFunction`, `createCallback`) written in MASM (`ml64`).
     - VTable hooks (with Shadow VTable mode), inline detour hooks with RIP-relative relocation, and VEH-based hardware/page-guard breakpoints.

2. **`LuaRunnerClient.exe` (GUI Controller & Remote Relay)**
   - Connects to any local process that has loaded `version.dll`, lets you verify proxy/Lua health, execute Lua scripts (`Ctrl+Enter`), stream output in real time, and abort execution (`Abort` automatically cleans up active hooks, breakpoints, and tracked allocations).
   - **Remote Debugging Support:** Originally built with remote debugging workflows in mind, `LuaRunnerClient.exe` can act as a TCP relay server (`Listen remote (port)`) on a target machine and accept connections from another `LuaRunnerClient.exe` running in `Remote` mode over the network (default TCP port: `1729`).

For full Lua API documentation and usage examples, see **[API.md](API.md)**.

---

## Architecture & Named Pipe Scheme

Communication between `LuaRunnerClient.exe` and `version.dll` inside the target process is performed over a **message-mode Windows Named Pipe** (`PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE`, max message size `256 KB`, overlapped I/O).

### Deterministic Pipe Name Derivation
To avoid global naming collisions across multiple running processes, each process derives a deterministic UUID-formatted pipe name from its `PID` (implemented in `src/protocol.h` -> `FormatPipeName`):

```text
\\.\pipe\{XXXXXXXX-XXXX-4XXX-8XXX-XXXXXXXXXXXX}
```

1. Two 64-bit state values (`z1`, `z2`) are computed from the 32-bit `PID` using SplitMix64-style mixing passes:
   - `z1` starts from `(pid ^ 0x9E3779B97F4A7C15) + 0xBF58476D1CE4E5B9`
   - `z2` starts from `(pid + 0x94D049BB133111EB) ^ 0x517CC1B727220A95`
   - Both undergo two rounds of `x ^= x >> 30; x *= 0xBF58476D1CE4E5B9; x ^= x >> 27; x *= 0x94D049BB133111EB; x ^= x >> 31;`
2. The resulting 128 bits are formatted as a UUID string with standard version (`0x4000`) and variant (`0x8000`) bits masked in:
   - Group 1 (8 hex chars): `z1 >> 32`
   - Group 2 (4 hex chars): `(z1 >> 16) & 0xFFFF`
   - Group 3 (4 hex chars): `0x4000 | (z1 & 0x0FFF)`
   - Group 4 (4 hex chars): `0x8000 | ((z2 >> 48) & 0x3FFF)`
   - Group 5 (12 hex chars): `z2 & 0xFFFFFFFFFFFF`

### Security & Transport Framing
- **Pipe ACL (`src/ipc_server.cpp`):** The pipe is created with a DACL restricting `GENERIC_ALL` access strictly to the owning user SID (`TokenUser`), plus a Low Integrity mandatory label (`S:(ML;;NW;;;LW)`).
- **Local IPC Protocol:** Requests use `IpcHeader` (`magic = 0xB74E29A1`, `op`, `size`) with operations `IPC_PING`, `IPC_LUA_PING`, `IPC_LUA_EXEC`, `IPC_LUA_POLL`, and `IPC_LUA_ABORT`, returning `IpcResponse` (`88` bytes + optional payload).
- **Remote TCP Relay Protocol:** When `LuaRunnerClient.exe` runs in remote mode, it connects over TCP (port `1729`) using `NetFrameHeader` (`magic = 0x524D5431`, `"RMT1"`). The host `LuaRunnerClient.exe` handles `NET_LIST_PROCS` (enumerating local processes) and `NET_IPC_FORWARD` (forwarding raw `IpcHeader` frames to the corresponding local Named Pipe).

---

## Building from Source

Requirements:
- Windows x64
- Visual Studio / MSVC Build Tools with C++ x64 toolset (`cl.exe`, `ml64.exe`, `rc.exe`)
- PowerShell

Run from the repository root:

```powershell
.\build.ps1
```

Build outputs:
- `build\version.dll` — x64 proxy DLL
- `build\LuaRunnerClient.exe` — x64 GUI client and remote TCP relay

---

## Installation & Usage

1. Copy `build\version.dll` into the directory containing the target x64 `.exe`.
2. Place a 64-bit **`lua54.dll`** (e.g., LuaBinaries `Win64`) in the same folder.
3. Launch the target x64 application, then start `build\LuaRunnerClient.exe`.
4. Filter and select the process by name or PID — the client automatically pings `version.dll` and verifies the Lua runtime state.
5. Enter Lua code and press **Execute** (`Ctrl+Enter`). Click **Abort** to interrupt long-running scripts and automatically clean up active hooks, breakpoints, and tracked memory allocations.

### Remote Debugging Mode
1. **On the target machine (Host):**
   - Run `LuaRunnerClient.exe` in **Local** mode.
   - Check **`Слушать удаленно (порт):`** (default port **`1729`**).
2. **On the controller machine (Client):**
   - Switch the mode to **Remote**, enter the host **IP** and **Port** (`1729`), and click **Refresh**.

---

## Disclaimer & License

Licensed under the [MIT License](LICENSE).

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

This tool is intended solely for software debugging, educational purposes, interoperability research, and testing applications or plugins you have authorization to inspect.
