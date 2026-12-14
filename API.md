# Lua In-Process Runner — API Reference

All functions are registered globally (except `io.write`) and are available without `require`.
Any `addr` parameter accepts either a numeric address (`0x7FF6...`) or a symbolic string expression such as `"app.exe+1A2B30"` or `"module.dll+0x450"`.

---

## 1. Modules, PE Structures, RTTI & Stack Unwinding

- `enumModules()` — returns an array of `{ { name, path, base, size }, ... }`.
- `getModuleBase([moduleName])` — returns `base, size` (defaults to the main executable if `moduleName` is omitted).
- `getModuleInfo([moduleName])` — returns `{ name, path, base, size }`.
- `getPointerModule(addr)` — resolves an address to its owning module: `{ module, base, offset, formatted }`.
- `getModuleSections([moduleName])` — returns PE sections: `{ { name, base, rva, size, characteristics, exec, write }, ... }`.
- `enumExports([moduleName])` — returns DLL exports: `{ { name, ordinal, rva, addr }, ... }`.
- `enumImports([moduleName])` — returns imports and IAT slots: `{ { module, name, iatAddr, funcAddr }, ... }`.
- `parseRTTI(objOrVtableAddr)` — parses MSVC x64 RTTI (`CompleteObjectLocator` / `TypeDescriptor`): `{ name, rawName, vtable }` (e.g., `CExampleClass`).
- `dumpVTable(objOrVtableAddr [, maxEntries])` — dumps `vtable` slots: `{ { index, offset, addr, module, moduleOffset }, ... }` (returns `{}, errMsg` on invalid table).
- `getFunctionBounds(addr)` — queries `.pdata` (`RtlLookupFunctionEntry`): `{ startAddr, endAddr, size, base, rvaStart, rvaEnd, module, formatted }`.
- `unwindStack([regs [, maxFrames]])` — native x64 stack unwinding via `.pdata` (`RtlVirtualUnwind`): `{ { index, rip, rsp, rbp, module, moduleOffset, formatted, funcStart, funcEnd }, ... }`. If `regs` is omitted, captures the current thread context.
- `getAddress(expr)` — resolves `"module.dll+0x123"` or hex string to a numeric address.
- `getProcAddress(moduleName, procName)` — resolves an exported symbol address.
- `memInfo(addr)` — wraps `VirtualQuery`: `{ base, allocBase, size, state, protect, type }`.

---

## 2. Memory & Threads

- `allocMem(size [, preferredAddr [, protect]])` — allocates memory (default `PAGE_EXECUTE_READWRITE`) and tracks it for automatic cleanup on `cleanupAll()` or abort.
- `freeMem(addr)` — frees allocated memory.
- `virtualProtect(addr, size, newProtect)` — changes page protection, returns `oldProtect`.
- `createThread(addr [, param])` — creates a thread at `addr`, returns `tid`.
- `enumThreads()` — returns `{ { tid, priority }, ... }`.
- `getMainThreadId()` — returns the oldest thread's `tid` in the current process.

### Safe Memory Reads (`VirtualQuery` + SEH)
- `readByte(addr)`
- `readSmallInteger(addr)` / `readInt16(addr)`
- `readInteger(addr)` / `readInt32(addr)`
- `readUInt32(addr)`
- `readQword(addr)` / `readInt64(addr)`
- `readPointer(addr)`
- `readFloat(addr)`
- `readDouble(addr)`
- `readBytes(addr, count)` — returns a Lua byte array `{ b1, b2, ... }`.
- `readRawBytes(addr, count)` — returns a binary Lua string.
- `readString(addr [, maxLen [, wide]])` — reads ANSI or UTF-16 (`wide = true`) string as UTF-8.
- `readPointerChain(base, { off1, off2, ... })` — dereferences a multi-level pointer chain.

### Safe Memory Writes (auto-`VirtualProtect`)
- `writeByte(addr, val)`
- `writeSmallInteger(addr, val)` / `writeInt16(addr, val)`
- `writeInteger(addr, val)` / `writeInt32(addr, val)`
- `writeQword(addr, val)` / `writeInt64(addr, val)`
- `writeFloat(addr, val)`
- `writeDouble(addr, val)`
- `writeBytes(addr, bytesTableOrBinaryStr)`
- `writeString(addr, str [, wide])`

---

## 3. Pattern, String & XREF Scanners

- `aobScan(pattern [, startAddr, endAddr [, maxResults [, execOnly]]])` — scans memory for byte signatures with `?` / `??` wildcards; when `execOnly = true`, scans executable pages only.
- `aobScanModule(moduleName, pattern [, maxResults [, execOnly]])` — scans within a specific module.
- `findString(str [, moduleName [, wide [, maxResults [, caseSensitive]]]])` — searches for ANSI/UTF-16 strings (supports `caseSensitive = false`).
- `dumpStrings([moduleName [, minLen [, wide [, maxResults [, filter]]]]])` — extracts readable strings `{ { addr, text }, ... }`. Optional `filter` accepts a section name (e.g., `".rdata"`), `true` (`PAGE_READONLY` pages only), or `{ section = ".rdata", readOnlyOnly = true }`.
- `findXrefs(targetAddr [, moduleName [, maxResults]])` — searches for `rip32` and `ptr64` references.
- `findCodeXrefs(targetAddr [, moduleName [, maxResults]])` — scans executable sections with instruction decoding and `.pdata` verification (`{ { addr, length, mnemonic, opStr, type }, ... }`).

---

## 4. x64 Disassembler & Assembler

- `disassemble(addr [, count])` — decodes x64 instructions (including `LOCK`, `REP`, SSE/SSE2/SSE4, basic VEX): `{ { addr, length, bytes, mnemonic, opStr, isCall, isJmp, isRet, target }, ... }` (returns `nil, errMsg` on unreadable memory).
- `getInstructionLength(addr)` — returns the length of a single x64 instruction in bytes.
- `assemble(asmText [, baseAddr])` — assembles x64 instructions into a binary string.
- `autoAssemble(script)` — mini-engine supporting `alloc(name, size)`, `dealloc(name)`, `label(name)`, `registersymbol(name)`, `unregistersymbol(name)`. Returns `ok, symbolsTableOrError`.

---

## 5. Win64 FFI / ABI Bridge

Supported types: `void`, `int8`/`uint8`, `int16`/`uint16`, `int32`/`uint32`, `int64`/`uint64`, `ptr`, `bool`, `float`, `double`, `cstr`, `wstr`.
`argTypes` can be passed either as a table `{"ptr", "int32"}` or a comma-separated string `"ptr, int32"`.

- `callNative(addr, retType, argTypes, ...)` (alias: `executeCode`) — calls a native x64 function following the Win64 ABI (`RCX/RDX/R8/R9`, `XMM0..XMM3`, stack arguments, shadow space) wrapped in SEH.
- `bindFunction(addr, retType, argTypes)` — creates a reusable Lua wrapper function.
- `createCallback(retType, argTypes, luaFunc [, fallbackOrOpts])` — generates a native 22-byte x64 trampoline stub, returning `stubAddr, callbackId`. If `fallback` address or `{ fallback = addr, disableOnError = false, logOnce = true }` is provided, any Lua error automatically invokes the fallback native function and preserves `RAX`/`XMM0`.
- `freeCallback(callbackId)` — frees the generated callback stub and releases the Lua registry reference.

---

## 6. Hooking, VEH Breakpoints & Event Queue

All Lua callbacks are synchronized via a recursive VM mutex (temporarily released during `sleep()`). For high-frequency hooks or hot paths, use the lock-free event queue (`pushEvent` / `pollEvents`) or pass a tag / `capture` config table to `setBreakpoint`.

- `hookVTable(objOrVtableAddr, slotIndex, retType, argTypes, luaCallback [, shadowMode])` — hooks a `vtable` method by 0-based slot index (automatically falls back to the original method on Lua error). When `shadowMode = true`, clones the vtable for that specific object instance without modifying `.rdata` or other instances. Returns `{ id, original, slotAddr, unhook }`.
- `hookVTableOffset(objOrVtableAddr, byteOffset, retType, argTypes, luaCallback [, shadowMode])` — same as `hookVTable`, addressed by byte offset (e.g. `0x18`).
- `unhookVTable(hookHandleOrId)`
- `hookFunction(targetAddr, retType, argTypes, luaCallback)` — installs an inline detour hook using a `±2 GB` near trampoline and RIP-relative instruction relocation (automatically falls back to the original trampoline on Lua error). Returns `{ id, target, trampoline, original, unhook }`.
- `unhookFunction(hookHandleOrId)`
- `setBreakpoint(addr, type, callbackOrTagOrOpts)` — installs a non-intrusive VEH breakpoint (`type`: `"HW_EXEC"`, `"HW_WRITE"`, `"HW_READWRITE"`, `"PAGE_GUARD"`):
  - **String tag** (e.g. `"tick"`): VEH pushes `{ rax..r15, rip, eflags }` into the event queue immediately without blocking the Lua VM.
  - **Config table** `{ tag = "on_call", capture = { { name = "buf", ptr = "rsp+0x28", deref = true, size = 64 }, ... } }`: VEH safely captures specified memory buffers at hit time and attaches them to `ev.captured[name]` (`size` can also name a register such as `"r8"` with a `maxSize` cap).
  - **Lua function** `function(regs) ... end`: inspects and optionally modifies registers directly on hit.
- `removeBreakpoint(bpIdOrAddr)` / `clearBreakpoints()` — two-phase safe removal with a grace period for in-flight `SINGLE_STEP` exceptions.
- `pushEvent(tag [, data])` / `pollEvents([maxCount])` / `clearEvents()` — thread-safe event queue for asynchronous logging.
- `cleanupAll()` — removes all active hooks/breakpoints, frees callbacks, clears events, and releases tracked `allocMem` blocks.
- `print(...)` / `io.write(...)` / `sleep(ms)` — streamed output and interruptible sleep.

---

## Examples

### 1. Inspecting RTTI, VTable & Disassembly
```lua
local obj = 0x12345678 -- pointer to a C++ object instance
local rtti = parseRTTI(obj)
if rtti then
    print(string.format("Class: %s (vtable = 0x%X)", rtti.name, rtti.vtable))
end

local slots = dumpVTable(obj, 16)
for _, slot in ipairs(slots) do
    print(string.format("[%02d +0x%02X] 0x%X (%s+0x%X)",
        slot.index, slot.offset, slot.addr, slot.module or "?", slot.moduleOffset or 0))
end

if slots[1] then
    for _, insn in ipairs(disassemble(slots[1].addr, 10)) do
        print(string.format("0x%X | %-20s | %s %s", insn.addr, insn.bytes, insn.mnemonic, insn.opStr))
    end
end
```

### 2. Hardware Breakpoint with VEH Memory Capture & Stack Unwinding
```lua
local targetFn = getProcAddress("kernel32.dll", "GetTickCount64")
local bpId = setBreakpoint(targetFn, "HW_EXEC", {
    tag = "tick_call",
    capture = {
        { name = "retAddr", ptr = "rsp", size = 8 }
    }
})
print("BP installed:", bpId)

for tick = 1, 20 do
    for _, ev in ipairs(pollEvents()) do
        print(string.format("[%s tid=%d] rip=0x%X rcx=0x%X",
            ev.tag, ev.tid, ev.regs.rip, ev.regs.rcx))
        for _, f in ipairs(unwindStack(ev.regs, 5)) do
            print("  caller:", f.formatted or string.format("0x%X", f.rip))
        end
    end
    sleep(100)
end

removeBreakpoint(bpId)
```

### 3. Shadow VTable Hook with `callNative`
```lua
local hook
hook = hookVTable(objPtr, 2, "int32", "ptr, int32", function(thisPtr, value)
    print(string.format("Method #2 called: value=%d", value))
    return callNative(hook.original, "int32", "ptr, int32", thisPtr, value)
end, true)

sleep(5000)
hook:unhook()
```

### 4. Inline Function Hook via `bindFunction`
```lua
local msgBoxW = getProcAddress("user32.dll", "MessageBoxW")
local hook
hook = hookFunction(msgBoxW, "int32", "ptr, wstr, wstr, uint32", function(hwnd, text, caption, uType)
    print("MessageBoxW intercepted:", caption, "->", text)
    return callNative(hook.original, "int32", "ptr, wstr, wstr, uint32", hwnd, text, caption, uType)
end)

sleep(5000)
hook:unhook()
```
