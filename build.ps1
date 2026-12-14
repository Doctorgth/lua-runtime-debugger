$ErrorActionPreference = "Stop"
Set-Location -LiteralPath $PSScriptRoot

function Find-VcVars64 {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
    if (-not (Test-Path -LiteralPath $vswhere)) {
        return $null
    }
    $install = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    if (-not $install) {
        return $null
    }
    $bat = Join-Path $install "VC\Auxiliary\Build\vcvars64.bat"
    if (-not (Test-Path -LiteralPath $bat)) {
        return $null
    }
    return $bat
}

if (-not (Get-Command cl.exe -ErrorAction SilentlyContinue)) {
    $vcvars = Find-VcVars64
    if (-not $vcvars) {
        Write-Error "MSVC x64 toolset not found. Install Visual Studio with 'Desktop development with C++ (x64)'."
        exit 1
    }
    $envDump = & cmd.exe /c "`"$vcvars`" >nul && set"
    foreach ($line in $envDump) {
        $eq = $line.IndexOf('=')
        if ($eq -gt 0) {
            $name = $line.Substring(0, $eq)
            $val = $line.Substring($eq + 1)
            [Environment]::SetEnvironmentVariable($name, $val, "Process")
        }
    }
}

if (-not (Test-Path -LiteralPath "build")) {
    New-Item -ItemType Directory -Path "build" | Out-Null
}

Write-Host "[1/4] Compiling version.rc..."
& rc.exe /nologo /fo build\version.res version.rc
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "[2/4] Assembling ASM bridges (version_stubs.asm, native_bridge.asm)..."
& ml64.exe /nologo /c /Fo build\version_stubs.obj src\version_stubs.asm
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& ml64.exe /nologo /c /Fo build\native_bridge.obj src\native_bridge.asm
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "[3/4] Building build\version.dll..."
& cl.exe /nologo /std:c++17 /O2 /W4 /EHsc /MT /utf-8 /DUNICODE /D_UNICODE /DNDEBUG /I src `
    src\dllmain.cpp src\version_proxy.cpp src\ipc_server.cpp src\lua_host.cpp src\lua_mem.cpp `
    src\x64_disasm.cpp src\lua_pe.cpp src\lua_ffi.cpp src\lua_hooks.cpp `
    build\version_stubs.obj build\native_bridge.obj build\version.res `
    /Fo:build\ /Fe:build\version.dll `
    /link advapi32.lib /DEF:version.def /MACHINE:X64 /OPT:REF /INCREMENTAL:NO
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "[4/4] Building build\LuaRunnerClient.exe..."
& cl.exe /nologo /std:c++17 /O2 /W4 /EHsc /MT /utf-8 /DUNICODE /D_UNICODE /DNDEBUG /I src `
    client\main.cpp `
    /Fo:build\client.obj /Fe:build\LuaRunnerClient.exe `
    /link user32.lib gdi32.lib comctl32.lib ws2_32.lib /MACHINE:X64 /SUBSYSTEM:WINDOWS /OPT:REF /INCREMENTAL:NO
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host ""
Write-Host "OK  build\version.dll"
Write-Host "OK  build\LuaRunnerClient.exe"
