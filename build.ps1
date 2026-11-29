$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$Dist = Join-Path $Root "dist"

function Find-ZigExecutable {
    if ($env:ZIG_EXE -and (Test-Path $env:ZIG_EXE)) {
        return $env:ZIG_EXE
    }

    $cmd = Get-Command zig -ErrorAction SilentlyContinue
    if ($cmd) {
        return $cmd.Source
    }

    # Try Python interpreters on PATH and registered Python/Conda environments with ziglang installed
    $pyCandidates = New-Object System.Collections.Generic.List[string]
    foreach ($name in @("python", "python3", "py")) {
        $p = Get-Command $name -ErrorAction SilentlyContinue
        if ($p) { $pyCandidates.Add($p.Source) }
    }
    $condaCmd = Get-Command conda -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($condaCmd -and $condaCmd.Source) {
        $condaBase = Split-Path (Split-Path $condaCmd.Source -Parent) -Parent
        $condaPy = Join-Path $condaBase "python.exe"
        if (Test-Path $condaPy) { $pyCandidates.Add($condaPy) }
    }
    if ($env:CONDA_EXE -and (Test-Path $env:CONDA_EXE)) {
        $condaBase = Split-Path (Split-Path $env:CONDA_EXE -Parent) -Parent
        $condaPy = Join-Path $condaBase "python.exe"
        if (Test-Path $condaPy) { $pyCandidates.Add($condaPy) }
    }
    $condaEnvFile = Join-Path $env:USERPROFILE ".conda\environments.txt"
    if (Test-Path $condaEnvFile) {
        Get-Content $condaEnvFile -ErrorAction SilentlyContinue | ForEach-Object {
            $envDir = $_.Trim()
            if ($envDir) {
                $pyExe = Join-Path $envDir "python.exe"
                if (Test-Path $pyExe) { $pyCandidates.Add($pyExe) }
            }
        }
    }
    foreach ($regRoot in @("HKCU:\Software\Python\PythonCore", "HKLM:\Software\Python\PythonCore")) {
        if (Test-Path $regRoot) {
            Get-ChildItem $regRoot -ErrorAction SilentlyContinue | ForEach-Object {
                $ip = Join-Path $_.PSPath "InstallPath"
                if (Test-Path $ip) {
                    $exe = (Get-ItemProperty $ip -ErrorAction SilentlyContinue).ExecutablePath
                    if ($exe -and (Test-Path $exe)) { $pyCandidates.Add($exe) }
                }
            }
        }
    }
    foreach ($regRoot in @("HKCU:\Software\Python\ContinuumAnalytics", "HKLM:\Software\Python\ContinuumAnalytics")) {
        if (Test-Path $regRoot) {
            Get-ChildItem $regRoot -ErrorAction SilentlyContinue | ForEach-Object {
                $ip = Join-Path $_.PSPath "InstallPath"
                if (Test-Path $ip) {
                    $exe = (Get-ItemProperty $ip -ErrorAction SilentlyContinue).ExecutablePath
                    if ($exe -and (Test-Path $exe)) { $pyCandidates.Add($exe) }
                }
            }
        }
    }

    foreach ($py in ($pyCandidates | Select-Object -Unique)) {
        try {
            $zigPath = & $py -c "import os, ziglang; print(os.path.join(os.path.dirname(ziglang.__file__), 'zig.exe'))" 2>$null
            if ($LASTEXITCODE -eq 0 -and $zigPath -and (Test-Path $zigPath.Trim())) {
                return $zigPath.Trim()
            }
        } catch {}
    }

    foreach ($fallback in @(
        "$env:LOCALAPPDATA\Microsoft\WinGet\Links\zig.exe",
        "$env:USERPROFILE\scoop\shims\zig.exe",
        "C:\ProgramData\chocolatey\bin\zig.exe"
    )) {
        if (Test-Path $fallback) { return $fallback }
    }

    throw "未找到 zig.exe。请先通过 'pip install ziglang' 或 'winget install zig.zig' 安装 Zig，或设置环境变量 ZIG_EXE。"
}

function Find-PythonWithPefile {
    $candidates = New-Object System.Collections.Generic.List[string]
    foreach ($name in @("python", "python3")) {
        $p = Get-Command $name -ErrorAction SilentlyContinue
        if ($p) { $candidates.Add($p.Source) }
    }
    foreach ($py in ($candidates | Select-Object -Unique)) {
        try {
            & $py -c "import pefile" 2>$null
            if ($LASTEXITCODE -eq 0) { return $py }
        } catch {}
    }
    return ($candidates | Select-Object -First 1)
}

$Zig = Find-ZigExecutable
$Python = Find-PythonWithPefile
if (-not $Python) { throw "未找到 Python 解释器。" }

Write-Host "使用 Zig: $Zig"
New-Item -ItemType Directory -Force -Path $Dist | Out-Null

Write-Host "[1/4] 校验汉化词典..."
& $Python (Join-Path $Root "tools\verify_translations.py")
if ($LASTEXITCODE -ne 0) { throw "词典校验失败" }

Write-Host "[2/4] 编译 parsec_cn.dll..."
& $Zig c++ `
    -target x86_64-windows-gnu `
    -shared -O2 -std=c++17 -Wall -Wextra `
    -o (Join-Path $Dist "parsec_cn.dll") `
    (Join-Path $Root "src\parsec_cn.cpp") `
    (Join-Path $Root "src\json_dict.cpp") `
    -lkernel32 -luser32 -lshell32 -ladvapi32
if ($LASTEXITCODE -ne 0) { throw "parsec_cn.dll 编译失败" }

Write-Host "[3/4] 编译 ParsecCN.exe..."
& $Zig c++ `
    -target x86_64-windows-gnu `
    "-Wl,--subsystem,windows" -municode -O2 -std=c++17 -Wall -Wextra `
    -o (Join-Path $Dist "ParsecCN.exe") `
    (Join-Path $Root "src\launcher.cpp") `
    -lkernel32 -luser32 -ladvapi32
if ($LASTEXITCODE -ne 0) { throw "ParsecCN.exe 编译失败" }

Copy-Item -Force (Join-Path $Root "translations\zh_CN.json") (Join-Path $Dist "zh_CN.json")
Remove-Item -Force -ErrorAction SilentlyContinue (Join-Path $Dist "*.pdb"), (Join-Path $Dist "*.lib")

Write-Host "[4/4] 检查导入表与 PE 子系统..."
$checkScript = @"
import sys
try:
    import pefile
except ImportError:
    print('  [skip] pefile not installed; skipping IAT check')
    sys.exit(0)

allowed = {'KERNEL32.DLL', 'USER32.DLL', 'SHELL32.DLL', 'ADVAPI32.DLL', 'MSVCRT.DLL', 'API-MS-WIN-CRT-RUNTIME-L1-1-0.DLL'}
for name in ['parsec_cn.dll', 'ParsecCN.exe']:
    path = r'$Dist\\' + name
    pe = pefile.PE(path)
    dlls = [e.dll.decode('latin1') for e in pe.DIRECTORY_ENTRY_IMPORT]
    print(f'  {name}: is_dll={pe.is_dll()} subsystem={pe.OPTIONAL_HEADER.Subsystem} imports={dlls}')
    if name == 'parsec_cn.dll' and not pe.is_dll():
        print('ERROR: parsec_cn.dll is not a valid PE DLL!')
        sys.exit(1)
    if name == 'ParsecCN.exe' and pe.OPTIONAL_HEADER.Subsystem != 2:
        print(f'ERROR: ParsecCN.exe subsystem is {pe.OPTIONAL_HEADER.Subsystem}, expected 2 (Windows GUI)!')
        sys.exit(1)
    bad = [d for d in dlls if d.upper() not in allowed and not d.upper().startswith('API-MS-WIN-')]
    if bad:
        print(f'ERROR: unexpected non-system imports in {name}: {bad}')
        sys.exit(1)
"@
& $Python -c $checkScript
if ($LASTEXITCODE -ne 0) { throw "导入表检查未通过" }

Write-Host "构建完成：$Dist"
