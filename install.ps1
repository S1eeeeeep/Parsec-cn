$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$DistDir = Join-Path $Root "dist"
$InstallDir = Join-Path $env:LOCALAPPDATA "Parsec-CN"
$DesktopLnk = Join-Path $env:USERPROFILE "Desktop\Parsec.lnk"
$BackupJson = Join-Path $InstallDir "shortcut_backup.json"

function Resolve-ParsecFromHint {
    param([string]$Hint)
    if ([string]::IsNullOrWhiteSpace($Hint)) { return $null }
    $s = $Hint.Trim()
    if ($s.StartsWith('"')) {
        $endQuote = $s.IndexOf('"', 1)
        if ($endQuote -gt 1) {
            $s = $s.Substring(1, $endQuote - 1)
        }
    }
    $s = $s.Trim().Trim('"')
    if ($s -match '^(.*),\s*\d+$') {
        $s = $Matches[1].Trim().Trim('"')
    }
    if ([string]::IsNullOrWhiteSpace($s)) { return $null }
    if ($s -match '(?i)[\\/]parsecd\.exe$' -and (Test-Path $s)) {
        return $s
    }
    $dir = Split-Path -Parent $s
    if (-not [string]::IsNullOrWhiteSpace($dir)) {
        $cand = Join-Path $dir "parsecd.exe"
        if (Test-Path $cand) { return $cand }
    }
    return $null
}

function Find-ParsecExe {
    param([string]$ExistingLnkPath)

    if (-not [string]::IsNullOrWhiteSpace($env:PARSEC_EXE)) {
        $custom = $env:PARSEC_EXE.Trim().Trim('"')
        if ($custom -and (Test-Path $custom)) { return $custom }
    }

    if ($ExistingLnkPath -and (Test-Path $ExistingLnkPath)) {
        try {
            $shell = New-Object -ComObject WScript.Shell
            $lnk = $shell.CreateShortcut($ExistingLnkPath)
            $lnkTarget = $lnk.TargetPath
            if ($lnkTarget -and ($lnkTarget -match '(?i)[\\/]parsecd\.exe$') -and (Test-Path $lnkTarget)) {
                return $lnkTarget
            }
        } catch {}
    }

    $uninstallKeys = @(
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\Parsec",
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Parsec",
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Parsec"
    )
    foreach ($key in $uninstallKeys) {
        if (Test-Path $key) {
            $props = Get-ItemProperty $key -ErrorAction SilentlyContinue
            if ($props.InstallLocation) {
                $loc = $props.InstallLocation.Trim().Trim('"').TrimEnd('\', '/')
                if ($loc) {
                    $cand = Join-Path $loc "parsecd.exe"
                    if (Test-Path $cand) { return $cand }
                }
            }
            if ($props.DisplayIcon) {
                $cand = Resolve-ParsecFromHint $props.DisplayIcon
                if ($cand) { return $cand }
            }
        }
    }

    $svcKey = "HKLM:\SYSTEM\CurrentControlSet\Services\Parsec"
    if (Test-Path $svcKey) {
        $svcProps = Get-ItemProperty $svcKey -ErrorAction SilentlyContinue
        if ($svcProps.ImagePath) {
            $cand = Resolve-ParsecFromHint $svcProps.ImagePath
            if ($cand) { return $cand }
        }
    }

    foreach ($baseDir in @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:LOCALAPPDATA)) {
        if (-not [string]::IsNullOrWhiteSpace($baseDir)) {
            $cand = Join-Path (Join-Path $baseDir "Parsec") "parsecd.exe"
            if (Test-Path $cand) { return $cand }
        }
    }

    return $null
}

$ParsecExe = Find-ParsecExe -ExistingLnkPath $DesktopLnk

# 支持两种布局：1) 源码目录（文件在 dist\）；2) Release 解压目录（文件在当前目录）
$SourceDir = $null
if ((Test-Path (Join-Path $DistDir "parsec_cn.dll")) -and (Test-Path (Join-Path $DistDir "ParsecCN.exe")) -and (Test-Path (Join-Path $DistDir "zh_CN.json"))) {
    $SourceDir = $DistDir
} elseif ((Test-Path (Join-Path $Root "parsec_cn.dll")) -and (Test-Path (Join-Path $Root "ParsecCN.exe")) -and (Test-Path (Join-Path $Root "zh_CN.json"))) {
    $SourceDir = $Root
} elseif (Test-Path (Join-Path $Root "build.ps1")) {
    Write-Host "dist 产物不完整，先执行构建..."
    & (Join-Path $Root "build.ps1")
    $SourceDir = $DistDir
} else {
    throw "未找到 parsec_cn.dll、ParsecCN.exe 或 zh_CN.json，请先运行 build.ps1 或下载完整 Release 包。"
}

# 停止当前运行的 ParsecCN 守护进程与 parsecd.exe 以释放占用
Get-Process -Name "ParsecCN" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
$running = Get-Process -Name "parsecd" -ErrorAction SilentlyContinue
if ($running) {
    Write-Host "正在关闭运行中的 Parsec 进程..."
    $running | ForEach-Object { $_.CloseMainWindow() | Out-Null }
    Start-Sleep -Milliseconds 700
    Get-Process -Name "parsecd" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 300
}

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Copy-Item -Force (Join-Path $SourceDir "parsec_cn.dll") (Join-Path $InstallDir "parsec_cn.dll")
Copy-Item -Force (Join-Path $SourceDir "ParsecCN.exe") (Join-Path $InstallDir "ParsecCN.exe")
Copy-Item -Force (Join-Path $SourceDir "zh_CN.json") (Join-Path $InstallDir "zh_CN.json")

$TargetExe = Join-Path $InstallDir "ParsecCN.exe"
$WshShell = New-Object -ComObject WScript.Shell

if (Test-Path $DesktopLnk) {
    $sc = $WshShell.CreateShortcut($DesktopLnk)
    if (-not (Test-Path $BackupJson) -and ($sc.TargetPath -ne $TargetExe)) {
        @{
            TargetPath       = $sc.TargetPath
            Arguments        = $sc.Arguments
            WorkingDirectory = $sc.WorkingDirectory
            IconLocation     = $sc.IconLocation
            Description      = $sc.Description
        } | ConvertTo-Json | Set-Content -Path $BackupJson -Encoding UTF8
    }
    $sc.TargetPath = $TargetExe
    $sc.Arguments = ""
    $sc.WorkingDirectory = $InstallDir
    if ($ParsecExe -and (Test-Path $ParsecExe)) {
        $sc.IconLocation = "$ParsecExe,0"
    }
    $sc.Description = "Parsec (简体中文版)"
    $sc.Save()
    Write-Host "已更新桌面快捷方式: $DesktopLnk -> $TargetExe"
}

Write-Host "安装完成！Parsec 官方安装目录保持原样未改动。"
Write-Host "您现在可以通过桌面快捷方式或 $TargetExe 启动中文版 Parsec。"
