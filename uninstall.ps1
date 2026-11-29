$ErrorActionPreference = "Stop"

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
    if (-not [string]::IsNullOrWhiteSpace($env:PARSEC_EXE)) {
        $custom = $env:PARSEC_EXE.Trim().Trim('"')
        if ($custom -and (Test-Path $custom)) { return $custom }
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

$ParsecExe = Find-ParsecExe

Get-Process -Name "ParsecCN" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
$running = Get-Process -Name "parsecd" -ErrorAction SilentlyContinue
if ($running) {
    Write-Host "正在关闭运行中的 Parsec 进程..."
    $running | ForEach-Object { $_.CloseMainWindow() | Out-Null }
    Start-Sleep -Milliseconds 700
    Get-Process -Name "parsecd" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 300
}

if (Test-Path $DesktopLnk) {
    $WshShell = New-Object -ComObject WScript.Shell
    $sc = $WshShell.CreateShortcut($DesktopLnk)
    if (Test-Path $BackupJson) {
        $bak = Get-Content -Path $BackupJson -Raw -Encoding UTF8 | ConvertFrom-Json
        $sc.TargetPath = $bak.TargetPath
        $sc.Arguments = $bak.Arguments
        $sc.WorkingDirectory = $bak.WorkingDirectory
        $sc.IconLocation = $bak.IconLocation
        $sc.Description = $bak.Description
        $sc.Save()
        Write-Host "已恢复原始桌面快捷方式: $DesktopLnk"
    } elseif ($ParsecExe) {
        $sc.TargetPath = $ParsecExe
        $sc.Arguments = ""
        $sc.WorkingDirectory = Split-Path -Parent $ParsecExe
        $sc.IconLocation = "$ParsecExe,0"
        $sc.Description = "Parsec"
        $sc.Save()
        Write-Host "已恢复原始桌面快捷方式: $DesktopLnk -> $ParsecExe"
    } else {
        Write-Warning "未找到快捷方式备份，且未能自动定位 parsecd.exe，请手动检查桌面快捷方式: $DesktopLnk"
    }
}

if (Test-Path $InstallDir) {
    Remove-Item -Recurse -Force $InstallDir
    Write-Host "已清理部署目录: $InstallDir"
}

Write-Host "卸载完成！Parsec 已恢复为原版英文状态。"
