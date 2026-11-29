$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$DistDir = Join-Path $Root "dist"
$InstallDir = Join-Path $env:LOCALAPPDATA "Parsec-CN"
$DesktopLnk = Join-Path $env:USERPROFILE "Desktop\Parsec.lnk"
$BackupJson = Join-Path $InstallDir "shortcut_backup.json"
$ParsecExe = "C:\Program Files\Parsec\parsecd.exe"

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
    if (Test-Path $ParsecExe) {
        $sc.IconLocation = "$ParsecExe,0"
    }
    $sc.Description = "Parsec (简体中文版)"
    $sc.Save()
    Write-Host "已更新桌面快捷方式: $DesktopLnk -> $TargetExe"
}

Write-Host "安装完成！官方目录 C:\Program Files\Parsec 保持原样未改动。"
Write-Host "您现在可以通过桌面快捷方式或 $TargetExe 启动中文版 Parsec。"
