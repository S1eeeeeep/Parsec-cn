$ErrorActionPreference = "Stop"

$InstallDir = Join-Path $env:LOCALAPPDATA "Parsec-CN"
$DesktopLnk = Join-Path $env:USERPROFILE "Desktop\Parsec.lnk"
$BackupJson = Join-Path $InstallDir "shortcut_backup.json"
$ParsecExe = "C:\Program Files\Parsec\parsecd.exe"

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
    } else {
        $sc.TargetPath = $ParsecExe
        $sc.Arguments = ""
        $sc.WorkingDirectory = "C:\Program Files\Parsec"
        $sc.IconLocation = "$ParsecExe,0"
        $sc.Description = "Parsec"
    }
    $sc.Save()
    Write-Host "已恢复原始桌面快捷方式: $DesktopLnk"
}

if (Test-Path $InstallDir) {
    Remove-Item -Recurse -Force $InstallDir
    Write-Host "已清理部署目录: $InstallDir"
}

Write-Host "卸载完成！Parsec 已恢复为原版英文状态。"
