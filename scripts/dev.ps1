<#
.SYNOPSIS
    AuditGuard Workbench 本地开发 / 生产单端口启动脚本

.DESCRIPTION
    默认启动后端 BFF（仅监听回环地址 127.0.0.1）。
    传入 -Build 时先执行 `pnpm --dir frontend build` 生成 `frontend/dist`（不入库），
    随后以单端口模式同时托管前后端（http://127.0.0.1:<Port>）。

.EXAMPLE
    .\scripts\dev.ps1 -Build
    .\scripts\dev.ps1 -BuildOnly
    .\scripts\dev.ps1 -Port 8080
#>

[CmdletBinding()]
param(
    [switch]$Build,
    [switch]$BuildOnly,
    [int]$Port = 8000,
    [ValidateSet("critical", "error", "warning", "info", "debug", "trace")]
    [string]$LogLevel = "info"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$VenvPython = Join-Path $RepoRoot ".venv\Scripts\python.exe"
$FrontendDir = Join-Path $RepoRoot "frontend"

if ($Build -or $BuildOnly) {
    Write-Host "[AuditGuard] Building frontend production bundle (frontend/dist)..." -ForegroundColor Cyan
    Push-Location $RepoRoot
    try {
        pnpm --dir $FrontendDir build
        if ($LASTEXITCODE -ne 0) {
            throw "pnpm --dir frontend build failed with exit code $LASTEXITCODE"
        }
    } finally {
        Pop-Location
    }
    Write-Host "[AuditGuard] Build complete: frontend/dist is ready for single-port serving." -ForegroundColor Green
    if ($BuildOnly) {
        Write-Host "[AuditGuard] Start single-port server with: .\.venv\Scripts\python.exe -m auditguard.web --host 127.0.0.1 --port $Port" -ForegroundColor Yellow
        exit 0
    }
}

if (-not (Test-Path $VenvPython)) {
    throw "Project virtualenv Python not found at $VenvPython"
}

$DistIndex = Join-Path $FrontendDir "dist\index.html"
if (Test-Path $DistIndex) {
    Write-Host "[AuditGuard] Starting single-port workbench (API + frontend/dist) at http://127.0.0.1:$Port" -ForegroundColor Cyan
} else {
    Write-Host "[AuditGuard] frontend/dist not found; starting API-only BFF at http://127.0.0.1:$Port" -ForegroundColor Yellow
    Write-Host "[AuditGuard] Tip: run '.\scripts\dev.ps1 -Build' to build and serve the SPA on a single port." -ForegroundColor DarkGray
}

& $VenvPython -m auditguard.web --host 127.0.0.1 --port $Port --log-level $LogLevel
exit $LASTEXITCODE
