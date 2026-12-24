# Launches the Optimus Watcher production UI bundle in a standalone Windows app window.
# NOTE: This launches the built React UI preview (scripts/start-production-ui.mjs),
# not the native CEF C++ binary (apps/desktop/cef-host).

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$Port = 4173
$Url = "http://127.0.0.1:$Port"

if (-not (Test-Path "$RepoRoot\apps\desktop\ui\dist\index.html")) {
  Write-Host "Building Desktop UI..."
  Push-Location $RepoRoot
  pnpm build
  Pop-Location
}

$env:PORT = "$Port"
Start-Process -FilePath "node" -ArgumentList "`"$RepoRoot\scripts\start-production-ui.mjs`"" -WindowStyle Minimized
Start-Sleep -Seconds 1

$EdgePath = "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe"
$ChromePath = "$env:ProgramFiles\Google\Chrome\Application\chrome.exe"

if (Test-Path $EdgePath) {
  Start-Process -FilePath $EdgePath -ArgumentList "--app=$Url"
} elseif (Test-Path $ChromePath) {
  Start-Process -FilePath $ChromePath -ArgumentList "--app=$Url"
} else {
  Start-Process $Url
}

Write-Host "Optimus Watcher UI window launched at $Url"

