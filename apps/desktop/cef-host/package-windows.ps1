param(
  [string]$BuildDir = ".\build\Release",
  [string]$UiDistDir = "..\ui\dist",
  [string]$OutDir = ".\dist-windows"
)

if (-not (Test-Path "$BuildDir\optimus_watcher.exe")) {
  Write-Error "Compiled optimus_watcher.exe not found in $BuildDir. Build with CMake first."
  exit 1
}

if (-not (Test-Path "$UiDistDir\index.html")) {
  Write-Error "Built UI not found in $UiDistDir. Run 'pnpm build' first."
  exit 1
}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
Copy-Item -Recurse -Force "$BuildDir\*" $OutDir
New-Item -ItemType Directory -Force -Path "$OutDir\ui" | Out-Null
Copy-Item -Recurse -Force "$UiDistDir\*" "$OutDir\ui"

Write-Host "Packaged Windows release to $OutDir"

