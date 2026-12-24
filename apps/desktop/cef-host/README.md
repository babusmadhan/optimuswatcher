# Optimus Watcher — Windows CEF Native Host

This directory contains the C++ / CMake native browser host built on **Chromium Embedded Framework (CEF)**.

## Prerequisites (Windows 11)
1. **Visual Studio 2022** (or Build Tools) with *Desktop development with C++*
2. **CMake 3.24+**
3. **Prebuilt CEF Standard Distribution** (Windows 64-bit) from:
   https://cef-builds.spotifycdn.com/index.html

> **Important (8 GB RAM):** Do **not** compile Chromium/CEF from source. Always use the prebuilt binary distribution.

## Build & Run
```powershell
# Extract prebuilt CEF to C:\deps\cef_binary_windows64
cmake -S . -B build -G "Visual Studio 17 2022" -A x64 -DCEF_ROOT="C:/deps/cef_binary_windows64"
cmake --build build --config Release
.\build\Release\optimus_watcher.exe
```

## Security Guarantees
- **TLS Validation Preserved:** `OnCertificateError` cancels untrusted requests and never silently bypasses certificate errors.
- **Safe Downloads:** `OnBeforeDownload` never auto-executes downloaded files.
- **Strict IPC Allowlist:** Only actions in `IsAllowedIpcAction` (`include/security_ipc.h`) are accepted.

