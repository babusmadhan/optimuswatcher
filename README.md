<div align="center">

# 🛡️ Optimus Watcher

**Browse. Investigate. Understand. Secure.**

[![Version](https://img.shields.io/badge/version-0.1.0-06b6d4?style=flat-square)](#)
[![Publisher](https://img.shields.io/badge/publisher-madhanbabu-8b5cf6?style=flat-square)](https://madhanbabus.com/)
[![Node](https://img.shields.io/badge/node-%3E%3D20.0.0-10b981?style=flat-square)](#prerequisites)
[![Privacy](https://img.shields.io/badge/privacy-local--first-22c55e?style=flat-square)](#security--privacy-guarantees)

*A privacy-first, local-first cybersecurity browser and security research workspace.*

[Features](#key-features) • [Tech Stack](#tech-stack) • [Quick Start](#quick-start-commands) • [How to Use](#how-to-use) • [How to Update](#how-to-update--maintain) • [Roadmap](#project-plan-beta-go-live--roadmap)

</div>

---

> [!IMPORTANT]
> **Authorized Use Only:** Optimus Watcher is built for defensive security research, education, and authorized testing. Active replay (**HTTP Repeater**) is strictly gated by registered origin/path scopes and **must only be used against targets you own or have explicit permission to test**.

> [!NOTE]
> **Privacy by Default (Local-Only Mode):** External Threat Intelligence (`UrlhausProvider`) and Cloud AI (`OpenAiCompatibleProvider`) are **disabled by default**. Cookie values are always masked (`[MASKED]`), sensitive headers are stripped, and secrets (JWTs, Bearer tokens, API keys, passwords) are redacted before any AI preview or export.

---

## Key Features

- **Live Browser & Multi-Tab Inspection**: Real Chromium tabs in Electron (`WebContentsView`) with `contextIsolation`, `sandbox: true`, and strict TLS validation (`rejectUnauthorized: true`).
- **Passive Security Engine**: Evaluates URLs, TLS certificates, HTTP response headers, `Set-Cookie` attributes, and JS signals into deterministic findings and a heuristic Hygiene Score.
- **Smart Address Bar**: Suggests URLs while typing and defaults bare hostnames to `https://<host>.com` (preserving `localhost`, IP addresses, and explicit TLDs).
- **Scope-Gated HTTP Repeater & History**: Manual HTTP request replay (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `HEAD`, `OPTIONS`) enforced by main-process scope registration, SSRF IP blocking, 128 KB response truncation, and `Set-Cookie` masking.
- **Offline Security Tools**:
  - **Decoder / Encoder**: Base64, URL, HTML, Hex, and SHA-256 (100% local).
  - **JWT Analyzer**: Offline header/payload decoding and claim hygiene checks (`alg: none`, expiry, missing `exp`).
- **AI Security Assistant**: Deterministic offline explanations by default; optional **Cloud Opt-In** gated by explicit user approval and secret redaction.
- **Threat Intelligence**: Local indicator matching (`LocalIndicatorProvider`) plus opt-in `UrlhausProvider`.
- **Guided Labs & Learn Hub**: Interactive checklists for OWASP Juice Shop, DVWA, and WebGoat (with scoped `allowPrivate` lab support), tutorials, tab guide, and an interactive product tour.
- **Research Projects & Exports**: Pinned redacted evidence, investigation notes, false-positive filtering, JSON export, Bug-Bounty & Standard HTML reports, and Electron PDF export.

---

## Tech Stack

| Layer | Technologies |
|---|---|
| **Monorepo & Tooling** | `pnpm@9.15.4` workspaces, TypeScript `5.7.3`, Node.js `>=20`, Vitest `3.0.5` |
| **Desktop UI** | React, TypeScript, Vite `6.4.6`, Tailwind CSS, `lucide-react` |
| **Desktop Shell (Primary)** | Electron `35.0.0` (`WebContentsView`, `safeStorage` DPAPI encryption, `electron-builder` NSIS) |
| **Desktop Shell (Native C++)** | Windows CEF C++ / CMake host (`apps/desktop/cef-host`) |
| **Standalone Web Server** | Node.js HTTP server (`apps/web/server.mjs`) with loopback token auth (`X-Optimus-Token`) |
| **Mobile (Android)** | Kotlin + Jetpack Compose + Mozilla GeckoView (`apps/android`) |
| **Core Packages** | `@optimus-watcher/security-engine`, `ai-assistant`, `report-generator`, `storage` (`node:sqlite`), `threat-intelligence`, `connectors`, `shared-types` |

---

## Quick Start Commands

### Prerequisites
- **Node.js** `>= 20.0.0`
- **pnpm** `9.15.4` (`corepack enable`)

### 1. Install, Test & Build
```powershell
# Install workspace dependencies
pnpm install

# Run all unit & integration tests (73 tests)
pnpm -r test

# Typecheck all packages & UI
pnpm -r typecheck

# Build all packages & production UI bundle
pnpm -r build
```

### 2. Run the App
```powershell
# Launch Desktop App (Electron + real Chromium WebContentsView)
pnpm start:desktop

# Launch UI in Vite Dev Mode
pnpm dev:ui

# Launch Standalone Web Server (requires `pnpm -r build` first; opens at http://127.0.0.1:4173)
node apps/web/server.mjs
```

### 3. Package Installers & Bundles
```powershell
# Build Windows NSIS installer (.exe in apps/desktop/electron/dist-installer/)
pnpm --filter @optimus-watcher/desktop-electron dist:win

# Bundle security-engine for Android GeckoView
pnpm bundle:android
```

> [!WARNING]
> **Windows SmartScreen Notice:** Because `signExecutable` is currently `false` in `apps/desktop/electron/package.json`, unsigned `.exe` builds will trigger a Windows SmartScreen prompt on first launch (*More info → Run anyway*). Add a code-signing certificate before wide public distribution.

---

## Security & Privacy Guarantees

- **Strict TLS**: `rejectUnauthorized: true` and Electron `certificate-error` always reject untrusted certificates.
- **No Raw Credential Storage**: Cookie values, `Authorization`, `Set-Cookie`, and `Proxy-Authorization` headers are stripped or masked at capture time.
- **SSRF Protection**: Blocks loopback, RFC1918, link-local (`169.254.0.0/16`), CGNAT, and IPv4-mapped IPv6 targets unless explicitly enabled for a local **Labs** scope.
- **IPC Isolation**: Content `WebContentsView` instances run sandboxed with `preload: undefined`; main-process IPC validates `event.sender` and `mainFrame`.

---

## Monorepo Structure

```text
optimus-watcher/
├── apps/
│   ├── desktop/
│   │   ├── electron/        # Electron main/preload + NSIS Windows installer config
│   │   ├── ui/              # React + Vite UI + liveInspector.mjs (SSRF/scope/TLS engine)
│   │   └── cef-host/        # Windows C++ CEF host
│   ├── web/                 # Standalone Node web server (server.mjs)
│   └── android/             # Android Kotlin + GeckoView app
├── packages/
│   ├── shared-types/        # Shared TypeScript interfaces & IPC contracts
│   ├── security-engine/     # URL, TLS, header, cookie, JWT, JS & risk analyzers
│   ├── ai-assistant/        # Secret redaction, local explainer & OpenAI-compatible client
│   ├── threat-intelligence/ # LocalIndicatorProvider & UrlhausProvider
│   ├── connectors/          # OWASP ZAP scope validator & SentinelSIEM sanitized event sender
│   ├── report-generator/    # XSS-safe HTML report generator (Standard & Bug-Bounty)
│   └── storage/             # ResearchRepository + SqliteResearchRepository (node:sqlite)
├── database/                # schema.sql & SQLite migrations
├── docs/                    # QA_TEST_REPORT.md, BUG_REPORT.md, TEST_CASES.md, security & privacy docs
└── scripts/                 # CLI, icon generation & helper scripts
```

---

## How to Use

1. **Inspect a Target**: Type a domain or URL in the top address bar (e.g., `example` auto-completes to `https://example.com`) and click **Scan Live**.
2. **Review Findings**: Inspect **Security Overview**, **TLS & Certificates**, **HTTP Inspector**, **Security Headers**, **Cookie Analyzer**, and **Findings**.
3. **Manual Replay**: In **HTTP Repeater**, click **Authorize Scope** for an origin/path first, then send manual requests.
4. **Practice Locally**: Use **Labs** to create a scoped `allowPrivate` session for local OWASP Juice Shop, DVWA, or WebGoat instances.
5. **Export Reports**: In **Research Projects**, pin redacted evidence, add notes, and export **HTML** (Standard or Bug-Bounty), **JSON**, or **PDF** (Electron).

---

## How to Update & Maintain

```powershell
# Update dependencies across all workspace packages
pnpm update -r

# Re-verify everything after any change
pnpm -r test
pnpm -r typecheck
pnpm -r build
```

- **UI or Inspector Changes**: Edit `apps/desktop/ui/src/App.tsx` or `apps/desktop/ui/liveInspector.mjs`, then run `pnpm --filter @optimus-watcher/desktop-ui test` and `build`.
- **Security Rules**: Update analyzers in `packages/security-engine/src/` and add tests in `packages/security-engine/src/__tests__/`.
- **Database Migrations**: Add incremental SQL files in `database/migrations/` and keep `packages/storage/src/sqlite-repository.ts` aligned.
- **Release Versioning**: Bump `"version"` in root `package.json` and `apps/desktop/electron/package.json`, run `pnpm -r build`, and rebuild the Windows installer (`dist:win`).

---

## Project Plan: Beta, Go-Live & Roadmap

| Phase | Milestone | Key Actions |
|---|---|---|
| **Phase 1** | **Beta Testing (`v0.1.0-beta`)** | Push to GitHub, publish `Optimus Watcher Setup 0.1.0.exe` + SHA-256 on GitHub Releases, test with 10–20 security learners & devs. |
| **Phase 2** | **Public Go-Live (`v0.1.0`)** | Add `LICENSE` & `SECURITY.md`, launch 1-page landing site, share demo videos on GitHub, Reddit (`r/netsec`, `r/bugbounty`), Hacker News (`Show HN`), and YouTube. |
| **Phase 3** | **Post-Launch (`v0.2.0+`)** | Wire `SqliteResearchRepository` into Electron main process, code-sign Windows installer, add optional OWASP ZAP daemon execution, expand Labs. |
