# Optimus Watcher

**Browse. Investigate. Understand. Secure.**  
**Publisher:** `madhanbabu` • **Version:** `0.1.0`

Optimus Watcher is a privacy-first, local-first cybersecurity browser and security research workspace. It combines a real Chromium desktop shell (Electron `WebContentsView`), a passive HTTP/TLS/header/cookie inspector, a scope-gated HTTP Repeater, offline JWT & Decoder tools, guided security labs, an AI security assistant with secret redaction, and HTML/PDF reporting.

---

## Key Features

- **Live Browser & Multi-Tab Inspection**: Real Chromium tabs in Electron (`WebContentsView`) with `contextIsolation`, `sandbox: true`, and strict TLS validation (`rejectUnauthorized: true`).
- **Passive Security Engine**: Evaluates URLs, TLS certificates, HTTP response headers, `Set-Cookie` attributes (with raw cookie values masked), and JS signals into deterministic findings and a heuristic Hygiene Score.
- **Address Bar Autocomplete & Normalization**: Suggests URLs while typing and defaults bare hostnames to `https://<host>.com` (preserving `localhost`, IPs, and explicit TLDs).
- **Scope-Gated HTTP Repeater & History**: Manual HTTP request replay (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `HEAD`, `OPTIONS`) enforced by main-process scope registration, SSRF IP blocking, 128 KB response truncation, and `Set-Cookie` masking.
- **Offline Tools**:
  - **Decoder / Encoder**: Base64, URL, HTML, Hex, and SHA-256 (100% local).
  - **JWT Analyzer**: Offline header/payload decoding and claim hygiene checks (`alg: none`, expiry, missing `exp`).
- **AI Security Assistant**: Deterministic offline explanations by default; optional **Cloud Opt-In** (`OpenAiCompatibleProvider`) gated by explicit user consent and automatic secret redaction (Bearer tokens, JWTs, API keys, cookies, passwords).
- **Threat Intelligence**: Local indicator matching (`LocalIndicatorProvider`) plus opt-in `UrlhausProvider`.
- **Guided Labs & Learn Hub**: Interactive checklists for OWASP Juice Shop, DVWA, and WebGoat (with scoped `allowPrivate` lab support), tutorials, tab guide, and an interactive product tour.
- **Research Projects & Exports**: Pinned redacted evidence, investigation notes, false-positive filtering, JSON export, Bug-Bounty & Standard HTML reports, and Electron PDF export.
- **Privacy by Default**: **Local-Only Mode** is enabled by default; workspace state is encrypted via OS DPAPI (`safeStorage`) in Electron or stored locally in the browser.

---

## Tech Stack Used

| Layer | Technologies |
|---|---|
| **Monorepo & Tooling** | `pnpm` workspaces (`pnpm@9.15.4`), TypeScript `5.7.3`, Node.js `>=20`, Vitest `3.0.5` |
| **Desktop UI** | React, TypeScript, Vite `6.4.6`, Tailwind CSS, `lucide-react` |
| **Desktop Shell (Primary)** | Electron `35.0.0` (`WebContentsView`, `safeStorage` DPAPI encryption, `electron-builder` NSIS) |
| **Desktop Shell (Native C++)** | Windows CEF C++ / CMake host (`apps/desktop/cef-host`) |
| **Standalone Web Server** | Node.js HTTP server (`apps/web/server.mjs`) with loopback token auth (`X-Optimus-Token`) |
| **Mobile (Android)** | Kotlin + Jetpack Compose + Mozilla GeckoView (`apps/android`) |
| **Core Packages** | `@optimus-watcher/security-engine`, `ai-assistant`, `report-generator`, `storage` (`node:sqlite`), `threat-intelligence`, `connectors`, `shared-types` |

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

### 1. Prerequisites
- **Node.js** `>= 20.0.0`
- **pnpm** `9.15.4` (`corepack enable`)

### 2. Install, Test & Build
```powershell
pnpm install
pnpm -r test
pnpm -r typecheck
pnpm -r build
```

### 3. Run the Application

- **Desktop App (Electron + Chromium)**:
  ```powershell
  pnpm start:desktop
  ```
- **Development UI (Vite Dev Server)**:
  ```powershell
  pnpm dev:ui
  ```
- **Standalone Web Server** (after `pnpm -r build`):
  ```powershell
  node apps/web/server.mjs
  ```
  Opens at `http://127.0.0.1:4173`.
- **Build Windows Installer (`.exe`)**:
  ```powershell
  pnpm --filter @optimus-watcher/desktop-electron dist:win
  ```
  Output is generated in `apps/desktop/electron/dist-installer/`.
- **Bundle Security Engine for Android**:
  ```powershell
  pnpm bundle:android
  ```

### 4. Basic Workflow
1. **Inspect a Target**: Type a domain or URL in the top address bar (e.g., `example` auto-completes to `https://example.com`) and click **Scan Live**.
2. **Review Findings**: Check **Security Overview**, **TLS & Certificates**, **HTTP Inspector**, **Security Headers**, **Cookie Analyzer**, and **Findings**.
3. **Manual Replay**: In **HTTP Repeater**, authorize a target origin/path scope first, then send manual requests.
4. **Practice Locally**: Use **Labs** to spin up a scoped `allowPrivate` lab session for local Juice Shop, DVWA, or WebGoat instances.
5. **Export Reports**: In **Research Projects**, pin redacted evidence, add notes, and export **HTML** (Standard or Bug-Bounty), **JSON**, or **PDF** (Electron).

---

## How to Update & Maintain

- **Update UI or Inspection Logic**: Edit `apps/desktop/ui/src/App.tsx` or `apps/desktop/ui/liveInspector.mjs`, then run `pnpm --filter @optimus-watcher/desktop-ui test` and `pnpm --filter @optimus-watcher/desktop-ui build`.
- **Add/Modify Security Rules**: Update analyzers in `packages/security-engine/src/`, add unit tests in `packages/security-engine/src/__tests__/`, and run `pnpm --filter @optimus-watcher/security-engine build`.
- **Update Dependencies**:
  ```powershell
  pnpm update -r
  pnpm -r test
  pnpm -r typecheck
  pnpm -r build
  ```
- **Database Schema Updates**: Add incremental SQL migrations in `database/migrations/` and keep `packages/storage/src/sqlite-repository.ts` aligned.
- **Release Versioning**: Bump `"version"` in root `package.json` and `apps/desktop/electron/package.json`, rebuild with `pnpm -r build`, and regenerate the installer with `pnpm --filter @optimus-watcher/desktop-electron dist:win`.

---

## Project Plan: Beta Testing, Go-Live & Roadmap

### Phase 1: Beta Testing (`v0.1.0-beta`)
- Publish source to GitHub and upload `Optimus Watcher Setup 0.1.0.exe` + SHA-256 checksum to **GitHub Releases**.
- Onboard 10–20 beta testers (security learners, web developers, QA testers) to test **Scan Live**, **HTTP Repeater**, **Labs**, and **HTML/PDF Exports** on Windows.
- Collect feedback on network/proxy edge cases, SmartScreen warnings (until code-signing is added), and UX friction.

### Phase 2: Public Go-Live (`v0.1.0`)
- Add `LICENSE` (e.g., MIT/Apache-2.0) and `SECURITY.md`.
- Ship a 1-page landing site (GitHub Pages / Cloudflare Pages) with feature highlights, screenshots, and direct download links.
- Share launch demos on GitHub (`awesome-security`, `awesome-appsec`), Reddit (`r/netsec`, `r/bugbounty`, `r/webdev`), Hacker News (`Show HN`), Dev.to, and short YouTube walkthroughs.

### Phase 3: Post-Launch Roadmap (`v0.2.0+`)
- Wire `SqliteResearchRepository` directly into Electron main process for large project/finding histories.
- Code-sign the Windows NSIS installer to eliminate SmartScreen prompts.
- Add optional OWASP ZAP daemon integration behind the existing scope gate.
- Expand **Learn** & **Labs** with additional interactive security challenges.
#   o p t i m u s w a t c h e r  
 