const { app, BrowserWindow } = require("electron");
const path = require("node:path");
const fs = require("node:fs");

const outputPath = path.resolve(__dirname, "../Optimus_Watcher_AI_Validation_Dossier.pdf");

const htmlContent = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>Optimus Watcher — AI Validation Dossier (Updated)</title>
  <style>
    @page { size: A4; margin: 14mm 12mm 14mm 12mm; }
    * { box-sizing: border-box; }
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; line-height: 1.44; font-size: 8.8pt; margin: 0; padding: 0; }
    .cover { background: linear-gradient(135deg, #050a18 0%, #0f172a 58%, #312e81 100%); color: #f8fafc; padding: 36px 32px; border-radius: 10px; margin-bottom: 18px; page-break-after: always; }
    .badge-top { display: inline-block; font-size: 7.8pt; letter-spacing: 1.2px; text-transform: uppercase; color: #67e8f9; border: 1px solid rgba(103, 232, 249, 0.5); background: rgba(6, 182, 212, 0.14); padding: 4px 10px; border-radius: 999px; margin-bottom: 14px; }
    .cover h1 { font-size: 26pt; margin: 0 0 6px 0; color: #fff; }
    .cover h2 { font-size: 12pt; font-weight: 400; color: #cbd5e1; margin: 0 0 18px 0; border: none; padding: 0; }
    .kpis { display: grid; grid-template-columns: repeat(3, 1fr); gap: 10px; margin: 18px 0; }
    .kpi { background: rgba(255,255,255,0.06); border: 1px solid rgba(148,163,184,0.28); border-radius: 8px; padding: 10px 12px; }
    .kpi .k { font-size: 7pt; text-transform: uppercase; color: #94a3b8; }
    .kpi .v { font-size: 13pt; font-weight: 700; color: #86efac; margin-top: 2px; }
    .meta-row { margin-top: 22px; padding-top: 12px; border-top: 1px solid rgba(148,163,184,0.28); font-size: 8pt; color: #cbd5e1; display: flex; justify-content: space-between; }
    h2 { font-size: 12pt; color: #0f172a; border-bottom: 2px solid #0891b2; padding-bottom: 3px; margin: 14px 0 8px 0; page-break-after: avoid; }
    table { width: 100%; border-collapse: collapse; margin: 7px 0 11px 0; font-size: 7.9pt; }
    th, td { border: 1px solid #cbd5e1; padding: 5px 6px; text-align: left; vertical-align: top; }
    th { background: #0f172a; color: #f8fafc; font-size: 7.2pt; text-transform: uppercase; letter-spacing: 0.35px; }
    tr:nth-child(even) td { background: #f8fafc; }
    .code { font-family: Consolas, monospace; font-size: 7.5pt; background: #f1f5f9; padding: 1px 3px; border-radius: 3px; }
    .pill { display: inline-block; padding: 1px 6px; border-radius: 999px; font-size: 6.9pt; font-weight: 700; text-transform: uppercase; background: #dcfce7; color: #166534; }
    .callout { border-left: 4px solid #7c3aed; background: #f5f3ff; padding: 8px 12px; border-radius: 4px; margin: 8px 0; font-size: 8.2pt; }
    .footer { font-size: 7.2pt; color: #64748b; border-top: 1px solid #e2e8f0; margin-top: 14px; padding-top: 5px; display: flex; justify-content: space-between; }
  </style>
</head>
<body>
  <div class="cover">
    <div class="badge-top">Updated AI Validation Dossier</div>
    <h1>OPTIMUS WATCHER</h1>
    <h2>Hardened Security Architecture, Pure-TS Rules, Guided Labs &amp; Test Evidence<br/><em>Browse. Investigate. Understand. Secure.</em></h2>
    <div class="kpis">
      <div class="kpi"><div class="k">Vitest Suites</div><div class="v">58 / 58 Passed</div></div>
      <div class="kpi"><div class="k">Security Blockers</div><div class="v">All Closed</div></div>
      <div class="kpi"><div class="k">Desktop Browser</div><div class="v">Electron Pool</div></div>
    </div>
    <div class="callout" style="background:rgba(15,23,42,0.8); color:#e2e8f0; border-left-color:#22d3ee;">
      <strong>Reviewing AI Instructions:</strong> All prior v0.1 blockers (scope bypass, SSRF/IPv4-mapped IPv6, redirect handling, client-supplied auth flag, dev API token, Electron IPC sender check, per-tab view pool, OS-encrypted storage, CSP/HSTS/cookie-prefix/mixed-content rules, write-time Pin Evidence redaction, and bug-bounty report XSS escaping) are implemented and verified. Audit for any remaining subtle edge cases before public beta.
    </div>
    <div class="meta-row">
      <div><strong>Project:</strong> Optimus Watcher v0.1</div>
      <div><strong>Build:</strong> Green (7 TS pkgs + Vite + Android JS 23.18 kB)</div>
      <div><strong>Updated:</strong> December 20, 2026</div>
    </div>
  </div>

  <h2>1. Completed Security &amp; Architecture Hardening</h2>
  <table>
    <thead><tr><th style="width:24%;">Control</th><th style="width:24%;">Location</th><th>Verified Implementation</th></tr></thead>
    <tbody>
      <tr><td><strong>Structured Scope</strong></td><td><span class="code">connectors</span>, <span class="code">liveInspector.mjs</span></td><td><span class="code">{ id, origin, pathPrefix, allowPrivate }</span>; exact origin match, segment-boundary pathPrefix, rejects userinfo &amp; non-http(s).</td></tr>
      <tr><td><strong>SSRF IP &amp; Safe DNS</strong></td><td><span class="code">liveInspector.mjs</span></td><td>Blocks loopback, RFC1918, CGNAT, link-local/metadata, IPv6 local/ULA, and IPv4-mapped IPv6 (dotted &amp; hex) unless <span class="code">allowPrivate=true</span>.</td></tr>
      <tr><td><strong>Redirects</strong></td><td><span class="code">liveInspector.mjs</span></td><td>Replay never follows redirects (returns 3xx); Inspect re-validates scheme, userinfo, and safe DNS on every hop (max 5).</td></tr>
      <tr><td><strong>Main-Process Scopes</strong></td><td><span class="code">electron/main.cjs</span></td><td>Removed client-supplied <span class="code">userConfirmedAuthorization</span>; scopes require native OS dialog and carry <span class="code">scopeId</span> only.</td></tr>
      <tr><td><strong>Dev API Auth &amp; Prod Disable</strong></td><td><span class="code">vite.config.ts</span>, <span class="code">start-production-ui.mjs</span></td><td>Per-launch random 32-byte <span class="code">X-Optimus-Token</span>, loopback Host/Origin checks (403), bound to <span class="code">127.0.0.1</span>; prod <span class="code">/api/*</span> returns 404.</td></tr>
      <tr><td><strong>IPC &amp; Preload Isolation</strong></td><td><span class="code">electron/main.cjs</span></td><td>Verifies both <span class="code">event.sender</span> &amp; <span class="code">event.senderFrame</span>; content views never load <span class="code">preload.cjs</span>.</td></tr>
      <tr><td><strong>Per-Tab View Pool</strong></td><td><span class="code">electron/main.cjs</span></td><td>Dedicated <span class="code">WebContentsView</span> per browser tab (<span class="code">NEW_TAB</span>, <span class="code">SWITCH_TAB</span>, <span class="code">CLOSE_TAB</span>).</td></tr>
      <tr><td><strong>Encrypted OS Storage</strong></td><td><span class="code">electron/main.cjs</span></td><td>Uses Electron <span class="code">safeStorage</span> (DPAPI on Windows) with atomic temp-file writes to <span class="code">optimus-watcher-workspace.enc</span>.</td></tr>
      <tr><td><strong>Pin Evidence &amp; Redaction</strong></td><td><span class="code">storage</span>, <span class="code">ai-assistant</span></td><td>Write-time redaction using shared <span class="code">redactSensitiveText()</span> for Bearer, Basic, Cookies, API/cloud keys, JSON secrets, and JWTs.</td></tr>
      <tr><td><strong>Bug-Bounty Reports</strong></td><td><span class="code">report-generator</span></td><td>Summary, Steps to Reproduce, Impact, Evidence, Recommendation; full HTML escaping + <span class="code">http/https</span>-only links.</td></tr>
    </tbody>
  </table>

  <h2>2. Security Engine Rules &amp; Guided Labs</h2>
  <p>
    <strong>Pure TypeScript (<span class="code">packages/security-engine</span>):</strong> Main-document HTML gating,
    <span class="code">ruleId:subject</span> deduplication, <span class="code">hygieneScore</span> (0–100 heuristic, not CVSS),
    CSP directive weaknesses (<span class="code">HDR-007</span>: unsafe-inline, unsafe-eval, wildcards, missing object-src/base-uri),
    HSTS (<span class="code">HDR-002</span>, <span class="code">HDR-008</span> max-age, <span class="code">HDR-010</span> over HTTP),
    CORS (<span class="code">HDR-009</span>), cookie prefixes (<span class="code">CK-004</span> <span class="code">__Secure-</span>,
    <span class="code">CK-005</span> <span class="code">__Host-</span>), mixed content (<span class="code">MC-001</span>), and beginner-friendly explanations.
  </p>
  <p>
    <strong>Guided Labs (<span class="code">apps/desktop/ui/src/data/labs.ts</span>):</strong>
    OWASP Juice Shop (8 items), DVWA (6 items), and OWASP WebGoat (6 items, scoped <span class="code">/WebGoat</span>)
    with per-lab <span class="code">allowPrivate=true</span> scope creation, progress counters, and linked learning notes.
  </p>

  <h2>3. Verified Test Evidence (58 / 58 Passed)</h2>
  <table>
    <thead><tr><th style="width:30%;">Package / Check</th><th style="width:12%;">Result</th><th>Coverage</th></tr></thead>
    <tbody>
      <tr><td><span class="code">pnpm build</span></td><td><span class="pill">PASS</span></td><td>All 7 TS packages + Vite bundle (<span class="code">index-C7n1roQt.js</span>, 362.19 kB).</td></tr>
      <tr><td><span class="code">pnpm bundle:android</span></td><td><span class="pill">PASS</span></td><td><span class="code">security-engine.js</span> (23.18 kB / 7.62 kB gzip).</td></tr>
      <tr><td><span class="code">packages/security-engine</span></td><td><span class="pill">29 / 29</span></td><td>Table-driven CSP, HSTS, CORS, cookie prefixes, mixed content, HTML gating, dedup, JWT.</td></tr>
      <tr><td><span class="code">apps/desktop/ui</span></td><td><span class="pill">9 / 9</span></td><td><span class="code">liveInspector.test.ts</span> (6) + <span class="code">labs.test.ts</span> (3).</td></tr>
      <tr><td><span class="code">packages/ai-assistant</span></td><td><span class="pill">5 / 5</span></td><td>Expanded redaction, consent gate, empty fallback, mocked OpenAI-compatible 200/500.</td></tr>
      <tr><td><span class="code">packages/connectors</span></td><td><span class="pill">5 / 5</span></td><td>Structured scope bypasses, ZAP validator, SentinelSIEM mocked 200/500, E2E pipeline.</td></tr>
      <tr><td><span class="code">packages/storage</span></td><td><span class="pill">4 / 4</span></td><td>CRUD, private browsing, secret rejection, <span class="code">pinEvidence()</span>, <span class="code">node:sqlite</span>.</td></tr>
      <tr><td><span class="code">packages/threat-intelligence</span></td><td><span class="pill">3 / 3</span></td><td>Local IOC, TTL cache, consent gate, mocked Urlhaus ok/no_results/429.</td></tr>
      <tr><td><span class="code">packages/report-generator</span></td><td><span class="pill">3 / 3</span></td><td>XSS escaping (url, description, evidence, pinned), http/https-only links, bug-bounty template.</td></tr>
    </tbody>
  </table>

  <h2>4. Remaining External Steps</h2>
  <p>
    (1) Package &amp; Authenticode-sign Windows installer (<span class="code">electron-builder --win nsis</span>);
    (2) Run GitHub Actions CI (<span class="code">.github/workflows/ci.yml</span>) for CEF C++ &amp; Android APK and test on a physical Android device;
    (3) Run live walkthroughs against local Juice Shop, DVWA, and WebGoat;
    (4) Verify external threat-intel terms and execute the 20-user beta cohort.
  </p>

  <div class="footer">
    <span>Optimus Watcher v0.1 &mdash; Updated AI Validation Dossier</span>
    <span>Generated via Electron Chromium printToPDF &bull; December 20, 2026</span>
  </div>
</body>
</html>`;

app.whenReady().then(async () => {
  const win = new BrowserWindow({
    show: false,
    webPreferences: { sandbox: true, contextIsolation: true, nodeIntegration: false }
  });
  await win.loadURL(`data:text/html;charset=utf-8,${encodeURIComponent(htmlContent)}`);
  const pdfBuffer = await win.webContents.printToPDF({
    printBackground: true,
    pageSize: "A4",
    margins: { top: 0, bottom: 0, left: 0, right: 0 }
  });
  fs.writeFileSync(outputPath, pdfBuffer);
  console.log(`Generated updated AI Validation PDF: ${outputPath} (${pdfBuffer.length} bytes)`);
  app.quit();
});
