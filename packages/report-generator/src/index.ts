import type { PinnedEvidence, ResearchProject, SecurityFinding, Severity } from "@optimus-watcher/shared-types";

export type ReportTemplate = "standard" | "bug_bounty";

export interface ReportOptions {
  template?: ReportTemplate;
  pinnedEvidence?: PinnedEvidence[];
  toolVersion?: string;
}

export function escapeHtml(text: string): string {
  return String(text)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/**
 * Returns the normalized URL only if its scheme is http: or https:.
 * Rejects javascript:, data:, vbscript:, file:, and malformed URLs.
 */
export function sanitizeHttpLink(rawUrl: string): string | null {
  try {
    const parsed = new URL(String(rawUrl).trim());
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return null;
    }
    return parsed.toString();
  } catch {
    return null;
  }
}

function renderSafeUrl(rawUrl: string): string {
  const safe = sanitizeHttpLink(rawUrl);
  if (!safe) {
    return `<span>${escapeHtml(rawUrl)}</span>`;
  }
  return `<a href="${escapeHtml(safe)}" rel="noopener noreferrer">${escapeHtml(rawUrl)}</a>`;
}

function renderStandardFinding(f: SecurityFinding): string {
  const evidenceHtml = f.evidence.length
    ? `<ul class="ev-list">${f.evidence
        .map(
          (ev) =>
            `<li><strong>${escapeHtml(ev.type)}</strong> (${escapeHtml(ev.source)}): ${escapeHtml(ev.description)}${
              ev.value ? ` — <code>${escapeHtml(ev.value)}</code>` : ""
            }</li>`
        )
        .join("")}</ul>`
    : "";
  return `
      <article class="finding sev-${escapeHtml(f.severity)}">
        <div class="f-head">
          <h3>${escapeHtml(f.title)}</h3>
          <span class="badge">${escapeHtml(f.severity.toUpperCase())}</span>
        </div>
        <p class="f-meta"><strong>URL:</strong> ${renderSafeUrl(f.url)} &bull; <strong>Rule:</strong> ${escapeHtml(f.ruleId)} (v${escapeHtml(f.ruleVersion)}) &bull; <strong>Confidence:</strong> ${escapeHtml(f.confidence)} &bull; <strong>Observed:</strong> ${escapeHtml(f.observedAt)}</p>
        <p>${escapeHtml(f.description)}</p>
        ${evidenceHtml}
        <p><strong>Recommendation:</strong> ${escapeHtml(f.recommendation)}</p>
        <p class="limitations"><strong>Limitations:</strong> ${escapeHtml(f.limitations)}</p>
      </article>`;
}

function renderBugBountyFinding(f: SecurityFinding): string {
  const evidenceHtml = f.evidence.length
    ? `<ul class="ev-list">${f.evidence
        .map(
          (ev) =>
            `<li><strong>${escapeHtml(ev.type)}</strong> (${escapeHtml(ev.source)}): ${escapeHtml(ev.description)}${
              ev.value ? ` — <code>${escapeHtml(ev.value)}</code>` : ""
            }</li>`
        )
        .join("")}</ul>`
    : `<p class="limitations">No raw evidence items attached.</p>`;

  return `
      <article class="finding sev-${escapeHtml(f.severity)}">
        <div class="f-head">
          <h3>${escapeHtml(f.title)}</h3>
          <span class="badge">${escapeHtml(f.severity.toUpperCase())}</span>
        </div>
        <p class="f-meta"><strong>Target:</strong> ${renderSafeUrl(f.url)} &bull; <strong>Rule:</strong> ${escapeHtml(f.ruleId)} (v${escapeHtml(f.ruleVersion)}) &bull; <strong>Observed:</strong> ${escapeHtml(f.observedAt)}</p>
        <h4>Summary</h4>
        <p>${escapeHtml(f.description)}</p>
        <h4>Steps to Reproduce</h4>
        <ol class="ev-list">
          <li>Open ${renderSafeUrl(f.url)} in Optimus Watcher (authorized scope).</li>
          <li>Observe passive metadata for rule <code>${escapeHtml(f.ruleId)}</code>.</li>
          <li>Review the recorded evidence below.</li>
        </ol>
        <h4>Impact</h4>
        <p>Potential ${escapeHtml(f.severity)} configuration-hygiene impact. Confidence: ${escapeHtml(f.confidence)}. ${escapeHtml(f.limitations)}</p>
        <h4>Evidence</h4>
        ${evidenceHtml}
        <h4>Recommendation</h4>
        <p>${escapeHtml(f.recommendation)}</p>
      </article>`;
}

function renderPinnedEvidenceSection(items: PinnedEvidence[]): string {
  if (!items || items.length === 0) return "";
  const list = items
    .map(
      (item) => `
      <article class="finding">
        <div class="f-head">
          <h3>[${escapeHtml(item.kind.toUpperCase())}] ${escapeHtml(item.label)}</h3>
          <span class="badge">PINNED</span>
        </div>
        <p class="f-meta"><strong>URL:</strong> ${renderSafeUrl(item.url)} &bull; <strong>Pinned:</strong> ${escapeHtml(item.timestamp)}</p>
        <pre class="snippet">${escapeHtml(item.redactedSnippet)}</pre>
      </article>`
    )
    .join("\n");

  return `
  <section>
    <h2>Pinned Evidence (Redacted at Write Time)</h2>
    ${list}
  </section>`;
}

export function generateHtmlReport(
  project: ResearchProject,
  findings: SecurityFinding[],
  toolVersionOrOptions: string | ReportOptions = "0.1.0"
): string {
  const opts: ReportOptions =
    typeof toolVersionOrOptions === "string"
      ? { toolVersion: toolVersionOrOptions, template: "standard", pinnedEvidence: [] }
      : {
          toolVersion: toolVersionOrOptions.toolVersion ?? "0.1.0",
          template: toolVersionOrOptions.template ?? "standard",
          pinnedEvidence: toolVersionOrOptions.pinnedEvidence ?? []
        };

  const activeFindings = findings.filter((f) => !f.falsePositive);
  const excludedCount = findings.length - activeFindings.length;
  const counts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of activeFindings) counts[f.severity] += 1;

  const rawRisk = Math.min(100, activeFindings.reduce((acc, f) => acc + f.riskScore, 0));
  const hygieneScore = Math.max(0, 100 - rawRisk);

  const rows = activeFindings
    .map((f) => (opts.template === "bug_bounty" ? renderBugBountyFinding(f) : renderStandardFinding(f)))
    .join("\n");

  const pinnedSection = renderPinnedEvidenceSection(opts.pinnedEvidence ?? []);
  const templateLabel = opts.template === "bug_bounty" ? "Bug-Bounty Template" : "Standard Template";

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>Optimus Watcher Report — ${escapeHtml(project.name)}</title>
  <style>
    @page { size: A4; margin: 16mm; }
    * { box-sizing: border-box; }
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 2rem auto; max-width: 900px; padding: 0 1rem; color: #0f172a; line-height: 1.5; }
    header { background: linear-gradient(135deg, #070d1d, #0f172a); color: #f8fafc; padding: 1.5rem 2rem; border-radius: 10px; margin-bottom: 1.5rem; }
    header h1 { margin: 0 0 0.4rem 0; font-size: 1.5rem; color: #67e8f9; }
    .meta { color: #cbd5e1; font-size: 0.85rem; margin-top: 0.5rem; }
    .kpis { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin-bottom: 1.25rem; }
    .kpi { border: 1px solid #cbd5e1; border-radius: 8px; padding: 0.75rem 1rem; background: #f8fafc; }
    .kpi .v { font-size: 1.35rem; font-weight: 700; color: #0f172a; }
    .kpi .k { font-size: 0.72rem; text-transform: uppercase; color: #64748b; }
    .finding { border: 1px solid #cbd5e1; border-left: 4px solid #0891b2; border-radius: 8px; padding: 1rem; margin-bottom: 0.9rem; page-break-inside: avoid; }
    .sev-critical { border-left-color: #e11d48; }
    .sev-high { border-left-color: #ea580c; }
    .sev-medium { border-left-color: #d97706; }
    .f-head { display: flex; justify-content: space-between; align-items: center; gap: 8px; }
    .f-head h3 { margin: 0; font-size: 1rem; }
    h4 { margin: 0.75rem 0 0.25rem 0; font-size: 0.85rem; text-transform: uppercase; letter-spacing: 0.04em; color: #0e7490; }
    .badge { font-size: 0.7rem; font-weight: 700; padding: 2px 8px; border-radius: 999px; background: #e2e8f0; color: #0f172a; }
    .f-meta { color: #475569; font-size: 0.8rem; margin: 0.4rem 0; }
    .ev-list { font-size: 0.82rem; background: #f8fafc; border-radius: 6px; padding: 0.5rem 1.4rem; margin: 0.5rem 0; }
    .snippet { background: #0f172a; color: #e2e8f0; padding: 0.65rem 0.8rem; border-radius: 6px; font-size: 0.78rem; white-space: pre-wrap; word-break: break-word; }
    code { font-family: Consolas, monospace; background: #e2e8f0; padding: 1px 4px; border-radius: 3px; font-size: 0.8em; }
    a { color: #0369a1; }
    .limitations { color: #64748b; font-size: 0.82rem; margin-bottom: 0; }
    @media print { body { margin: 0; max-width: none; } }
  </style>
</head>
<body>
  <header>
    <h1>Optimus Watcher Security Research Report</h1>
    <p><strong>Project:</strong> ${escapeHtml(project.name)} &bull; <strong>Format:</strong> ${escapeHtml(templateLabel)}</p>
    <p>${escapeHtml(project.description)}</p>
    <p class="meta">Tool v${escapeHtml(opts.toolVersion || "0.1.0")} &bull; Generated: ${escapeHtml(new Date().toISOString())} &bull; Scope: ${escapeHtml(project.authorizedScopeNote || "Not specified")}</p>
  </header>
  <section class="kpis">
    <div class="kpi"><div class="v">${hygieneScore} / 100</div><div class="k">Hygiene Score (Heuristic)</div></div>
    <div class="kpi"><div class="v">${activeFindings.length}</div><div class="k">Active Findings</div></div>
    <div class="kpi"><div class="v">${excludedCount}</div><div class="k">Excluded False Positives</div></div>
    <div class="kpi"><div class="v">${(opts.pinnedEvidence ?? []).length}</div><div class="k">Pinned Evidence</div></div>
  </section>
  <section>
    <h2>Methodology &amp; Limitations</h2>
    <p>Passive browser-observed metadata analysis. The Configuration Hygiene Score is a product heuristic (higher = stronger observed baseline) and is <strong>not a CVSS score</strong>, security certification, or proof of exploitability. Missing signals do not confirm vulnerabilities.</p>
  </section>
  <section>
    <h2>Findings</h2>
    ${rows || "<p>No active findings recorded.</p>"}
  </section>
  ${pinnedSection}
</body>
</html>`;
}
