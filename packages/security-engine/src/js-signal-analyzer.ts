import type { ScriptSignalObservation, SecurityFinding } from "@optimus-watcher/shared-types";
import { RULE_VERSION } from "./url-analyzer.js";

const RISKY_SINK_PATTERNS: Array<{ pattern: RegExp; label: string }> = [
  { pattern: /\beval\s*\(/, label: "eval()" },
  { pattern: /\bnew\s+Function\s*\(/, label: "new Function()" },
  { pattern: /\.innerHTML\s*=/, label: "innerHTML assignment" },
  { pattern: /\bdocument\.write\s*\(/, label: "document.write()" }
];

export function analyzeJsSignals(
  url: string,
  scripts: ScriptSignalObservation[] | undefined,
  observedAt: string
): SecurityFinding[] {
  if (!scripts || scripts.length === 0) return [];
  const findings: SecurityFinding[] = [];
  const isHttpsPage = url.toLowerCase().startsWith("https://");

  for (const script of scripts) {
    // MC-001: Mixed Content (HTTP script on HTTPS page)
    if (isHttpsPage && script.scriptUrl && script.scriptUrl.toLowerCase().startsWith("http://")) {
      findings.push({
        id: `mixed-content-${script.scriptUrl}`,
        url,
        subject: script.scriptUrl,
        category: "js_signals",
        title: "Mixed content: HTTPS page references HTTP script",
        description: `The HTTPS page references an unencrypted script resource: ${script.scriptUrl}.`,
        explanation:
          "Loading plain HTTP JavaScript inside an HTTPS page weakens the entire page's security because a network attacker could alter the script in transit. Modern browsers usually block active mixed content.",
        severity: "high",
        riskScore: 20,
        confidence: "high",
        limitations: "Only detects script URLs explicitly observed in metadata; does not inspect dynamic runtime fetches.",
        evidence: [
          {
            type: "mixed_content_resource",
            description: "HTTP script URL observed on HTTPS page",
            value: script.scriptUrl,
            source: "browser"
          }
        ],
        recommendation: "Serve the referenced script over HTTPS and consider adding upgrade-insecure-requests to CSP.",
        ruleId: "MC-001",
        ruleVersion: RULE_VERSION,
        observedAt
      });
    }

    if (!script.inlineSnippet) continue;
    for (const sink of RISKY_SINK_PATTERNS) {
      if (sink.pattern.test(script.inlineSnippet)) {
        findings.push({
          id: `js-sink-${sink.label}-${url}`,
          url,
          subject: `js:${sink.label}`,
          category: "js_signals",
          title: `Static JS pattern observed: ${sink.label}`,
          description: `Static inspection matched ${sink.label}, which can pose XSS risks if fed untrusted input.`,
          explanation:
            `Functions like ${sink.label} can execute or insert raw HTML/code. They are only dangerous if untrusted user input reaches them, so treat this as a spot to review manually.`,
          severity: "low",
          riskScore: 10,
          confidence: "low",
          limitations: "Static pattern matching does not trace data flow or confirm exploitability.",
          evidence: [{ type: "js_pattern", description: `Matched ${sink.label}`, source: "local_rule" }],
          recommendation: "Prefer safe DOM APIs (e.g., textContent) and avoid dynamic code evaluation.",
          ruleId: "JS-001",
          ruleVersion: RULE_VERSION,
          observedAt
        });
      }
    }
  }

  return findings;
}
