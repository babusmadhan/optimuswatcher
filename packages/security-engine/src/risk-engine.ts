import type { BrowserObservation, RiskSummary, SecurityFinding, Severity } from "@optimus-watcher/shared-types";
import { analyzeUrl, RULE_VERSION } from "./url-analyzer.js";
import { analyzeTls } from "./tls-analyzer.js";
import { analyzeHeaders } from "./header-analyzer.js";
import { analyzeCookies } from "./cookie-analyzer.js";
import { analyzeJsSignals } from "./js-signal-analyzer.js";

function computeBand(score: number): RiskSummary["band"] {
  if (score >= 70) return "Critical";
  if (score >= 40) return "High";
  if (score >= 20) return "Moderate";
  return "Low";
}

export function evaluateObservation(observation: BrowserObservation): RiskSummary {
  const rawFindings: SecurityFinding[] = [
    ...analyzeUrl(observation.url, observation.observedAt),
    ...analyzeTls(observation.url, observation.tls, observation.observedAt),
    ...analyzeHeaders(observation.http, observation.observedAt),
    ...analyzeCookies(observation.url, observation.cookies, observation.observedAt),
    ...analyzeJsSignals(observation.url, observation.scripts, observation.observedAt)
  ];

  // Deduplicate by ruleId + subject (falling back to url) to avoid double-counting
  const seen = new Set<string>();
  const findings: SecurityFinding[] = [];
  for (const f of rawFindings) {
    const key = `${f.ruleId}:${f.subject ?? f.url}`;
    if (!seen.has(key)) {
      seen.add(key);
      findings.push(f);
    }
  }

  const rawScore = findings.reduce((acc, f) => acc + (f.falsePositive ? 0 : f.riskScore), 0);
  const overallScore = Math.min(100, rawScore);

  const countsBySeverity: Record<Severity, number> = {
    info: 0,
    low: 0,
    medium: 0,
    high: 0,
    critical: 0
  };
  for (const f of findings) {
    countsBySeverity[f.severity] += 1;
  }

  return {
    overallScore,
    hygieneScore: Math.max(0, 100 - overallScore),
    scoreType: "configuration_hygiene_heuristic",
    band: computeBand(overallScore),
    countsBySeverity,
    findings,
    ruleSetVersion: RULE_VERSION,
    evaluatedAt: new Date().toISOString()
  };
}

