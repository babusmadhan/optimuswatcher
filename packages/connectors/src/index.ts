import type { AuthorizedScope, SecurityFinding } from "@optimus-watcher/shared-types";
import { redactSensitiveText } from "@optimus-watcher/ai-assistant";

export interface ZapScanRequest {
  targetUrl: string;
  scope: AuthorizedScope;
}

export interface ZapScanResult {
  accepted: boolean;
  reason: string;
}

/**
 * Strict origin + path-segment scope matcher.
 * Rejects userinfo, non-http(s) schemes, origin/port/scheme mismatches,
 * and non-segment path prefix matches (e.g. /api vs /api2).
 */
export function isUrlInScope(targetUrl: string, scope: AuthorizedScope | null | undefined): boolean {
  if (!targetUrl || !scope || !scope.origin) return false;
  let target: URL;
  let scopeOriginUrl: URL;
  try {
    target = new URL(targetUrl);
    scopeOriginUrl = new URL(scope.origin);
  } catch {
    return false;
  }

  if (target.protocol !== "http:" && target.protocol !== "https:") return false;
  if (scopeOriginUrl.protocol !== "http:" && scopeOriginUrl.protocol !== "https:") return false;
  if (target.username || target.password) return false;
  if (scopeOriginUrl.username || scopeOriginUrl.password) return false;

  if (target.origin !== scopeOriginUrl.origin) return false;

  const rawPrefix = (scope.pathPrefix || "/").trim();
  if (rawPrefix === "/" || rawPrefix === "") return true;

  const normalizedPrefix = rawPrefix.startsWith("/") ? rawPrefix : `/${rawPrefix}`;
  const cleanPrefix = normalizedPrefix.length > 1 && normalizedPrefix.endsWith("/")
    ? normalizedPrefix.slice(0, -1)
    : normalizedPrefix;

  return target.pathname === cleanPrefix || target.pathname.startsWith(`${cleanPrefix}/`);
}

/**
 * Scope-gated OWASP ZAP active scan trigger.
 * Requires a structured AuthorizedScope created by user action.
 */
export function validateAuthorizedZapRequest(req: ZapScanRequest): ZapScanResult {
  if (!req.scope || !req.scope.id) {
    return { accepted: false, reason: "Active testing blocked: valid registered scope is required." };
  }
  if (!isUrlInScope(req.targetUrl, req.scope)) {
    return { accepted: false, reason: "Active testing blocked: target URL is outside the authorized scope." };
  }
  return { accepted: true, reason: "Authorized scope verified." };
}

export interface SentinelSiemEvent {
  eventType: "optimus_watcher_finding";
  findingId: string;
  url: string;
  category: string;
  severity: string;
  title: string;
  ruleId: string;
  ruleVersion: string;
  observedAt: string;
  sanitizedSummary: string;
}

export function buildSentinelSiemPreview(finding: SecurityFinding): SentinelSiemEvent {
  return {
    eventType: "optimus_watcher_finding",
    findingId: finding.id,
    url: finding.url,
    category: finding.category,
    severity: finding.severity,
    title: redactSensitiveText(finding.title),
    ruleId: finding.ruleId,
    ruleVersion: finding.ruleVersion,
    observedAt: finding.observedAt,
    sanitizedSummary: redactSensitiveText(finding.description)
  };
}

export async function sendToSentinelSiem(
  finding: SecurityFinding,
  options: { endpointUrl: string; userApprovedTransfer: boolean; apiKey?: string }
): Promise<{ sent: boolean; reason: string; preview: SentinelSiemEvent }> {
  const preview = buildSentinelSiemPreview(finding);
  if (!options.userApprovedTransfer) {
    return { sent: false, reason: "Transfer blocked: explicit user approval required.", preview };
  }
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  if (options.apiKey) {
    headers["Authorization"] = `Bearer ${options.apiKey}`;
  }
  const res = await fetch(options.endpointUrl, {
    method: "POST",
    headers,
    body: JSON.stringify(preview)
  });
  if (!res.ok) {
    return { sent: false, reason: `SentinelSIEM returned HTTP ${res.status}`, preview };
  }
  return { sent: true, reason: "Sanitized finding transferred to SentinelSIEM.", preview };
}

