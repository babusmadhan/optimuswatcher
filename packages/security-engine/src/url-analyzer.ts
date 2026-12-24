import type { SecurityFinding } from "@optimus-watcher/shared-types";

export const RULE_VERSION = "0.1.0";

export function normalizeUrl(rawUrl: string): string | null {
  try {
    const parsed = new URL(rawUrl.trim());
    parsed.hash = "";
    return parsed.toString();
  } catch {
    return null;
  }
}

function isIpLiteral(hostname: string): boolean {
  const ipv4 = /^(?:\d{1,3}\.){3}\d{1,3}$/;
  const ipv6 = /^\[.*:.*\]$/;
  return ipv4.test(hostname) || ipv6.test(hostname);
}

export function analyzeUrl(rawUrl: string, observedAt: string): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    findings.push({
      id: `url-invalid-${Date.now()}`,
      url: rawUrl,
      category: "url_analysis",
      title: "Malformed URL input",
      description: "The provided URL could not be parsed according to standard URL syntax.",
      severity: "info",
      riskScore: 0,
      confidence: "high",
      limitations: "Cannot inspect scheme or hostname of an unparseable URL.",
      evidence: [{ type: "raw_input", description: "Failed URL parsing", value: rawUrl, source: "local_rule" }],
      recommendation: "Verify the URL syntax includes a valid scheme (e.g., https://) and hostname.",
      ruleId: "URL-000",
      ruleVersion: RULE_VERSION,
      observedAt
    });
    return findings;
  }

  const host = parsed.hostname.toLowerCase();

  if (parsed.protocol === "http:") {
    findings.push({
      id: `url-http-${host}`,
      url: parsed.toString(),
      category: "url_analysis",
      title: "Unencrypted HTTP scheme observed",
      description: "The URL uses plaintext HTTP instead of HTTPS.",
      severity: "medium",
      riskScore: 20,
      confidence: "high",
      limitations: "Local lab environments may intentionally use HTTP.",
      evidence: [{ type: "scheme", description: "URL scheme", value: parsed.protocol, source: "browser" }],
      recommendation: "Serve the site over HTTPS with a valid TLS certificate.",
      ruleId: "URL-001",
      ruleVersion: RULE_VERSION,
      observedAt
    });
  }

  if (isIpLiteral(host)) {
    findings.push({
      id: `url-ip-${host}`,
      url: parsed.toString(),
      category: "url_analysis",
      title: "IP-literal hostname observed",
      description: "The URL targets a direct IP address rather than a domain name.",
      severity: "low",
      riskScore: 15,
      confidence: "medium",
      limitations: "Direct IP usage is common in local labs and internal tooling; not malicious by itself.",
      evidence: [{ type: "hostname", description: "IP-literal host", value: host, source: "local_rule" }],
      recommendation: "Verify whether direct IP access is expected for this authorized target.",
      ruleId: "URL-002",
      ruleVersion: RULE_VERSION,
      observedAt
    });
  }

  if (host.includes("xn--")) {
    findings.push({
      id: `url-punycode-${host}`,
      url: parsed.toString(),
      category: "url_analysis",
      title: "Punycode / IDN domain detected",
      description: "The hostname contains Punycode (xn--), which can be legitimate internationalization or a homograph indicator.",
      severity: "low",
      riskScore: 15,
      confidence: "medium",
      limitations: "Punycode alone does not prove homograph spoofing.",
      evidence: [{ type: "hostname", description: "Punycode label", value: host, source: "local_rule" }],
      recommendation: "Verify the rendered Unicode domain against the expected organization domain.",
      ruleId: "URL-003",
      ruleVersion: RULE_VERSION,
      observedAt
    });
  }

  if (parsed.username || parsed.password) {
    findings.push({
      id: `url-userinfo-${host}`,
      url: `${parsed.protocol}//${parsed.host}${parsed.pathname}`,
      category: "url_analysis",
      title: "Credentials or userinfo present in URL",
      description: "The URL contains embedded userinfo (@) syntax, which is deprecated and often used in deceptive links.",
      severity: "medium",
      riskScore: 15,
      confidence: "high",
      limitations: "Userinfo values are redacted and not stored.",
      evidence: [{ type: "url_structure", description: "Userinfo delimiter '@' detected in authority", source: "local_rule" }],
      recommendation: "Remove embedded credentials from URLs and use standard authentication headers.",
      ruleId: "URL-004",
      ruleVersion: RULE_VERSION,
      observedAt
    });
  }

  return findings;
}

