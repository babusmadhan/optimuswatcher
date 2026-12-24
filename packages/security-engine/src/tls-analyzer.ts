import type { SecurityFinding, TlsObservation } from "@optimus-watcher/shared-types";
import { RULE_VERSION } from "./url-analyzer.js";

export function analyzeTls(url: string, tls: TlsObservation | undefined, observedAt: string): SecurityFinding[] {
  if (!tls) return [];
  const findings: SecurityFinding[] = [];

  if (!tls.isHttps) {
    return findings;
  }

  if (tls.hasCertificateError) {
    findings.push({
      id: `tls-cert-error-${url}`,
      url,
      category: "tls_certificate",
      title: "Browser-reported TLS certificate error",
      description: "The browser engine reported a TLS/certificate validation error for this connection.",
      severity: "high",
      riskScore: 40,
      confidence: "high",
      limitations: "Reflects browser trust store evaluation; self-signed lab certs will trigger this.",
      evidence: [
        {
          type: "tls_error",
          description: "Browser certificate error",
          value: tls.certificateErrorReason ?? "Untrusted or invalid certificate",
          source: "browser"
        }
      ],
      recommendation: "Configure a valid, trusted TLS certificate matching the target hostname.",
      ruleId: "TLS-001",
      ruleVersion: RULE_VERSION,
      observedAt
    });
  }

  if (tls.hostnameMatches === false) {
    findings.push({
      id: `tls-hostname-mismatch-${url}`,
      url,
      category: "tls_certificate",
      title: "TLS certificate hostname mismatch",
      description: "The observed certificate subject/SAN does not match the requested hostname.",
      severity: "high",
      riskScore: 40,
      confidence: "high",
      limitations: "Observed from browser connection metadata.",
      evidence: [
        { type: "tls_subject", description: "Certificate subject", value: tls.subject ?? "unknown", source: "browser" }
      ],
      recommendation: "Issue a certificate whose Subject Alternative Name (SAN) covers the target hostname.",
      ruleId: "TLS-002",
      ruleVersion: RULE_VERSION,
      observedAt
    });
  }

  return findings;
}

