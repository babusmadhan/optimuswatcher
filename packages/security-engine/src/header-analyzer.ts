import type { HttpObservation, SecurityFinding } from "@optimus-watcher/shared-types";
import { RULE_VERSION } from "./url-analyzer.js";

interface HeaderRule {
  headerName: string;
  httpsOnly?: boolean;
  ruleId: string;
  title: string;
  weight: number;
  explanation: string;
  recommendation: string;
}

const SECURITY_HEADER_RULES: HeaderRule[] = [
  {
    headerName: "content-security-policy",
    ruleId: "HDR-001",
    title: "Content-Security-Policy header not observed",
    weight: 10,
    explanation:
      "CSP tells the browser which sources of scripts, styles, and media are allowed to run. Without it, a bug that lets someone inject HTML or JS is much easier to turn into XSS.",
    recommendation: "Define a Content-Security-Policy tailored to the application's trusted script and resource origins."
  },
  {
    headerName: "strict-transport-security",
    httpsOnly: true,
    ruleId: "HDR-002",
    title: "Strict-Transport-Security (HSTS) header not observed",
    weight: 10,
    explanation:
      "HSTS tells browsers to always connect to this site using HTTPS in the future, helping prevent downgrade attacks on public Wi-Fi or hostile networks.",
    recommendation: "Send Strict-Transport-Security on HTTPS responses (e.g., max-age=31536000; includeSubDomains)."
  },
  {
    headerName: "x-content-type-options",
    ruleId: "HDR-003",
    title: "X-Content-Type-Options header not observed",
    weight: 5,
    explanation:
      "Setting 'nosniff' stops browsers from guessing a file's type (for example, executing an uploaded text file as JavaScript).",
    recommendation: "Set X-Content-Type-Options: nosniff to prevent MIME-type sniffing."
  },
  {
    headerName: "referrer-policy",
    ruleId: "HDR-004",
    title: "Referrer-Policy header not observed",
    weight: 5,
    explanation:
      "Referrer-Policy controls how much of the current page's URL is shared when a user clicks a link to another site, preventing query tokens or private paths from leaking.",
    recommendation: "Set Referrer-Policy (e.g., strict-origin-when-cross-origin) to limit unintended URL leakage."
  },
  {
    headerName: "permissions-policy",
    ruleId: "HDR-005",
    title: "Permissions-Policy header not observed",
    weight: 5,
    explanation:
      "Permissions-Policy lets a site turn off powerful browser APIs (like camera, microphone, or location) that it does not need, shrinking the impact of embedded scripts.",
    recommendation: "Restrict powerful browser features (camera, microphone, geolocation) via Permissions-Policy."
  }
];

function isMainDocumentHtml(http: HttpObservation, headerMap: Map<string, string>): boolean {
  if (http.resourceType && http.resourceType !== "document") {
    return false;
  }
  const ct = (http.contentType ?? headerMap.get("content-type") ?? "").toLowerCase();
  if (ct && !ct.includes("text/html") && !ct.includes("application/xhtml+xml")) {
    return false;
  }
  return true;
}

function parseCspDirectives(csp: string): Map<string, string> {
  const map = new Map<string, string>();
  for (const part of csp.split(";")) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const spaceIdx = trimmed.search(/\s/);
    if (spaceIdx === -1) {
      map.set(trimmed.toLowerCase(), "");
    } else {
      const name = trimmed.slice(0, spaceIdx).toLowerCase();
      const val = trimmed.slice(spaceIdx + 1).trim();
      if (!map.has(name)) {
        map.set(name, val);
      }
    }
  }
  return map;
}

export function analyzeHeaders(http: HttpObservation | undefined, observedAt: string): SecurityFinding[] {
  if (!http) return [];
  const headerMap = new Map<string, string>();
  for (const h of http.headers) {
    headerMap.set(h.name.toLowerCase(), h.value);
  }

  // Analyze only main-document HTML responses
  if (!isMainDocumentHtml(http, headerMap)) {
    return [];
  }

  const findings: SecurityFinding[] = [];
  const isHttps = http.url.toLowerCase().startsWith("https://");

  for (const rule of SECURITY_HEADER_RULES) {
    if (rule.httpsOnly && !isHttps) continue;
    if (!headerMap.has(rule.headerName)) {
      findings.push({
        id: `hdr-missing-${rule.ruleId}-${http.url}`,
        url: http.url,
        subject: `header:${rule.headerName}`,
        category: "security_headers",
        title: rule.title,
        description: `The response (HTTP ${http.statusCode}) did not include ${rule.headerName}.`,
        explanation: rule.explanation,
        severity: rule.weight >= 10 ? "medium" : "low",
        riskScore: rule.weight,
        confidence: "medium",
        limitations: "Missing headers are configuration hygiene gaps, not proof of an exploitable vulnerability.",
        evidence: [
          {
            type: "response_header_absence",
            description: `Header '${rule.headerName}' absent in HTTP ${http.statusCode} response`,
            source: "browser"
          }
        ],
        recommendation: rule.recommendation,
        ruleId: rule.ruleId,
        ruleVersion: RULE_VERSION,
        observedAt
      });
    }
  }

  // HDR-006: Clickjacking / Frame Protection
  const csp = headerMap.get("content-security-policy") ?? "";
  const directives = csp ? parseCspDirectives(csp) : new Map<string, string>();
  const hasFrameAncestors = directives.has("frame-ancestors");
  const hasXfo = headerMap.has("x-frame-options");

  if (!hasFrameAncestors && !hasXfo) {
    findings.push({
      id: `hdr-frame-protection-${http.url}`,
      url: http.url,
      subject: "header:frame-protection",
      category: "security_headers",
      title: "Clickjacking / frame protection not observed",
      description: "Neither CSP frame-ancestors nor X-Frame-Options was observed in the response.",
      explanation:
        "Without frame protection, another website could place this page inside a hidden iframe and trick users into clicking buttons they did not intend to click (clickjacking).",
      severity: "low",
      riskScore: 5,
      confidence: "medium",
      limitations: "Some embeddable widgets intentionally allow framing.",
      evidence: [
        {
          type: "response_header_absence",
          description: "Missing CSP frame-ancestors and X-Frame-Options",
          source: "browser"
        }
      ],
      recommendation: "Add CSP frame-ancestors 'self' (or 'none') or X-Frame-Options: DENY/SAMEORIGIN.",
      ruleId: "HDR-006",
      ruleVersion: RULE_VERSION,
      observedAt
    });
  }

  // HDR-007: CSP Directive Weaknesses
  if (csp) {
    const cspWeaknesses: Array<{
      subject: string;
      title: string;
      explanation: string;
      evidenceDesc: string;
      recommendation: string;
    }> = [];

    const allValuesLower = csp.toLowerCase();
    if (allValuesLower.includes("'unsafe-inline'")) {
      cspWeaknesses.push({
        subject: "csp:unsafe-inline",
        title: "CSP allows 'unsafe-inline'",
        explanation:
          "Allowing 'unsafe-inline' lets inline <script> tags and event handlers run directly in the page, which removes CSP's strongest protection against XSS.",
        evidenceDesc: "CSP directive contains 'unsafe-inline'",
        recommendation: "Replace 'unsafe-inline' with per-request nonces or SHA-256 script/style hashes."
      });
    }

    if (allValuesLower.includes("'unsafe-eval'")) {
      cspWeaknesses.push({
        subject: "csp:unsafe-eval",
        title: "CSP allows 'unsafe-eval'",
        explanation:
          "Allowing 'unsafe-eval' lets JavaScript turn strings into executable code (via eval or new Function), increasing the impact of injection bugs.",
        evidenceDesc: "CSP directive contains 'unsafe-eval'",
        recommendation: "Remove 'unsafe-eval' and refactor code that dynamically evaluates strings."
      });
    }

    for (const dirName of ["default-src", "script-src", "style-src"]) {
      const val = directives.get(dirName);
      if (val && /(?:^|\s)\*(?:\s|$)/.test(val)) {
        cspWeaknesses.push({
          subject: `csp:wildcard:${dirName}`,
          title: `CSP ${dirName} uses wildcard '*'`,
          explanation:
            `A wildcard '*' in ${dirName} allows resources to be loaded from almost any website on the internet instead of only trusted domains.`,
          evidenceDesc: `CSP ${dirName} contains wildcard '*'`,
          recommendation: `Replace '*' in ${dirName} with explicit trusted origins.`
        });
      }
    }

    if (!directives.has("object-src")) {
      cspWeaknesses.push({
        subject: "csp:object-src",
        title: "CSP missing object-src directive",
        explanation:
          "Without object-src (for example, object-src 'none'), legacy plugin elements like <object> or <embed> may still be allowed to load untrusted content.",
        evidenceDesc: "CSP does not define object-src",
        recommendation: "Add object-src 'none' to your Content-Security-Policy."
      });
    }

    if (!directives.has("base-uri")) {
      cspWeaknesses.push({
        subject: "csp:base-uri",
        title: "CSP missing base-uri directive",
        explanation:
          "Without base-uri, an attacker who injects a <base> tag could redirect relative script or link URLs to a server they control.",
        evidenceDesc: "CSP does not define base-uri",
        recommendation: "Add base-uri 'self' (or 'none') to your Content-Security-Policy."
      });
    }

    for (const w of cspWeaknesses) {
      findings.push({
        id: `hdr-csp-${w.subject}-${http.url}`,
        url: http.url,
        subject: w.subject,
        category: "security_headers",
        title: w.title,
        description: `Content-Security-Policy weakness detected (${w.subject}).`,
        explanation: w.explanation,
        severity: "low",
        riskScore: 5,
        confidence: "medium",
        limitations: "Static CSP directive review does not evaluate whether nonces, hashes, or frameworks require specific exceptions.",
        evidence: [
          {
            type: "response_header_value",
            description: w.evidenceDesc,
            value: csp.slice(0, 200),
            source: "local_rule"
          }
        ],
        recommendation: w.recommendation,
        ruleId: "HDR-007",
        ruleVersion: RULE_VERSION,
        observedAt
      });
    }
  }

  // HDR-008 & HDR-010: HSTS Checks
  const hsts = headerMap.get("strict-transport-security");
  if (hsts) {
    if (!isHttps) {
      findings.push({
        id: `hdr-hsts-http-${http.url}`,
        url: http.url,
        subject: "header:strict-transport-security:http",
        category: "security_headers",
        title: "HSTS header sent over plaintext HTTP",
        description: "Strict-Transport-Security was observed on an unencrypted http:// response.",
        explanation:
          "Browsers ignore HSTS headers received over plain HTTP because an attacker could tamper with the response. HSTS only works when delivered over HTTPS.",
        severity: "low",
        riskScore: 5,
        confidence: "high",
        limitations: "Redirect HTTP requests to HTTPS and send HSTS only on HTTPS responses.",
        evidence: [
          { type: "response_header_value", description: "HSTS observed on http://", value: hsts, source: "browser" }
        ],
        recommendation: "Redirect HTTP to HTTPS and emit Strict-Transport-Security only on HTTPS responses.",
        ruleId: "HDR-010",
        ruleVersion: RULE_VERSION,
        observedAt
      });
    } else {
      const maxAgeMatch = hsts.toLowerCase().match(/max-age\s*=\s*(\d+)/);
      const maxAge = maxAgeMatch ? Number(maxAgeMatch[1]) : 0;
      const SIX_MONTHS_SECONDS = 15768000;
      if (!maxAgeMatch || maxAge < SIX_MONTHS_SECONDS) {
        findings.push({
          id: `hdr-weak-hsts-${http.url}`,
          url: http.url,
          subject: "header:strict-transport-security:max-age",
          category: "security_headers",
          title: "HSTS max-age is shorter than recommended (6 months)",
          description: `Observed Strict-Transport-Security max-age=${maxAge} seconds.`,
          explanation:
            "max-age controls how long a browser remembers to force HTTPS. A very short duration gives attackers more chances to downgrade returning users to HTTP.",
          severity: "low",
          riskScore: 5,
          confidence: "high",
          limitations: "Short max-age values are sometimes intentional during initial HTTPS rollout.",
          evidence: [
            { type: "response_header_value", description: "HSTS value", value: hsts, source: "browser" }
          ],
          recommendation: "Increase Strict-Transport-Security max-age to at least 15768000 (6 months) or 31536000 (1 year).",
          ruleId: "HDR-008",
          ruleVersion: RULE_VERSION,
          observedAt
        });
      }
    }
  }

  // HDR-009: Overly Permissive CORS with Credentials
  const acao = (headerMap.get("access-control-allow-origin") ?? "").trim();
  const acac = (headerMap.get("access-control-allow-credentials") ?? "").trim().toLowerCase();
  if (acao === "*" && acac === "true") {
    findings.push({
      id: `hdr-cors-wildcard-creds-${http.url}`,
      url: http.url,
      subject: "header:cors:wildcard-credentials",
      category: "security_headers",
      title: "CORS combines wildcard origin with Allow-Credentials",
      description: "Response includes Access-Control-Allow-Origin: * alongside Access-Control-Allow-Credentials: true.",
      explanation:
        "Combining '*' (allow any website) with Allow-Credentials: true (send cookies/auth) is forbidden by browsers and signals a misconfigured CORS policy that might later reflect arbitrary origins unsafely.",
      severity: "medium",
      riskScore: 15,
      confidence: "high",
      limitations: "Modern browsers block this specific header combination, though it indicates misconfigured CORS logic.",
      evidence: [
        { type: "response_header_value", description: "ACAO=* with ACAC=true", source: "browser" }
      ],
      recommendation: "Reflect only explicitly allowlisted origins when Access-Control-Allow-Credentials is true.",
      ruleId: "HDR-009",
      ruleVersion: RULE_VERSION,
      observedAt
    });
  }

  return findings;
}
