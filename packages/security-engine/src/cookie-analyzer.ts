import type { CookieObservation, SecurityFinding } from "@optimus-watcher/shared-types";
import { RULE_VERSION } from "./url-analyzer.js";

export function analyzeCookies(
  url: string,
  cookies: CookieObservation[] | undefined,
  observedAt: string
): SecurityFinding[] {
  if (!cookies || cookies.length === 0) return [];
  const findings: SecurityFinding[] = [];
  const isHttps = url.toLowerCase().startsWith("https://");

  for (const cookie of cookies) {
    const subject = `cookie:${cookie.name}`;

    if (isHttps && !cookie.secure) {
      findings.push({
        id: `cookie-secure-${cookie.name}-${url}`,
        url,
        subject,
        category: "cookies",
        title: `Cookie '${cookie.name}' missing Secure attribute`,
        description: "The cookie is set without the Secure flag, allowing transmission over unencrypted HTTP.",
        explanation:
          "The Secure flag ensures the browser only sends this cookie over HTTPS. Without it, a single accidental HTTP request could expose the cookie on the network.",
        severity: "medium",
        riskScore: 10,
        confidence: "high",
        limitations: "Cookie values are masked and never stored. Missing attributes are not proof of exploitability.",
        evidence: [
          { type: "cookie_attribute", description: `Cookie '${cookie.name}' Secure=false`, source: "browser" }
        ],
        recommendation: "Set the Secure attribute on cookies used on HTTPS sites.",
        ruleId: "CK-001",
        ruleVersion: RULE_VERSION,
        observedAt
      });
    }

    if (!cookie.httpOnly) {
      findings.push({
        id: `cookie-httponly-${cookie.name}-${url}`,
        url,
        subject,
        category: "cookies",
        title: `Cookie '${cookie.name}' missing HttpOnly attribute`,
        description: "The cookie is accessible to client-side JavaScript via document.cookie.",
        explanation:
          "HttpOnly hides the cookie from JavaScript. If an XSS bug ever happens on the page, HttpOnly stops scripts from simply reading and stealing this cookie.",
        severity: "low",
        riskScore: 5,
        confidence: "medium",
        limitations: "Non-session preference cookies may intentionally omit HttpOnly.",
        evidence: [
          { type: "cookie_attribute", description: `Cookie '${cookie.name}' HttpOnly=false`, source: "browser" }
        ],
        recommendation: "Set HttpOnly on session and authentication cookies.",
        ruleId: "CK-002",
        ruleVersion: RULE_VERSION,
        observedAt
      });
    }

    if (!cookie.sameSite || cookie.sameSite === "Unspecified" || (cookie.sameSite === "None" && !cookie.secure)) {
      findings.push({
        id: `cookie-samesite-${cookie.name}-${url}`,
        url,
        subject,
        category: "cookies",
        title: `Cookie '${cookie.name}' has weak or unspecified SameSite attribute`,
        description: "SameSite is missing or set to None without Secure.",
        explanation:
          "SameSite tells the browser whether to send this cookie when another website triggers a request. Setting Lax or Strict helps protect against Cross-Site Request Forgery (CSRF).",
        severity: "low",
        riskScore: 5,
        confidence: "medium",
        limitations: "Cross-site workflows may require SameSite=None; Secure.",
        evidence: [
          {
            type: "cookie_attribute",
            description: `Cookie '${cookie.name}' SameSite=${cookie.sameSite ?? "Unspecified"}`,
            source: "browser"
          }
        ],
        recommendation: "Set SameSite=Lax or SameSite=Strict where cross-site sending is unnecessary.",
        ruleId: "CK-003",
        ruleVersion: RULE_VERSION,
        observedAt
      });
    }

    // CK-004: __Secure- prefix violation
    if (cookie.name.startsWith("__Secure-") && (!isHttps || !cookie.secure)) {
      findings.push({
        id: `cookie-prefix-secure-${cookie.name}-${url}`,
        url,
        subject,
        category: "cookies",
        title: `Cookie '${cookie.name}' violates __Secure- prefix rules`,
        description: "Cookies starting with '__Secure-' must be set over HTTPS with the Secure attribute.",
        explanation:
          "The '__Secure-' cookie prefix is a browser safety promise that the cookie came from HTTPS and carries the Secure flag. Violating this causes modern browsers to reject the cookie.",
        severity: "medium",
        riskScore: 10,
        confidence: "high",
        limitations: "Observed strictly from cookie name and attribute metadata.",
        evidence: [
          {
            type: "cookie_prefix",
            description: `Name starts with '__Secure-' (isHttps=${isHttps}, secure=${cookie.secure})`,
            source: "local_rule"
          }
        ],
        recommendation: "Deliver '__Secure-' cookies exclusively over HTTPS and include the Secure attribute.",
        ruleId: "CK-004",
        ruleVersion: RULE_VERSION,
        observedAt
      });
    }

    // CK-005: __Host- prefix violation
    if (cookie.name.startsWith("__Host-")) {
      const violations: string[] = [];
      if (!isHttps) violations.push("not HTTPS");
      if (!cookie.secure) violations.push("missing Secure");
      if (cookie.domain) violations.push(`Domain attribute set (${cookie.domain})`);
      if (cookie.path !== "/") violations.push(`Path is '${cookie.path ?? ""}' instead of '/'`);

      if (violations.length > 0) {
        findings.push({
          id: `cookie-prefix-host-${cookie.name}-${url}`,
          url,
          subject,
          category: "cookies",
          title: `Cookie '${cookie.name}' violates __Host- prefix rules`,
          description: `Cookies starting with '__Host-' failed requirements: ${violations.join(", ")}.`,
          explanation:
            "The '__Host-' prefix locks a cookie to the exact host (no Domain attribute), full path (Path=/), HTTPS, and the Secure flag. This prevents subdomain cookie injection attacks.",
          severity: "medium",
          riskScore: 10,
          confidence: "high",
          limitations: "Observed strictly from cookie name and attribute metadata.",
          evidence: [
            {
              type: "cookie_prefix",
              description: `__Host- violations: ${violations.join(", ")}`,
              source: "local_rule"
            }
          ],
          recommendation: "Set '__Host-' cookies over HTTPS with Secure, Path=/, and omit the Domain attribute.",
          ruleId: "CK-005",
          ruleVersion: RULE_VERSION,
          observedAt
        });
      }
    }
  }

  return findings;
}
