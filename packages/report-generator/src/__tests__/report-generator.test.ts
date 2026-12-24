import { describe, expect, it } from "vitest";
import type { PinnedEvidence, ResearchProject, SecurityFinding } from "@optimus-watcher/shared-types";
import { generateHtmlReport, sanitizeHttpLink } from "../index.js";

const project: ResearchProject = {
  id: "proj-1",
  name: "Lab <script>alert(1)</script>",
  description: "Test report",
  createdAt: "2026-12-20T00:00:00Z",
  updatedAt: "2026-12-20T00:00:00Z"
};

const findings: SecurityFinding[] = [
  {
    id: "f-active",
    url: "https://lab.example",
    category: "security_headers",
    title: "CSP missing",
    description: "No CSP observed",
    severity: "medium",
    riskScore: 10,
    confidence: "medium",
    limitations: "Passive check only",
    evidence: [],
    recommendation: "Add CSP",
    ruleId: "HDR-001",
    ruleVersion: "0.1.0",
    observedAt: "2026-12-20T00:00:00Z",
    falsePositive: false
  },
  {
    id: "f-fp",
    url: "https://lab.example",
    category: "url_analysis",
    title: "False positive item",
    description: "Should be excluded",
    severity: "low",
    riskScore: 5,
    confidence: "low",
    limitations: "None",
    evidence: [],
    recommendation: "Ignore",
    ruleId: "URL-002",
    ruleVersion: "0.1.0",
    observedAt: "2026-12-20T00:00:00Z",
    falsePositive: true
  }
];

describe("Report Generator", () => {
  it("escapes HTML in project metadata and excludes false positives", () => {
    const html = generateHtmlReport(project, findings);
    expect(html).not.toContain("<script>alert(1)</script>");
    expect(html).toContain("&lt;script&gt;alert(1)&lt;/script&gt;");
    expect(html).toContain("CSP missing");
    expect(html).not.toContain("False positive item");
    expect(html).toContain("Methodology &amp; Limitations");
  });

  it("allows only http/https links and blocks javascript:/data:/file: URIs", () => {
    expect(sanitizeHttpLink("https://lab.example/path")).toBe("https://lab.example/path");
    expect(sanitizeHttpLink("http://lab.example")).toBe("http://lab.example/");
    expect(sanitizeHttpLink("javascript:alert(1)")).toBeNull();
    expect(sanitizeHttpLink("data:text/html,<script>alert(1)</script>")).toBeNull();
    expect(sanitizeHttpLink("file:///etc/passwd")).toBeNull();
  });

  it("escapes XSS payloads in url, description, evidence, and pinned evidence fields", () => {
    const xssFinding: SecurityFinding = {
      id: "f-xss",
      url: "javascript:alert('url')",
      category: "security_headers",
      title: "XSS test <svg onload=alert(1)>",
      description: "<img src=x onerror=alert('desc')>",
      severity: "high",
      riskScore: 20,
      confidence: "high",
      limitations: "<script>alert('lim')</script>",
      evidence: [
        {
          type: "header",
          description: "<script>alert('ev-desc')</script>",
          value: "\" onmouseover=\"alert('ev-val')",
          source: "browser"
        }
      ],
      recommendation: "<b>Fix</b>",
      ruleId: "HDR-001",
      ruleVersion: "0.1.0",
      observedAt: "2026-12-20T00:00:00Z"
    };

    const pinned: PinnedEvidence[] = [
      {
        id: "pin-xss",
        projectId: "proj-1",
        kind: "header",
        label: "<script>alert('pin')</script>",
        url: "data:text/html,<script>alert(2)</script>",
        timestamp: "2026-12-20T00:00:00Z",
        redactedSnippet: "<img src=x onerror=alert('snippet')>"
      }
    ];

    const html = generateHtmlReport(project, [xssFinding], {
      template: "bug_bounty",
      pinnedEvidence: pinned
    });

    // Bug-bounty template sections present
    expect(html).toContain("<h4>Summary</h4>");
    expect(html).toContain("<h4>Steps to Reproduce</h4>");
    expect(html).toContain("<h4>Impact</h4>");
    expect(html).toContain("<h4>Evidence</h4>");
    expect(html).toContain("<h4>Recommendation</h4>");
    expect(html).toContain("Pinned Evidence (Redacted at Write Time)");

    // Raw XSS payloads must never appear unescaped
    expect(html).not.toContain('href="javascript:');
    expect(html).not.toContain('href="data:');
    expect(html).not.toContain("<svg onload=alert(1)>");
    expect(html).not.toContain("<img src=x onerror=alert('desc')>");
    expect(html).not.toContain("<script>alert('ev-desc')</script>");
    expect(html).not.toContain('onmouseover="alert(\'ev-val\')"');
    expect(html).not.toContain("<img src=x onerror=alert('snippet')>");
    expect(html).not.toContain("<script>alert('pin')</script>");

    // Escaped forms must be present
    expect(html).toContain("&lt;img src=x onerror=alert(&#39;desc&#39;)&gt;");
    expect(html).toContain("&lt;script&gt;alert(&#39;ev-desc&#39;)&lt;/script&gt;");
    expect(html).toContain("&lt;img src=x onerror=alert(&#39;snippet&#39;)&gt;");
  });
});
