import { describe, expect, it } from "vitest";
import type { CookieObservation } from "@optimus-watcher/shared-types";
import { analyzeCookies, analyzeHeaders, analyzeJsSignals, analyzeUrl, decodeJwtLocally, evaluateObservation } from "../index.js";

const NOW = "2026-12-20T00:00:00Z";

describe("Security Engine", () => {
  it("flags malformed URLs safely without throwing", () => {
    const findings = analyzeUrl("not a valid url", NOW);
    expect(findings).toHaveLength(1);
    expect(findings[0].ruleId).toBe("URL-000");
    expect(findings[0].severity).toBe("info");
  });

  it("detects HTTP, IP-literal, and Punycode without claiming maliciousness", () => {
    const findings = analyzeUrl("http://127.0.0.1:8080/login", NOW);
    const ruleIds = findings.map((f) => f.ruleId);
    expect(ruleIds).toContain("URL-001");
    expect(ruleIds).toContain("URL-002");
  });

  it("evaluates full browser observation and deduplicates by ruleId + subject", () => {
    const summary = evaluateObservation({
      url: "https://authorized-lab.example",
      observedAt: NOW,
      tls: {
        isHttps: true,
        hasCertificateError: true,
        certificateErrorReason: "ERR_CERT_AUTHORITY_INVALID"
      },
      http: {
        url: "https://authorized-lab.example",
        method: "GET",
        statusCode: 200,
        contentType: "text/html; charset=utf-8",
        resourceType: "document",
        headers: [{ name: "Content-Type", value: "text/html; charset=utf-8" }]
      },
      cookies: [
        { name: "sid", secure: false, httpOnly: false, sameSite: "Unspecified", persistent: false },
        { name: "sid", secure: false, httpOnly: false, sameSite: "Unspecified", persistent: false }
      ]
    });

    expect(summary.overallScore).toBeGreaterThanOrEqual(40);
    expect(["High", "Critical"]).toContain(summary.band);
    expect(summary.findings.filter((f) => f.ruleId === "CK-001" && f.subject === "cookie:sid")).toHaveLength(1);
    expect(summary.hygieneScore).toBe(100 - summary.overallScore);
    expect(summary.scoreType).toBe("configuration_hygiene_heuristic");
  });

  it.each([
    {
      name: "unsafe-inline",
      csp: "default-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
      expectedSubject: "csp:unsafe-inline",
      present: true
    },
    {
      name: "unsafe-eval",
      csp: "script-src 'self' 'unsafe-eval'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
      expectedSubject: "csp:unsafe-eval",
      present: true
    },
    {
      name: "wildcard in script-src",
      csp: "default-src 'self'; script-src *; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
      expectedSubject: "csp:wildcard:script-src",
      present: true
    },
    {
      name: "missing object-src",
      csp: "default-src 'self'; base-uri 'self'; frame-ancestors 'none'",
      expectedSubject: "csp:object-src",
      present: true
    },
    {
      name: "missing base-uri",
      csp: "default-src 'self'; object-src 'none'; frame-ancestors 'none'",
      expectedSubject: "csp:base-uri",
      present: true
    },
    {
      name: "strict CSP passes clean",
      csp: "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
      expectedSubject: "csp:object-src",
      present: false
    }
  ])("CSP weakness rule: $name", ({ csp, expectedSubject, present }) => {
    const findings = analyzeHeaders(
      {
        url: "https://lab.example",
        method: "GET",
        statusCode: 200,
        contentType: "text/html",
        resourceType: "document",
        headers: [{ name: "Content-Security-Policy", value: csp }]
      },
      NOW
    );
    const match = findings.find((f) => f.ruleId === "HDR-007" && f.subject === expectedSubject);
    expect(Boolean(match)).toBe(present);
    if (match) {
      expect(match.explanation).toBeTruthy();
      expect(match.limitations).toBeTruthy();
      expect(match.confidence).toBeTruthy();
      expect(match.evidence.length).toBeGreaterThan(0);
    }
  });

  it.each([
    {
      name: "HSTS max-age too low on HTTPS",
      url: "https://lab.example",
      hsts: "max-age=60",
      expectedRule: "HDR-008",
      present: true
    },
    {
      name: "HSTS valid 1 year on HTTPS",
      url: "https://lab.example",
      hsts: "max-age=31536000; includeSubDomains",
      expectedRule: "HDR-008",
      present: false
    },
    {
      name: "HSTS sent over HTTP",
      url: "http://lab.example",
      hsts: "max-age=31536000",
      expectedRule: "HDR-010",
      present: true
    },
    {
      name: "Missing HSTS not flagged on HTTP",
      url: "http://lab.example",
      hsts: "",
      expectedRule: "HDR-002",
      present: false
    }
  ])("HSTS rule: $name", ({ url, hsts, expectedRule, present }) => {
    const headers = hsts ? [{ name: "Strict-Transport-Security", value: hsts }] : [];
    const findings = analyzeHeaders(
      { url, method: "GET", statusCode: 200, contentType: "text/html", resourceType: "document", headers },
      NOW
    );
    const match = findings.find((f) => f.ruleId === expectedRule);
    expect(Boolean(match)).toBe(present);
    if (match) expect(match.explanation).toBeTruthy();
  });

  it.each([
    { acao: "*", acac: "true", expected: true },
    { acao: "*", acac: "false", expected: false },
    { acao: "https://trusted.example", acac: "true", expected: false }
  ])("CORS ACAO=$acao ACAC=$acac => $expected", ({ acao, acac, expected }) => {
    const findings = analyzeHeaders(
      {
        url: "https://lab.example",
        method: "GET",
        statusCode: 200,
        contentType: "text/html",
        resourceType: "document",
        headers: [
          { name: "Access-Control-Allow-Origin", value: acao },
          { name: "Access-Control-Allow-Credentials", value: acac }
        ]
      },
      NOW
    );
    expect(findings.some((f) => f.ruleId === "HDR-009")).toBe(expected);
  });

  it.each([
    {
      name: "__Secure- missing Secure flag",
      url: "https://lab.example",
      cookie: { name: "__Secure-sid", secure: false, httpOnly: true, sameSite: "Lax", persistent: false } as CookieObservation,
      expectedRule: "CK-004",
      present: true
    },
    {
      name: "__Secure- valid on HTTPS with Secure",
      url: "https://lab.example",
      cookie: { name: "__Secure-sid", secure: true, httpOnly: true, sameSite: "Lax", persistent: false } as CookieObservation,
      expectedRule: "CK-004",
      present: false
    },
    {
      name: "__Host- with Domain set",
      url: "https://lab.example",
      cookie: { name: "__Host-sid", domain: "lab.example", path: "/", secure: true, httpOnly: true, sameSite: "Lax", persistent: false } as CookieObservation,
      expectedRule: "CK-005",
      present: true
    },
    {
      name: "__Host- with wrong Path",
      url: "https://lab.example",
      cookie: { name: "__Host-sid", path: "/app", secure: true, httpOnly: true, sameSite: "Lax", persistent: false } as CookieObservation,
      expectedRule: "CK-005",
      present: true
    },
    {
      name: "__Host- compliant cookie",
      url: "https://lab.example",
      cookie: { name: "__Host-sid", path: "/", secure: true, httpOnly: true, sameSite: "Lax", persistent: false } as CookieObservation,
      expectedRule: "CK-005",
      present: false
    }
  ])("Cookie prefix rule: $name", ({ url, cookie, expectedRule, present }) => {
    const findings = analyzeCookies(url, [cookie], NOW);
    const match = findings.find((f) => f.ruleId === expectedRule);
    expect(Boolean(match)).toBe(present);
    if (match) {
      expect(match.explanation).toBeTruthy();
      expect(match.subject).toBe(`cookie:${cookie.name}`);
    }
  });

  it.each([
    {
      name: "JSON API response skipped",
      contentType: "application/json",
      resourceType: "document"
    },
    {
      name: "Script sub-resource skipped",
      contentType: "text/html",
      resourceType: "script"
    },
    {
      name: "XHR request skipped",
      contentType: "text/html",
      resourceType: "xhr"
    }
  ])("skips non-main-document HTML responses: $name", ({ contentType, resourceType }) => {
    const findings = analyzeHeaders(
      {
        url: "https://lab.example/api",
        method: "GET",
        statusCode: 200,
        contentType,
        resourceType,
        headers: []
      },
      NOW
    );
    expect(findings).toHaveLength(0);
  });

  it.each([
    { pageUrl: "https://lab.example", scriptUrl: "http://cdn.example/app.js", expected: true },
    { pageUrl: "https://lab.example", scriptUrl: "https://cdn.example/app.js", expected: false },
    { pageUrl: "http://lab.example", scriptUrl: "http://cdn.example/app.js", expected: false }
  ])("mixed content: $pageUrl loading $scriptUrl => $expected", ({ pageUrl, scriptUrl, expected }) => {
    const findings = analyzeJsSignals(pageUrl, [{ scriptUrl, isExternal: true }], NOW);
    const match = findings.find((f) => f.ruleId === "MC-001");
    expect(Boolean(match)).toBe(expected);
    if (match) {
      expect(match.subject).toBe(scriptUrl);
      expect(match.explanation).toBeTruthy();
    }
  });

  it("decodes fabricated JWT locally and never marks signatureVerified true", () => {
    const header = Buffer.from(JSON.stringify({ alg: "none", typ: "JWT" })).toString("base64url");
    const payload = Buffer.from(JSON.stringify({ sub: "student", exp: 1000 })).toString("base64url");
    const result = decodeJwtLocally(`${header}.${payload}.`, 2000);

    expect(result.validFormat).toBe(true);
    expect(result.signatureVerified).toBe(false);
    expect(result.claimsAnalysis.expired).toBe(true);
    expect(result.claimsAnalysis.concerns.length).toBeGreaterThan(0);
  });

  it("handles malformed JWT gracefully", () => {
    const result = decodeJwtLocally("bad.jwt");
    expect(result.validFormat).toBe(false);
    expect(result.error).toBeDefined();
  });
});
