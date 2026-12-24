import { afterEach, describe, expect, it, vi } from "vitest";
import type { AuthorizedScope, SecurityFinding } from "@optimus-watcher/shared-types";
import { buildSentinelSiemPreview, isUrlInScope, sendToSentinelSiem, validateAuthorizedZapRequest } from "../index.js";

afterEach(() => {
  vi.unstubAllGlobals();
});

const sampleFinding: SecurityFinding = {
  id: "f-siem-1",
  url: "https://lab.example",
  category: "http_metadata",
  title: "Observed Authorization: Bearer secret123",
  description: "Cookie: sid=topsecret",
  severity: "medium",
  riskScore: 15,
  confidence: "high",
  limitations: "Passive check",
  evidence: [],
  recommendation: "Review config",
  ruleId: "HDR-001",
  ruleVersion: "0.1.0",
  observedAt: "2026-12-20T00:00:00Z"
};

const labScope: AuthorizedScope = {
  id: "scope-1",
  origin: "https://lab.example",
  pathPrefix: "/api",
  allowPrivate: false
};

describe("Pro Connectors (ZAP & SentinelSIEM)", () => {
  it("enforces exact origin, path-segment boundary, scheme, port, and no userinfo", () => {
    expect(isUrlInScope("https://lab.example/api", labScope)).toBe(true);
    expect(isUrlInScope("https://lab.example/api/", labScope)).toBe(true);
    expect(isUrlInScope("https://lab.example/api/v1/users", labScope)).toBe(true);

    // Bypass attempts must all fail
    expect(isUrlInScope("https://lab.example.evil.com/api", labScope)).toBe(false);
    expect(isUrlInScope("https://lab.example/api2/users", labScope)).toBe(false);
    expect(isUrlInScope("http://lab.example/api", labScope)).toBe(false);
    expect(isUrlInScope("https://lab.example:8443/api", labScope)).toBe(false);
    expect(isUrlInScope("https://user:pass@lab.example/api", labScope)).toBe(false);
    expect(isUrlInScope("file:///etc/passwd", labScope)).toBe(false);
    expect(isUrlInScope("javascript:alert(1)", labScope)).toBe(false);
  });

  it("blocks OWASP ZAP without a valid registered scope or out-of-scope target", () => {
    expect(
      validateAuthorizedZapRequest({
        targetUrl: "https://lab.example/api/users",
        scope: { ...labScope, id: "" }
      }).accepted
    ).toBe(false);

    expect(
      validateAuthorizedZapRequest({
        targetUrl: "https://lab.example.evil.com/api/users",
        scope: labScope
      }).accepted
    ).toBe(false);

    expect(
      validateAuthorizedZapRequest({
        targetUrl: "https://lab.example/api/users",
        scope: labScope
      }).accepted
    ).toBe(true);
  });

  it("redacts secrets in SentinelSIEM preview and requires approval", async () => {
    const preview = buildSentinelSiemPreview(sampleFinding);
    expect(JSON.stringify(preview)).not.toContain("secret123");
    expect(JSON.stringify(preview)).not.toContain("topsecret");

    const blocked = await sendToSentinelSiem(sampleFinding, {
      endpointUrl: "https://siem.example/ingest",
      userApprovedTransfer: false
    });
    expect(blocked.sent).toBe(false);
  });

  it("handles mocked SentinelSIEM HTTP 200 and HTTP 500 responses", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce({ ok: true, status: 200 })
      .mockResolvedValueOnce({ ok: false, status: 500 });
    vi.stubGlobal("fetch", fetchMock);

    const okRes = await sendToSentinelSiem(sampleFinding, {
      endpointUrl: "https://siem.example/ingest",
      userApprovedTransfer: true,
      apiKey: "siem-key"
    });
    expect(okRes.sent).toBe(true);

    const errRes = await sendToSentinelSiem(sampleFinding, {
      endpointUrl: "https://siem.example/ingest",
      userApprovedTransfer: true
    });
    expect(errRes.sent).toBe(false);
    expect(errRes.reason).toContain("500");
  });
});
