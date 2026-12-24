import { afterEach, describe, expect, it, vi } from "vitest";
import type { SecurityFinding } from "@optimus-watcher/shared-types";
import { buildSanitizedPayloadPreview, explainFindingWithCloudConsent, redactSensitiveText } from "../index.js";
import { OpenAiCompatibleProvider } from "../cloud-provider.js";

const sampleFinding: SecurityFinding = {
  id: "f-1",
  url: "https://lab.example",
  category: "http_metadata",
  title: "Header inspection",
  description: "Observed metadata",
  severity: "low",
  riskScore: 5,
  confidence: "medium",
  limitations: "Passive check only.",
  evidence: [
    {
      type: "header",
      description: "Authorization: Bearer supersecret123",
      value: "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig",
      source: "browser"
    }
  ],
  recommendation: "Review header configuration.",
  ruleId: "HDR-001",
  ruleVersion: "0.1.0",
  observedAt: "2026-12-20T00:00:00Z"
};

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("AI Assistant Redaction, Consent & Cloud Provider", () => {
  it("redacts Bearer, Basic, Set-Cookie, multiline headers, API keys, cloud keys, JSON secrets, and JWTs", () => {
    const text =
      "Authorization: Bearer abc12345\nAuthorization: Basic dXNlcjpwYXNz\nSet-Cookie: sid=rawcookie; HttpOnly\n" +
      "X-API-Key: myapikey99\nCookie: session=xyz\ntoken=secret99\n" +
      'ghp_1234567890abcdefghijklmnop AKIA1234567890ABCDEF sk-abcdefghijklmnopqrstuv {"password":"MyRealPassword!"}';
    const redacted = redactSensitiveText(text);
    for (const secret of [
      "abc12345",
      "dXNlcjpwYXNz",
      "rawcookie",
      "myapikey99",
      "session=xyz",
      "secret99",
      "ghp_1234567890abcdefghijklmnop",
      "AKIA1234567890ABCDEF",
      "sk-abcdefghijklmnopqrstuv",
      "MyRealPassword!"
    ]) {
      expect(redacted).not.toContain(secret);
    }
  });

  it("sanitizes outgoing payload previews", () => {
    const preview = buildSanitizedPayloadPreview(sampleFinding);
    const serialized = JSON.stringify(preview);
    expect(serialized).not.toContain("supersecret123");
    expect(serialized).not.toContain("eyJhbGciOiJIUzI1NiJ9");
  });

  it("never calls cloud provider without explicit user approval", async () => {
    let called = false;
    const res = await explainFindingWithCloudConsent(sampleFinding, {
      userApproved: false,
      provider: {
        name: "mock",
        async explain() {
          called = true;
          return "cloud";
        }
      }
    });
    expect(called).toBe(false);
    expect(res.source).toBe("local_deterministic");
    expect(res.aiGeneratedLabel).toBe(false);
  });

  it("falls back to local explanation when cloud AI returns empty output", async () => {
    const res = await explainFindingWithCloudConsent(sampleFinding, {
      userApproved: true,
      provider: {
        name: "mock-empty",
        async explain() {
          return "   ";
        }
      }
    });
    expect(res.source).toBe("local_deterministic");
    expect(res.aiGeneratedLabel).toBe(false);
  });

  it("OpenAiCompatibleProvider parses HTTP 200 and throws on HTTP 500", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => ({ choices: [{ message: { content: "Sanitized explanation" } }] })
      })
      .mockResolvedValueOnce({
        ok: false,
        status: 500
      });
    vi.stubGlobal("fetch", fetchMock);

    const provider = new OpenAiCompatibleProvider({
      endpointUrl: "https://ai.example/v1/chat/completions",
      apiKey: "test-key",
      model: "test-model"
    });

    const out = await provider.explain("sys", buildSanitizedPayloadPreview(sampleFinding));
    expect(out).toBe("Sanitized explanation");

    await expect(provider.explain("sys", buildSanitizedPayloadPreview(sampleFinding))).rejects.toThrow(/HTTP 500/);
  });
});
