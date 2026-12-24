import { describe, expect, it } from "vitest";
import type { SecurityFinding } from "@optimus-watcher/shared-types";
import { ResearchRepository } from "../index.js";

const validFinding: SecurityFinding = {
  id: "f-1",
  projectId: "p-1",
  url: "https://lab.example",
  category: "security_headers",
  title: "CSP missing",
  description: "No CSP header",
  severity: "medium",
  riskScore: 10,
  confidence: "medium",
  limitations: "Passive check",
  evidence: [{ type: "header", description: "CSP absent", source: "browser" }],
  recommendation: "Add CSP",
  ruleId: "HDR-001",
  ruleVersion: "0.1.0",
  observedAt: "2026-12-20T00:00:00Z"
};

describe("ResearchRepository (Storage & Data Minimization)", () => {
  it("stores projects, findings, false positives, and supports export/deletion", () => {
    const repo = new ResearchRepository();
    repo.createProject({
      id: "p-1",
      name: "Lab",
      description: "Test",
      createdAt: "2026-12-20T00:00:00Z",
      updatedAt: "2026-12-20T00:00:00Z"
    });
    repo.saveFinding(validFinding);
    repo.setFalsePositive("f-1", true);

    const exported = repo.exportAll();
    expect(exported.projects).toHaveLength(1);
    expect(exported.findings[0].falsePositive).toBe(true);

    repo.clearAllResearchData();
    expect(repo.exportAll().findings).toHaveLength(0);
  });

  it("blocks saving findings in private browsing and rejects raw tokens in evidence", () => {
    const repo = new ResearchRepository();
    expect(repo.saveFinding(validFinding, { isPrivateBrowsing: true })).toBeNull();

    expect(() =>
      repo.saveFinding({
        ...validFinding,
        id: "f-bad",
        evidence: [{ type: "token", description: "Authorization: Bearer secret123", source: "browser" }]
      })
    ).toThrow(/Data minimization violation/);
  });

  it("pins evidence with write-time redaction and respects private browsing", () => {
    const repo = new ResearchRepository();
    expect(
      repo.pinEvidence(
        {
          id: "pin-priv",
          projectId: "p-1",
          kind: "header",
          label: "Authorization",
          url: "https://lab.example",
          snippet: "Authorization: Bearer topsecret"
        },
        { isPrivateBrowsing: true }
      )
    ).toBeNull();

    const pinned = repo.pinEvidence({
      id: "pin-1",
      projectId: "p-1",
      kind: "header",
      label: "Sensitive Header",
      url: "https://lab.example/login?token=abc12345",
      snippet: "Authorization: Bearer supersecret123 Set-Cookie: sid=rawcookie ghp_1234567890abcdefghijklmnop"
    });

    expect(pinned).not.toBeNull();
    expect(pinned!.redactedSnippet).not.toContain("supersecret123");
    expect(pinned!.redactedSnippet).not.toContain("rawcookie");
    expect(pinned!.redactedSnippet).not.toContain("ghp_1234567890abcdefghijklmnop");
    expect(pinned!.url).not.toContain("abc12345");
    expect(repo.listPinnedEvidence("p-1")).toHaveLength(1);
    expect(repo.exportAll().pinnedEvidence).toHaveLength(1);

    expect(repo.removePinnedEvidence("pin-1")).toBe(true);
    expect(repo.listPinnedEvidence("p-1")).toHaveLength(0);
  });
});
