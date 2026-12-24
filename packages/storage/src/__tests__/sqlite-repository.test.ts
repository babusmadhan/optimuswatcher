import { describe, expect, it } from "vitest";
import type { SecurityFinding } from "@optimus-watcher/shared-types";
import { SqliteResearchRepository } from "../sqlite-repository.js";

const finding: SecurityFinding = {
  id: "sql-f-1",
  projectId: "sql-p-1",
  url: "https://lab.example",
  category: "security_headers",
  title: "CSP missing",
  description: "No CSP observed",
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

describe("SqliteResearchRepository (node:sqlite)", () => {
  it("persists projects and findings in SQLite and enforces data minimization", () => {
    const repo = new SqliteResearchRepository(":memory:");
    repo.createProject({
      id: "sql-p-1",
      name: "SQLite Lab",
      description: "Real SQLite test",
      createdAt: "2026-12-20T00:00:00Z",
      updatedAt: "2026-12-20T00:00:00Z"
    });

    expect(repo.saveFinding(finding)).toBe(true);
    expect(repo.saveFinding(finding, { isPrivateBrowsing: true })).toBe(false);
    expect(repo.listFindings("sql-p-1")).toHaveLength(1);

    const pinned = repo.pinEvidence({
      id: "pin-sql-1",
      projectId: "sql-p-1",
      kind: "header",
      label: "Authorization",
      url: "https://lab.example",
      snippet: "Authorization: Bearer super_secret_token"
    });
    expect(pinned?.redactedSnippet).toContain("[REDACTED]");
    expect(pinned?.redactedSnippet).not.toContain("super_secret_token");
    expect(repo.listPinnedEvidence("sql-p-1")).toHaveLength(1);
    expect(repo.removePinnedEvidence("pin-sql-1")).toBe(true);
    expect(repo.listPinnedEvidence("sql-p-1")).toHaveLength(0);

    repo.clearAll();
    expect(repo.listProjects()).toHaveLength(0);
    expect(repo.listFindings()).toHaveLength(0);
    repo.close();
  });
});

