import { describe, expect, it } from "vitest";
import { evaluateObservation } from "@optimus-watcher/security-engine";
import { explainFindingLocally } from "@optimus-watcher/ai-assistant";
import { ResearchRepository } from "@optimus-watcher/storage";
import { generateHtmlReport } from "@optimus-watcher/report-generator";
import { buildSentinelSiemPreview } from "../index.js";

describe("End-to-End Investigation Pipeline", () => {
  it("flows from browser observation to findings, storage, local AI, report, and SIEM preview", () => {
    const summary = evaluateObservation({
      url: "https://authorized-lab.example",
      observedAt: "2026-12-20T00:00:00Z",
      tls: { isHttps: true, hasCertificateError: false, protocolVersion: "TLS 1.3" },
      http: {
        url: "https://authorized-lab.example",
        method: "GET",
        statusCode: 200,
        headers: [{ name: "Content-Type", value: "text/html" }]
      },
      cookies: [{ name: "sid", secure: false, httpOnly: true, sameSite: "Lax", persistent: false }]
    });

    expect(summary.findings.length).toBeGreaterThan(0);

    const repo = new ResearchRepository();
    const project = repo.createProject({
      id: "proj-e2e",
      name: "E2E Lab",
      description: "Integration test",
      createdAt: "2026-12-20T00:00:00Z",
      updatedAt: "2026-12-20T00:00:00Z"
    });

    for (const f of summary.findings) {
      repo.saveFinding({ ...f, projectId: project.id });
    }

    const stored = repo.listFindings(project.id);
    expect(stored).toHaveLength(summary.findings.length);

    const explanation = explainFindingLocally(stored[0]);
    expect(explanation.source).toBe("local_deterministic");

    const html = generateHtmlReport(project, stored);
    expect(html).toContain(stored[0].title);

    const siemEvent = buildSentinelSiemPreview(stored[0]);
    expect(siemEvent.eventType).toBe("optimus_watcher_finding");
  });
});

