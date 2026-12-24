import http from "node:http";
import { describe, expect, it } from "vitest";
import { evaluateObservation } from "@optimus-watcher/security-engine";
import { generateHtmlReport } from "@optimus-watcher/report-generator";
import { inspectUrlPassively, replayAuthorizedRequest } from "../../liveInspector.mjs";

describe("End-to-end passive inspection, replay, and reporting pipeline", () => {
  it("inspects a live HTTP server, masks cookies, strips sensitive headers, and feeds security-engine", async () => {
    const server = http.createServer((_req, res) => {
      res.writeHead(200, {
        "Content-Type": "text/html; charset=utf-8",
        "Set-Cookie": "session_id=super_secret_token_123; HttpOnly; SameSite=Lax",
        Authorization: "Bearer should-never-leak",
        "X-Content-Type-Options": "nosniff"
      });
      res.end("<html><body>Hello</body></html>");
    });

    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address() as { port: number };
    const targetUrl = `http://127.0.0.1:${addr.port}/`;

    try {
      const result = await inspectUrlPassively(targetUrl, { allowPrivate: true });
      expect(result.status).toBe(200);
      expect(result.observation).toBeDefined();

      // Sensitive headers must be stripped
      const headerNames = result.observation.http.headers.map((h: { name: string }) => h.name.toLowerCase());
      expect(headerNames).not.toContain("authorization");
      expect(headerNames).not.toContain("set-cookie");

      // Cookies must be parsed with attributes and never expose raw value
      expect(result.observation.cookies).toHaveLength(1);
      expect(result.observation.cookies[0].name).toBe("session_id");
      expect(result.observation.cookies[0].httpOnly).toBe(true);
      expect(JSON.stringify(result.observation)).not.toContain("super_secret_token_123");

      // Feed into security-engine
      const summary = evaluateObservation(result.observation);
      expect(summary.findings.length).toBeGreaterThan(0);

      // Generate HTML report and ensure no secret leakage
      const html = generateHtmlReport(
        {
          id: "p1",
          name: "E2E Test Project",
          description: "Integration test",
          createdAt: new Date().toISOString(),
          updatedAt: new Date().toISOString()
        },
        summary.findings
      );
      expect(html).toContain("Optimus Watcher Security Research Report");
      expect(html).not.toContain("super_secret_token_123");
    } finally {
      server.close();
    }
  });

  it("masks Set-Cookie on replay, truncates >128KB bodies, and rejects unsupported methods", async () => {
    const bigBody = "A".repeat(140 * 1024);
    const server = http.createServer((_req, res) => {
      res.writeHead(200, {
        "Set-Cookie": "auth=secret_cookie_val; Secure; HttpOnly",
        "Content-Type": "text/plain"
      });
      res.end(bigBody);
    });

    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address() as { port: number };
    const origin = `http://127.0.0.1:${addr.port}`;
    const registry = new Map([
      ["s-1", { id: "s-1", origin, pathPrefix: "/", allowPrivate: true }]
    ]);

    try {
      const badMethod = await replayAuthorizedRequest(
        { scopeId: "s-1", url: `${origin}/`, method: "TRACE" },
        registry
      );
      expect(badMethod.status).toBe(400);

      const okReplay = await replayAuthorizedRequest(
        { scopeId: "s-1", url: `${origin}/`, method: "GET" },
        registry
      );
      expect(okReplay.status).toBe(200);
      expect(okReplay.response.truncated).toBe(true);
      expect(okReplay.response.sizeBytes).toBe(128 * 1024);
      expect(JSON.stringify(okReplay.response.headers)).not.toContain("secret_cookie_val");
      expect(JSON.stringify(okReplay.response.headers)).toContain("[MASKED]");
    } finally {
      server.close();
    }
  });
});

