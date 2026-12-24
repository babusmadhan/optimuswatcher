import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { createWebServer } from "../../../../web/server.mjs";

describe("Standalone web server (apps/web/server.mjs)", () => {
  it("injects API token into HTML, enforces auth on /api/*, and inspects/replays in scope", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "optimus-web-"));
    fs.writeFileSync(
      path.join(tmpDir, "index.html"),
      "<!doctype html><html><head><title>Test</title></head><body>OK</body></html>"
    );

    const targetServer = http.createServer((_req, res) => {
      res.writeHead(200, { "Content-Type": "text/plain", "Set-Cookie": "sid=secret123; HttpOnly" });
      res.end("TARGET_OK");
    });
    await new Promise<void>((resolve) => targetServer.listen(0, "127.0.0.1", resolve));
    const targetAddr = targetServer.address() as { port: number };
    const targetOrigin = `http://127.0.0.1:${targetAddr.port}`;

    const { server, apiToken } = createWebServer({ distDir: tmpDir });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const webAddr = server.address() as { port: number };
    const baseUrl = `http://127.0.0.1:${webAddr.port}`;

    try {
      // 1. HTML serves with injected token
      const htmlRes = await fetch(`${baseUrl}/`);
      const html = await htmlRes.text();
      expect(htmlRes.status).toBe(200);
      expect(html).toContain(`<meta name="optimus-api-token" content="${apiToken}" />`);

      // 2. Unauthenticated /api/inspect is rejected
      const unauthRes = await fetch(`${baseUrl}/api/inspect?url=${encodeURIComponent(targetOrigin)}`);
      expect(unauthRes.status).toBe(403);

      // 3. Authenticated /api/inspect works
      const inspectRes = await fetch(
        `${baseUrl}/api/inspect?url=${encodeURIComponent(targetOrigin)}&allowPrivate=true`,
        { headers: { "X-Optimus-Token": apiToken } }
      );
      expect(inspectRes.status).toBe(200);
      const inspectJson = await inspectRes.json();
      expect(inspectJson.observation.http.statusCode).toBe(200);
      expect(JSON.stringify(inspectJson)).not.toContain("secret123");

      // 4. Create scope + replay
      const scopeRes = await fetch(`${baseUrl}/api/scope`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Optimus-Token": apiToken },
        body: JSON.stringify({ origin: targetOrigin, pathPrefix: "/", allowPrivate: true })
      });
      expect(scopeRes.status).toBe(201);
      const { scope } = await scopeRes.json();

      const replayRes = await fetch(`${baseUrl}/api/replay`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Optimus-Token": apiToken },
        body: JSON.stringify({ scopeId: scope.id, url: `${targetOrigin}/`, method: "GET" })
      });
      expect(replayRes.status).toBe(200);
      const replayJson = await replayRes.json();
      expect(replayJson.response.body).toBe("TARGET_OK");
    } finally {
      server.close();
      targetServer.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

