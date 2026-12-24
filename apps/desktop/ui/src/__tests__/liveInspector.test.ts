import http from "node:http";
import { describe, expect, it } from "vitest";
import {
  createSafeLookup,
  inspectUrlPassively,
  isBlockedIpAddress,
  isUrlInScope,
  replayAuthorizedRequest,
  validateTargetUrl,
  verifyLocalApiAuth
} from "../../liveInspector.mjs";

describe("liveInspector security controls", () => {
  it("blocks scope bypasses, userinfo, and non-http(s) schemes", () => {
    const scope = { id: "s1", origin: "https://lab.example", pathPrefix: "/api", allowPrivate: false };
    expect(isUrlInScope("https://lab.example/api/items", scope)).toBe(true);
    expect(isUrlInScope("https://lab.example.evil.com/api/items", scope)).toBe(false);
    expect(isUrlInScope("https://lab.example/api2/items", scope)).toBe(false);
    expect(isUrlInScope("https://admin@lab.example/api", scope)).toBe(false);
    expect(isUrlInScope("file:///C:/Windows/win.ini", scope)).toBe(false);
    expect(validateTargetUrl("https://user:pw@example.com").ok).toBe(false);
  });

  it("blocks loopback, RFC1918, link-local, CGNAT, and IPv4-mapped IPv6 addresses", () => {
    const blockedIps = [
      "0.0.0.0",
      "127.0.0.1",
      "10.0.0.5",
      "172.16.0.1",
      "192.168.1.10",
      "169.254.169.254",
      "100.64.0.1",
      "::1",
      "::",
      "fc00::1",
      "fd12:3456::1",
      "fe80::1",
      "::ffff:127.0.0.1",
      "::ffff:7f00:1",
      "::ffff:169.254.169.254"
    ];
    for (const ip of blockedIps) {
      expect(isBlockedIpAddress(ip), `Expected ${ip} to be blocked`).toBe(true);
    }
    expect(isBlockedIpAddress("93.184.216.34")).toBe(false);
    expect(isBlockedIpAddress("2606:2800:220:1:248:1893:25c8:1946")).toBe(false);
  });

  it("enforces safe DNS lookup unless allowPrivate=true", async () => {
    const fakeLookup = (_h: string, _o: unknown, cb: (e: null, a: string, f: number) => void) =>
      cb(null, "169.254.169.254", 4);

    const blockedLookup = createSafeLookup(false, fakeLookup);
    await new Promise<void>((resolve) => {
      blockedLookup("rebind.example", {}, (err: Error | null) => {
        expect(err).not.toBeNull();
        expect((err as NodeJS.ErrnoException).code).toBe("ERR_SSRF_BLOCKED");
        resolve();
      });
    });

    const allowedLookup = createSafeLookup(true, fakeLookup);
    await new Promise<void>((resolve) => {
      allowedLookup("local-lab.internal", {}, (err: Error | null, addr: string) => {
        expect(err).toBeNull();
        expect(addr).toBe("169.254.169.254");
        resolve();
      });
    });
  });

  it("requires registered scopeId and does NOT follow redirects on replay", async () => {
    let hitTarget = false;
    const server = http.createServer((req, res) => {
      if (req.url === "/redir") {
        res.writeHead(302, { Location: "/target" });
        res.end();
        return;
      }
      if (req.url === "/target") {
        hitTarget = true;
        res.writeHead(200);
        res.end("TARGET");
        return;
      }
      res.writeHead(404);
      res.end();
    });

    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address() as { port: number };
    const origin = `http://127.0.0.1:${addr.port}`;

    try {
      const registry = new Map();
      // Unknown scopeId must be rejected
      const noScope = await replayAuthorizedRequest(
        { scopeId: "fake", url: `${origin}/redir`, method: "GET" },
        registry
      );
      expect(noScope.status).toBe(403);

      // Registered allowPrivate scope returns 302 directly without following redirect
      registry.set("lab-1", { id: "lab-1", origin, pathPrefix: "/", allowPrivate: true });
      const res = await replayAuthorizedRequest(
        { scopeId: "lab-1", url: `${origin}/redir`, method: "GET" },
        registry
      );
      expect(res.status).toBe(200);
      expect(res.response.statusCode).toBe(302);
      expect(hitTarget).toBe(false);
    } finally {
      server.close();
    }
  });

  it("re-validates redirect hops during inspect and blocks disallowed targets", async () => {
    const server = http.createServer((_req, res) => {
      res.writeHead(302, { Location: "file:///etc/passwd" });
      res.end();
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address() as { port: number };

    try {
      const result = await inspectUrlPassively(`http://127.0.0.1:${addr.port}/`, { allowPrivate: true });
      expect(result.status).toBe(403);
      expect(result.error).toContain("Blocked redirect");
    } finally {
      server.close();
    }
  });

  it("requires valid token, loopback Host, and loopback Origin on local API", () => {
    const token = "test-random-token-123";
    expect(verifyLocalApiAuth({ headers: { host: "127.0.0.1:5173" } }, token).status).toBe(403);
    expect(
      verifyLocalApiAuth({ headers: { host: "127.0.0.1:5173", "x-optimus-token": "wrong" } }, token).status
    ).toBe(403);
    expect(
      verifyLocalApiAuth({ headers: { host: "evil.com", "x-optimus-token": token } }, token).status
    ).toBe(403);
    expect(
      verifyLocalApiAuth(
        { headers: { host: "127.0.0.1:5173", origin: "https://evil.com", "x-optimus-token": token } },
        token
      ).status
    ).toBe(403);
    expect(
      verifyLocalApiAuth(
        { headers: { host: "127.0.0.1:5173", origin: "http://127.0.0.1:5173", "x-optimus-token": token } },
        token
      ).ok
    ).toBe(true);
  });
});

