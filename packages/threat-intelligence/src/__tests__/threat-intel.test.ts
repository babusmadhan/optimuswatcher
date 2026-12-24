import { afterEach, describe, expect, it, vi } from "vitest";
import { LocalIndicatorProvider, ThreatIntelService, type ThreatProvider } from "../index.js";
import { UrlhausProvider } from "../urlhaus.js";

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("Threat Intelligence", () => {
  it("matches local indicators and caches results until expiry", async () => {
    const local = new LocalIndicatorProvider(["https://malicious-lab.example/payload"]);
    const svc = new ThreatIntelService([local], 1000);

    const first = await svc.checkUrl("https://malicious-lab.example/payload#frag", {
      allowExternalSubmission: false,
      nowMs: 1000
    });
    expect(first[0].reputation).toBe("malicious");
    expect(first[0].cached).toBe(false);

    const second = await svc.checkUrl("https://malicious-lab.example/payload", {
      allowExternalSubmission: false,
      nowMs: 1500
    });
    expect(second[0].cached).toBe(true);

    const expired = await svc.checkUrl("https://malicious-lab.example/payload", {
      allowExternalSubmission: false,
      nowMs: 2500
    });
    expect(expired[0].cached).toBe(false);
  });

  it("blocks external providers when consent is not granted and keeps unknown as unknown", async () => {
    const externalMock: ThreatProvider = {
      name: "urlhaus",
      requiresExternalDisclosure: true,
      async lookup() {
        throw new Error("Should not be called without consent");
      }
    };

    const svc = new ThreatIntelService([externalMock]);
    const res = await svc.checkUrl("https://private-intranet.example", {
      allowExternalSubmission: false
    });

    expect(res[0].reputation).toBe("unknown");
    expect(res[0].details).toContain("explicit user consent");
  });

  it("UrlhausProvider handles malicious match, no_results (unknown), and HTTP 429 outage", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => ({ query_status: "ok", threat: "malware_download" })
      })
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => ({ query_status: "no_results" })
      })
      .mockResolvedValueOnce({
        ok: false,
        status: 429
      });
    vi.stubGlobal("fetch", fetchMock);

    const provider = new UrlhausProvider(1000);
    const hit = await provider.lookup("https://bad.example/file");
    expect(hit.reputation).toBe("malicious");
    expect(hit.details).toContain("malware_download");

    const miss = await provider.lookup("https://clean-or-unknown.example/");
    expect(miss.reputation).toBe("unknown");

    const rateLimited = await provider.lookup("https://rate.example/");
    expect(rateLimited.reputation).toBe("unknown");
    expect(rateLimited.error).toContain("429");
  });
});
