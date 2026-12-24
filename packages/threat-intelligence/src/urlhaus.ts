import type { ThreatIntelResult } from "@optimus-watcher/shared-types";
import type { ThreatProvider } from "./index.js";

export class UrlhausProvider implements ThreatProvider {
  name = "urlhaus";
  requiresExternalDisclosure = true;

  constructor(private timeoutMs = 5000) {}

  async lookup(normalizedUrl: string): Promise<Omit<ThreatIntelResult, "url" | "normalizedUrl" | "cached">> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);

    try {
      const body = new URLSearchParams({ url: normalizedUrl });
      const response = await fetch("https://urlhaus-api.abuse.ch/v1/url/", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: body.toString(),
        signal: controller.signal
      });

      if (!response.ok) {
        return {
          reputation: "unknown",
          provider: this.name,
          checkedAt: new Date().toISOString(),
          error: `URLhaus HTTP ${response.status}`
        };
      }

      const data = (await response.json()) as { query_status?: string; threat?: string };
      if (data.query_status === "ok") {
        return {
          reputation: "malicious",
          provider: this.name,
          checkedAt: new Date().toISOString(),
          details: data.threat ? `URLhaus threat: ${data.threat}` : "Listed in URLhaus"
        };
      }

      return {
        reputation: "unknown",
        provider: this.name,
        checkedAt: new Date().toISOString(),
        details: "Not listed in URLhaus (unknown is not safe)."
      };
    } finally {
      clearTimeout(timer);
    }
  }
}

