import type { ThreatIntelResult } from "@optimus-watcher/shared-types";

export interface ThreatProvider {
  name: string;
  requiresExternalDisclosure: boolean;
  lookup(normalizedUrl: string): Promise<Omit<ThreatIntelResult, "url" | "normalizedUrl" | "cached">>;
}

export class LocalIndicatorProvider implements ThreatProvider {
  name = "local_indicators";
  requiresExternalDisclosure = false;
  private indicators: Set<string>;

  constructor(indicators: string[] = []) {
    this.indicators = new Set(indicators.map((u) => normalizeForThreatLookup(u)).filter(Boolean) as string[]);
  }

  async lookup(normalizedUrl: string): Promise<Omit<ThreatIntelResult, "url" | "normalizedUrl" | "cached">> {
    const matched = this.indicators.has(normalizedUrl);
    return {
      reputation: matched ? "malicious" : "unknown",
      provider: this.name,
      checkedAt: new Date().toISOString(),
      details: matched ? "Matched user-configured local indicator list." : "No match in local indicator list."
    };
  }
}

export function normalizeForThreatLookup(rawUrl: string): string | null {
  try {
    const parsed = new URL(rawUrl.trim());
    parsed.hash = "";
    parsed.username = "";
    parsed.password = "";
    return parsed.toString();
  } catch {
    return null;
  }
}

interface CacheEntry {
  result: ThreatIntelResult;
  expiresAtMs: number;
}

export class ThreatIntelService {
  private cache = new Map<string, CacheEntry>();

  constructor(
    private providers: ThreatProvider[],
    private ttlMs = 15 * 60 * 1000
  ) {}

  async checkUrl(
    rawUrl: string,
    options: { allowExternalSubmission: boolean; nowMs?: number }
  ): Promise<ThreatIntelResult[]> {
    const nowMs = options.nowMs ?? Date.now();
    const normalized = normalizeForThreatLookup(rawUrl);
    if (!normalized) {
      return [
        {
          url: rawUrl,
          normalizedUrl: rawUrl,
          reputation: "unknown",
          provider: "validator",
          checkedAt: new Date(nowMs).toISOString(),
          cached: false,
          error: "Invalid URL format"
        }
      ];
    }

    const results: ThreatIntelResult[] = [];

    for (const provider of this.providers) {
      if (provider.requiresExternalDisclosure && !options.allowExternalSubmission) {
        results.push({
          url: rawUrl,
          normalizedUrl: normalized,
          reputation: "unknown",
          provider: provider.name,
          checkedAt: new Date(nowMs).toISOString(),
          cached: false,
          details: "Skipped external lookup: explicit user consent not granted."
        });
        continue;
      }

      const cacheKey = `${provider.name}:${normalized}`;
      const cached = this.cache.get(cacheKey);
      if (cached && cached.expiresAtMs > nowMs) {
        results.push({ ...cached.result, cached: true });
        continue;
      }

      try {
        const res = await provider.lookup(normalized);
        const fullResult: ThreatIntelResult = {
          ...res,
          url: rawUrl,
          normalizedUrl: normalized,
          cached: false
        };
        this.cache.set(cacheKey, { result: fullResult, expiresAtMs: nowMs + this.ttlMs });
        results.push(fullResult);
      } catch (err) {
        results.push({
          url: rawUrl,
          normalizedUrl: normalized,
          reputation: "unknown",
          provider: provider.name,
          checkedAt: new Date(nowMs).toISOString(),
          cached: false,
          error: err instanceof Error ? err.message : "Provider lookup failed"
        });
      }
    }

    return results;
  }
}

export { UrlhausProvider } from "./urlhaus.js";

