import { describe, expect, it } from "vitest";
import { buildUrlSuggestions, normalizeUrlInput } from "../utils/urlSuggestions";

describe("URL suggestion & normalization helpers", () => {
  it("prepends https:// and defaults missing extension to .com", () => {
    expect(normalizeUrlInput("youtube")).toBe("https://youtube.com");
    expect(normalizeUrlInput("github/login?next=/home")).toBe("https://github.com/login?next=/home");
    expect(normalizeUrlInput("https://google")).toBe("https://google.com");
    expect(normalizeUrlInput("http://example")).toBe("http://example.com");
  });

  it("preserves explicit TLDs, localhost, and IP addresses", () => {
    expect(normalizeUrlInput("example.org")).toBe("https://example.org");
    expect(normalizeUrlInput("http://localhost:3000/api")).toBe("http://localhost:3000/api");
    expect(normalizeUrlInput("http://127.0.0.1:8080")).toBe("http://127.0.0.1:8080");
    expect(normalizeUrlInput("   ")).toBe("");
  });

  it("builds deduplicated dropdown suggestions with .com first for bare names", () => {
    const suggestions = buildUrlSuggestions("youtube", ["https://youtube.com", "https://example.com"]);
    expect(suggestions[0]).toBe("https://youtube.com");
    expect(suggestions).toContain("https://youtube.org");
    expect(suggestions).toContain("https://youtube.net");
    expect(new Set(suggestions).size).toBe(suggestions.length);
    expect(suggestions.length).toBeLessThanOrEqual(6);
  });
});

