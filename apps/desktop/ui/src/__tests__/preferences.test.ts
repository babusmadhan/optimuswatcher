import { describe, expect, it } from "vitest";
import {
  capHttpHistory,
  MAX_HTTP_HISTORY,
  MAX_SCREEN_HISTORY,
  normalizeTheme,
  popScreenHistory,
  pushScreenHistory
} from "../utils/preferences";

describe("Preferences & Storage Optimization Helpers", () => {
  it("caps HTTP history at MAX_HTTP_HISTORY entries", () => {
    const items = Array.from({ length: MAX_HTTP_HISTORY + 25 }, (_, i) => i);
    const capped = capHttpHistory(items);
    expect(capped).toHaveLength(MAX_HTTP_HISTORY);
    expect(capped[0]).toBe(0);
    expect(capped[capped.length - 1]).toBe(MAX_HTTP_HISTORY - 1);
  });

  it("handles zero/negative history limits safely", () => {
    expect(capHttpHistory([1, 2, 3], 0)).toEqual([]);
    expect(capHttpHistory([1, 2, 3], -5)).toEqual([]);
  });

  it("normalizes theme values safely to light or dark", () => {
    expect(normalizeTheme("light")).toBe("light");
    expect(normalizeTheme("dark")).toBe("dark");
    expect(normalizeTheme("invalid")).toBe("dark");
    expect(normalizeTheme(undefined)).toBe("dark");
  });

  it("pushes screen redirects and avoids self-redirects or consecutive duplicates", () => {
    expect(pushScreenHistory([], "labs", "labs")).toEqual([]);
    const once = pushScreenHistory([], "labs", "headers");
    expect(once).toEqual(["labs"]);
    expect(pushScreenHistory(once, "labs", "cookies")).toEqual(["labs"]);
    const twice = pushScreenHistory(once, "headers", "ai");
    expect(twice).toEqual(["labs", "headers"]);
  });

  it("caps screen redirect history at MAX_SCREEN_HISTORY", () => {
    let history: string[] = [];
    for (let i = 0; i < MAX_SCREEN_HISTORY + 5; i++) {
      history = pushScreenHistory(history, `s${i}`, `s${i + 1}`);
    }
    expect(history).toHaveLength(MAX_SCREEN_HISTORY);
    expect(history[history.length - 1]).toBe(`s${MAX_SCREEN_HISTORY + 4}`);
  });

  it("pops screen redirect history back to the previous screen", () => {
    expect(popScreenHistory([])).toEqual({ previous: null, remaining: [] });
    expect(popScreenHistory(["labs", "headers"])).toEqual({
      previous: "headers",
      remaining: ["labs"]
    });
  });
});

