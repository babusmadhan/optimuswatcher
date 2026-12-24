import { describe, expect, it } from "vitest";
import { TAB_CONCEPTS, TOUR_STEPS, TUTORIALS } from "../data/learn";

describe("Learn Hub & Guided Tour data", () => {
  it("defines unique, non-empty tour steps", () => {
    expect(TOUR_STEPS.length).toBeGreaterThanOrEqual(6);
    const ids = new Set<string>();
    for (const step of TOUR_STEPS) {
      expect(ids.has(step.id)).toBe(false);
      ids.add(step.id);
      expect(step.title.length).toBeGreaterThan(3);
      expect(step.summary.length).toBeGreaterThan(20);
      expect(step.tip.length).toBeGreaterThan(10);
    }
  });

  it("documents every app tab with whatItIs, whyItMatters, and howToUse", () => {
    const ids = TAB_CONCEPTS.map((c) => c.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const required of [
      "home",
      "browser",
      "overview",
      "url",
      "tls",
      "http",
      "headers",
      "cookies",
      "repeater",
      "decoder",
      "jwt",
      "ai",
      "labs",
      "learn",
      "projects",
      "findings",
      "settings"
    ]) {
      expect(ids).toContain(required);
    }
    for (const c of TAB_CONCEPTS) {
      expect(c.whatItIs.length).toBeGreaterThan(15);
      expect(c.whyItMatters.length).toBeGreaterThan(15);
      expect(c.howToUse.length).toBeGreaterThanOrEqual(2);
    }
  });

  it("defines beginner and intermediate tutorials with concrete steps", () => {
    expect(TUTORIALS.length).toBeGreaterThanOrEqual(4);
    for (const tut of TUTORIALS) {
      expect(tut.steps.length).toBeGreaterThanOrEqual(3);
      expect(tut.goal.length).toBeGreaterThan(15);
    }
  });
});

