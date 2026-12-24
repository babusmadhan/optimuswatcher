import { describe, expect, it } from "vitest";
import { buildLabScope, computeLabProgress, GUIDED_LABS } from "../data/labs";

describe("Guided Security Labs", () => {
  it("defines Juice Shop, DVWA, and WebGoat with unique IDs and learning notes", () => {
    const ids = GUIDED_LABS.map((l) => l.id);
    expect(ids).toEqual(["juice-shop", "dvwa", "webgoat"]);

    const itemIds = new Set<string>();
    for (const lab of GUIDED_LABS) {
      expect(lab.items.length).toBeGreaterThanOrEqual(6);
      for (const item of lab.items) {
        expect(itemIds.has(item.id)).toBe(false);
        itemIds.add(item.id);
        expect(item.learningNote.length).toBeGreaterThan(20);
      }
    }
  });

  it("builds strict origin + pathPrefix scopes with allowPrivate enabled only for that lab", () => {
    const juice = GUIDED_LABS.find((l) => l.id === "juice-shop")!;
    expect(buildLabScope(juice)).toEqual({
      origin: "http://127.0.0.1:3000",
      pathPrefix: "/",
      allowPrivate: true
    });

    const webgoat = GUIDED_LABS.find((l) => l.id === "webgoat")!;
    expect(buildLabScope(webgoat)).toEqual({
      origin: "http://127.0.0.1:8080",
      pathPrefix: "/WebGoat",
      allowPrivate: true
    });

    expect(() => buildLabScope(juice, "file:///etc/passwd")).toThrow();
  });

  it("computes lab progress accurately", () => {
    const juice = GUIDED_LABS.find((l) => l.id === "juice-shop")!;
    const progress = computeLabProgress(juice, {
      "js-http": true,
      "js-csp": true,
      "js-cookie": true
    });
    expect(progress.completed).toBe(3);
    expect(progress.total).toBe(8);
    expect(progress.percent).toBe(38);
    expect(progress.label).toBe("3 of 8 issues found");
  });
});

