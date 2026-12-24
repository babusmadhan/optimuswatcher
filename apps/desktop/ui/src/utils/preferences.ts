export type AppTheme = "dark" | "light";

export const MAX_HTTP_HISTORY = 100;

export function capHttpHistory<T>(items: T[], limit = MAX_HTTP_HISTORY): T[] {
  if (limit <= 0) return [];
  return items.length > limit ? items.slice(0, limit) : items;
}

export function normalizeTheme(value: unknown): AppTheme {
  return value === "light" ? "light" : "dark";
}

export const MAX_SCREEN_HISTORY = 20;

export function pushScreenHistory<T extends string>(
  history: T[],
  fromScreen: T,
  toScreen: T,
  limit = MAX_SCREEN_HISTORY
): T[] {
  if (fromScreen === toScreen || limit <= 0) return history;
  const next = history[history.length - 1] === fromScreen ? history : [...history, fromScreen];
  return next.length > limit ? next.slice(next.length - limit) : next;
}

export function popScreenHistory<T extends string>(
  history: T[]
): { previous: T | null; remaining: T[] } {
  if (history.length === 0) return { previous: null, remaining: [] };
  return {
    previous: history[history.length - 1],
    remaining: history.slice(0, -1)
  };
}

