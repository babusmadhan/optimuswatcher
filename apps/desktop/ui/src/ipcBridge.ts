import type { AuthorizedScope, BrowserObservation, IpcCommand } from "@optimus-watcher/shared-types";

declare global {
  interface Window {
    optimusCef?: {
      isElectron?: boolean;
      postCommand: (cmdJson: string) => void;
      inspectUrl?: (url: string, options?: { allowPrivate?: boolean }) => Promise<{ observation?: BrowserObservation; error?: string }>;
      replayRequest?: (payload: {
        scopeId: string;
        url: string;
        method: string;
        headers: Record<string, string>;
        body: string;
      }) => Promise<{ status?: number; response?: unknown; error?: string }>;
      createScope?: (input: { origin: string; pathPrefix: string; allowPrivate: boolean }) => Promise<{ scope?: AuthorizedScope; error?: string }>;
      listScopes?: () => Promise<{ scopes: AuthorizedScope[] }>;
      removeScope?: (scopeId: string) => Promise<{ removed: boolean }>;
      loadStorage?: () => Promise<Record<string, unknown> | null>;
      saveStorage?: (data: Record<string, unknown>) => Promise<{ saved: boolean }>;
      clearStorage?: () => Promise<{ cleared: boolean }>;
    };
  }
}

function getDevApiToken(): string {
  if (typeof document === "undefined") return "";
  const meta = document.querySelector('meta[name="optimus-api-token"]');
  return meta?.getAttribute("content") || "";
}

function getDevApiHeaders(): Record<string, string> {
  const token = getDevApiToken();
  return token ? { "X-Optimus-Token": token } : {};
}

export async function inspectUrlViaBridge(
  url: string,
  options?: { allowPrivate?: boolean }
): Promise<{ observation?: BrowserObservation; error?: string }> {
  if (window.optimusCef?.inspectUrl) {
    return window.optimusCef.inspectUrl(url, options);
  }
  const qs = new URLSearchParams({ url });
  if (options?.allowPrivate) qs.set("allowPrivate", "true");
  const response = await fetch(`/api/inspect?${qs.toString()}`, {
    headers: getDevApiHeaders()
  });
  return response.json();
}

export async function createScopeViaBridge(input: {
  origin: string;
  pathPrefix: string;
  allowPrivate: boolean;
}): Promise<{ scope?: AuthorizedScope; error?: string }> {
  if (window.optimusCef?.createScope) {
    return window.optimusCef.createScope(input);
  }
  const res = await fetch("/api/scope", {
    method: "POST",
    headers: { "Content-Type": "application/json", ...getDevApiHeaders() },
    body: JSON.stringify(input)
  });
  return res.json();
}

export async function listScopesViaBridge(): Promise<AuthorizedScope[]> {
  if (window.optimusCef?.listScopes) {
    const res = await window.optimusCef.listScopes();
    return res.scopes || [];
  }
  const res = await fetch("/api/scope", { headers: getDevApiHeaders() });
  if (!res.ok) return [];
  const data = await res.json();
  return data.scopes || [];
}

export async function removeScopeViaBridge(scopeId: string): Promise<boolean> {
  if (window.optimusCef?.removeScope) {
    const res = await window.optimusCef.removeScope(scopeId);
    return Boolean(res.removed);
  }
  const res = await fetch(`/api/scope?id=${encodeURIComponent(scopeId)}`, {
    method: "DELETE",
    headers: getDevApiHeaders()
  });
  return res.ok;
}

export async function replayViaBridge(payload: {
  scopeId: string;
  url: string;
  method: string;
  headers: Record<string, string>;
  body: string;
}): Promise<{ ok: boolean; data: { status?: number; response?: unknown; error?: string } }> {
  if (window.optimusCef?.replayRequest) {
    const data = await window.optimusCef.replayRequest(payload);
    return { ok: !data.error && (data.status ?? 200) < 400, data };
  }
  const res = await fetch("/api/replay", {
    method: "POST",
    headers: { "Content-Type": "application/json", ...getDevApiHeaders() },
    body: JSON.stringify(payload)
  });
  const data = await res.json();
  return { ok: res.ok && !data.error, data };
}

export function isRunningInElectron(): boolean {
  return typeof window !== "undefined" && Boolean(window.optimusCef?.isElectron);
}

export function isRunningInCef(): boolean {
  return typeof window !== "undefined" && Boolean(window.optimusCef);
}

export function sendNativeCommand(command: IpcCommand): boolean {
  if (!isRunningInCef()) return false;
  window.optimusCef!.postCommand(JSON.stringify(command));
  return true;
}

export function subscribeToNativeObservations(
  onObservation: (obs: BrowserObservation) => void
): () => void {
  const handler = (event: Event) => {
    const custom = event as CustomEvent<BrowserObservation>;
    if (custom.detail && typeof custom.detail.url === "string") {
      onObservation({
        ...custom.detail,
        observedAt: custom.detail.observedAt || new Date().toISOString()
      });
    }
  };
  window.addEventListener("optimus:observation", handler);
  return () => window.removeEventListener("optimus:observation", handler);
}
