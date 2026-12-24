import React, { useEffect, useState } from "react";
import { Send, History, Copy, Check, ShieldAlert, ArrowRightLeft, Lock, Trash2 } from "lucide-react";
import type { AuthorizedScope } from "@optimus-watcher/shared-types";
import { createScopeViaBridge, listScopesViaBridge, removeScopeViaBridge, replayViaBridge } from "../ipcBridge";

export interface HttpHistoryEntry {
  id: string;
  method: string;
  url: string;
  statusCode: number;
  timingMs: number;
  timestamp: string;
}

interface RepeaterResponse {
  url: string;
  method: string;
  statusCode: number;
  statusMessage: string;
  headers: Array<{ name: string; value: string }>;
  body: string;
  sizeBytes: number;
  truncated: boolean;
  timingMs: number;
}

interface HttpRepeaterProps {
  defaultUrl: string;
  history: HttpHistoryEntry[];
  onRecordHistory: (entry: HttpHistoryEntry) => void;
}

export function HttpRepeaterPanel({ defaultUrl, history, onRecordHistory }: HttpRepeaterProps) {
  const [method, setMethod] = useState("GET");
  const [url, setUrl] = useState(defaultUrl);
  const [originInput, setOriginInput] = useState(() => {
    try {
      return new URL(defaultUrl).origin;
    } catch {
      return defaultUrl;
    }
  });
  const [pathPrefixInput, setPathPrefixInput] = useState("/");
  const [allowPrivate, setAllowPrivate] = useState(false);
  const [scopes, setScopes] = useState<AuthorizedScope[]>([]);
  const [activeScopeId, setActiveScopeId] = useState("");
  const [headersText, setHeadersText] = useState("Accept: text/html, application/json");
  const [body, setBody] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [response, setResponse] = useState<RepeaterResponse | null>(null);
  const [resTab, setResTab] = useState<"body" | "headers">("body");
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    listScopesViaBridge().then((list) => {
      setScopes(list);
      if (list.length > 0 && !activeScopeId) setActiveScopeId(list[0].id);
    });
  }, []);

  const handleAuthorizeScope = async () => {
    setError(null);
    const res = await createScopeViaBridge({
      origin: originInput.trim(),
      pathPrefix: pathPrefixInput.trim() || "/",
      allowPrivate
    });
    if (res.error || !res.scope) {
      setError(res.error || "Scope authorization failed.");
      return;
    }
    setScopes((prev) => [...prev, res.scope!]);
    setActiveScopeId(res.scope.id);
  };

  const handleRemoveScope = async (id: string) => {
    await removeScopeViaBridge(id);
    setScopes((prev) => prev.filter((s) => s.id !== id));
    if (activeScopeId === id) setActiveScopeId("");
  };

  const parseHeaders = (): Record<string, string> => {
    const out: Record<string, string> = {};
    for (const line of headersText.split("\n")) {
      const idx = line.indexOf(":");
      if (idx > 0) {
        out[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
      }
    }
    return out;
  };

  const handleSend = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!activeScopeId) {
      setError("Authorize and select a scope before sending a replay request.");
      return;
    }
    setLoading(true);
    try {
      const { ok, data } = await replayViaBridge({
        scopeId: activeScopeId,
        url: url.trim(),
        method,
        headers: parseHeaders(),
        body
      });
      if (!ok || data.error || !data.response) {
        setError(data.error || `Replay blocked (HTTP ${data.status ?? 403})`);
        return;
      }
      const rep = data.response as RepeaterResponse;
      setResponse(rep);
      onRecordHistory({
        id: `hist-${Date.now()}`,
        method: rep.method,
        url: rep.url,
        statusCode: rep.statusCode,
        timingMs: rep.timingMs,
        timestamp: new Date().toLocaleTimeString()
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to send request.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <section className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-2xl font-bold">HTTP Repeater &amp; History</h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Authorized manual HTTP request replay with strict TLS validation and scope enforcement.
          </p>
        </div>
        <span className="flex items-center gap-1.5 text-[11px] px-2.5 py-1 rounded-full bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">
          <Lock className="w-3 h-3" /> TLS Validated
        </span>
      </div>

      {/* Main-Process Registered Scope Gate */}
      <div className="p-3.5 rounded-xl bg-[#0b1222] border border-amber-500/30 space-y-2.5 text-xs">
        <div className="flex flex-wrap items-center gap-2">
          <ShieldAlert className="w-4 h-4 text-amber-400 shrink-0" />
          <span className="text-slate-400">Origin:</span>
          <input
            value={originInput}
            onChange={(e) => setOriginInput(e.target.value)}
            className="bg-[#050912] border border-slate-700 rounded px-2.5 py-1 font-mono text-cyan-300 w-52"
            placeholder="https://example.com"
          />
          <span className="text-slate-400">Path:</span>
          <input
            value={pathPrefixInput}
            onChange={(e) => setPathPrefixInput(e.target.value)}
            className="bg-[#050912] border border-slate-700 rounded px-2.5 py-1 font-mono text-cyan-300 w-24"
            placeholder="/"
          />
          <label className="flex items-center gap-1.5 text-slate-300 cursor-pointer">
            <input
              type="checkbox"
              checked={allowPrivate}
              onChange={(e) => setAllowPrivate(e.target.checked)}
              className="accent-cyan-500"
            />
            Allow Private IPs
          </label>
          <button
            type="button"
            onClick={handleAuthorizeScope}
            className="ml-auto px-3 py-1 rounded-md bg-amber-600 hover:bg-amber-500 text-white font-semibold"
          >
            Authorize Scope
          </button>
        </div>
        {scopes.length > 0 && (
          <div className="flex flex-wrap items-center gap-2 pt-1 border-t border-slate-800">
            <span className="text-slate-500">Registered:</span>
            {scopes.map((s) => (
              <div
                key={s.id}
                className={`flex items-center gap-1.5 px-2 py-0.5 rounded border font-mono cursor-pointer ${
                  activeScopeId === s.id
                    ? "bg-emerald-500/15 border-emerald-500/40 text-emerald-300"
                    : "bg-[#050912] border-slate-700 text-slate-300"
                }`}
                onClick={() => setActiveScopeId(s.id)}
              >
                <span>{s.origin}{s.pathPrefix}{s.allowPrivate ? " (private)" : ""}</span>
                <button
                  type="button"
                  onClick={(e) => {
                    e.stopPropagation();
                    handleRemoveScope(s.id);
                  }}
                  className="text-slate-500 hover:text-rose-400"
                >
                  <Trash2 className="w-3 h-3" />
                </button>
              </div>
            ))}
          </div>
        )}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Request Editor */}
        <form onSubmit={handleSend} className="p-4 rounded-xl bg-[#0b1222] border border-slate-800 space-y-3">
          <div className="flex gap-2">
            <select
              value={method}
              onChange={(e) => setMethod(e.target.value)}
              className="bg-[#050912] border border-slate-700 rounded-lg px-2.5 py-2 text-xs font-mono font-bold text-cyan-300"
            >
              {["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"].map((m) => (
                <option key={m} value={m}>{m}</option>
              ))}
            </select>
            <input
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              className="flex-1 bg-[#050912] border border-slate-700 rounded-lg px-3 py-2 text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
              placeholder="https://example.com/path"
            />
            <button
              type="submit"
              disabled={loading}
              className="flex items-center gap-1.5 px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 disabled:opacity-60 text-xs font-semibold text-white"
            >
              <Send className="w-3.5 h-3.5" />
              {loading ? "Sending..." : "Send"}
            </button>
          </div>

          <div className="space-y-1">
            <div className="text-[10px] uppercase tracking-wider text-slate-500">Request Headers (Header: Value)</div>
            <textarea
              value={headersText}
              onChange={(e) => setHeadersText(e.target.value)}
              rows={4}
              className="w-full p-2.5 rounded-lg bg-[#050912] border border-slate-700 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500"
            />
          </div>

          <div className="space-y-1">
            <div className="text-[10px] uppercase tracking-wider text-slate-500">Request Body (POST / PUT / PATCH)</div>
            <textarea
              value={body}
              onChange={(e) => setBody(e.target.value)}
              rows={6}
              placeholder='{"hello":"world"}'
              className="w-full p-2.5 rounded-lg bg-[#050912] border border-slate-700 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500"
            />
          </div>

          {error && (
            <div className="p-2.5 rounded-lg bg-rose-500/15 border border-rose-500/30 text-xs text-rose-300">
              {error}
            </div>
          )}
        </form>

        {/* Response Viewer */}
        <div className="p-4 rounded-xl bg-[#0b1222] border border-slate-800 flex flex-col space-y-3">
          {response ? (
            <>
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                <div className="flex items-center gap-2 font-mono">
                  <span
                    className={`px-2 py-0.5 rounded font-bold ${
                      response.statusCode < 400
                        ? "bg-emerald-500/15 text-emerald-300"
                        : "bg-amber-500/15 text-amber-300"
                    }`}
                  >
                    HTTP {response.statusCode} {response.statusMessage}
                  </span>
                  <span className="text-slate-400">{response.timingMs} ms</span>
                  <span className="text-slate-500">{response.sizeBytes} B</span>
                  {response.truncated && <span className="text-amber-300">(truncated at 128 KB)</span>}
                </div>
                <div className="flex items-center gap-1">
                  <button
                    onClick={() => setResTab("body")}
                    className={`px-2 py-1 rounded text-xs ${resTab === "body" ? "bg-slate-800 text-cyan-300" : "text-slate-400"}`}
                  >
                    Body
                  </button>
                  <button
                    onClick={() => setResTab("headers")}
                    className={`px-2 py-1 rounded text-xs ${resTab === "headers" ? "bg-slate-800 text-cyan-300" : "text-slate-400"}`}
                  >
                    Headers ({response.headers.length})
                  </button>
                  <button
                    onClick={() => {
                      navigator.clipboard?.writeText(resTab === "body" ? response.body : JSON.stringify(response.headers, null, 2));
                      setCopied(true);
                      setTimeout(() => setCopied(false), 1500);
                    }}
                    className="p-1 text-slate-400 hover:text-cyan-300"
                    title="Copy"
                  >
                    {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                  </button>
                </div>
              </div>
              {resTab === "body" ? (
                <pre className="flex-1 max-h-80 overflow-auto p-3 rounded-lg bg-[#050912] border border-slate-800 text-[11px] font-mono text-slate-200 whitespace-pre-wrap break-all">
                  {response.body || "(empty response body)"}
                </pre>
              ) : (
                <div className="flex-1 max-h-80 overflow-auto rounded-lg border border-slate-800 bg-[#050912] divide-y divide-slate-800/70 text-[11px] font-mono">
                  {response.headers.map((h, i) => (
                    <div key={`${h.name}-${i}`} className="px-3 py-1.5 flex gap-2">
                      <span className="text-cyan-300 shrink-0">{h.name}:</span>
                      <span className="text-slate-300 break-all">{h.value}</span>
                    </div>
                  ))}
                </div>
              )}
            </>
          ) : (
            <div className="flex-1 flex items-center justify-center text-xs text-slate-500 py-20">
              Confirm scope &amp; authorization, then click Send to inspect a live response.
            </div>
          )}
        </div>
      </div>

      {/* Session HTTP History */}
      <div className="rounded-xl border border-slate-800 bg-[#0b1222] overflow-hidden">
        <div className="px-4 py-2.5 bg-slate-900/80 border-b border-slate-800 flex items-center gap-2 text-xs font-semibold text-slate-300">
          <History className="w-4 h-4 text-purple-300" /> Session HTTP History ({history.length})
        </div>
        <div className="max-h-56 overflow-y-auto divide-y divide-slate-800/70 text-xs font-mono">
          {history.map((h) => (
            <div key={h.id} className="px-4 py-2 flex items-center justify-between gap-3 hover:bg-slate-800/40">
              <div className="flex items-center gap-3 min-w-0">
                <span className="text-cyan-300 font-bold w-14 shrink-0">{h.method}</span>
                <span className="text-emerald-300 w-10 shrink-0">{h.statusCode}</span>
                <span className="text-slate-300 truncate">{h.url}</span>
              </div>
              <div className="flex items-center gap-3 shrink-0">
                <span className="text-slate-500">{h.timingMs} ms</span>
                <span className="text-slate-600">{h.timestamp}</span>
                <button
                  onClick={() => {
                    setMethod(h.method);
                    setUrl(h.url);
                    try {
                      setOriginInput(new URL(h.url).origin);
                    } catch {
                      /* ignore */
                    }
                  }}
                  className="text-[11px] px-2 py-0.5 rounded bg-slate-800 hover:bg-cyan-600/30 text-cyan-300"
                >
                  Load
                </button>
              </div>
            </div>
          ))}
          {history.length === 0 && (
            <div className="px-4 py-6 text-center text-slate-500 font-sans">
              No requests recorded yet. Run Scan Live or send a request above.
            </div>
          )}
        </div>
      </div>
    </section>
  );
}

export function DecoderPanel() {
  const [input, setInput] = useState("Optimus Watcher <security>");
  const [output, setOutput] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const transform = async (op: string) => {
    setError(null);
    try {
      switch (op) {
        case "b64enc":
          setOutput(btoa(unescape(encodeURIComponent(input))));
          break;
        case "b64dec":
          setOutput(decodeURIComponent(escape(atob(input.trim()))));
          break;
        case "urlenc":
          setOutput(encodeURIComponent(input));
          break;
        case "urldec":
          setOutput(decodeURIComponent(input));
          break;
        case "htmlenc":
          setOutput(
            input
              .replace(/&/g, "&amp;")
              .replace(/</g, "&lt;")
              .replace(/>/g, "&gt;")
              .replace(/"/g, "&quot;")
              .replace(/'/g, "&#39;")
          );
          break;
        case "hexenc":
          setOutput(
            Array.from(new TextEncoder().encode(input))
              .map((b) => b.toString(16).padStart(2, "0"))
              .join("")
          );
          break;
        case "sha256": {
          const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input));
          setOutput(
            Array.from(new Uint8Array(buf))
              .map((b) => b.toString(16).padStart(2, "0"))
              .join("")
          );
          break;
        }
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Conversion failed.");
    }
  };

  return (
    <section className="space-y-4">
      <div>
        <h1 className="text-2xl font-bold flex items-center gap-2">
          <ArrowRightLeft className="w-6 h-6 text-cyan-400" /> Decoder / Encoder Workbench
        </h1>
        <p className="text-xs text-slate-400 mt-0.5">
          100% local offline transformations — no data ever leaves your device.
        </p>
      </div>

      <div className="flex flex-wrap gap-2">
        {[
          { id: "b64enc", label: "Base64 Encode" },
          { id: "b64dec", label: "Base64 Decode" },
          { id: "urlenc", label: "URL Encode" },
          { id: "urldec", label: "URL Decode" },
          { id: "htmlenc", label: "HTML Encode" },
          { id: "hexenc", label: "Hex Encode" },
          { id: "sha256", label: "SHA-256 Hash" }
        ].map((btn) => (
          <button
            key={btn.id}
            onClick={() => transform(btn.id)}
            className="px-3 py-1.5 rounded-lg bg-[#0b1222] hover:bg-cyan-600/20 border border-slate-700 hover:border-cyan-500/40 text-xs font-medium text-slate-200 transition"
          >
            {btn.label}
          </button>
        ))}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="p-4 rounded-xl bg-[#0b1222] border border-slate-800 space-y-2">
          <div className="text-[10px] uppercase tracking-wider text-slate-400">Input</div>
          <textarea
            value={input}
            onChange={(e) => setInput(e.target.value)}
            rows={10}
            className="w-full p-3 rounded-lg bg-[#050912] border border-slate-700 text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
          />
        </div>
        <div className="p-4 rounded-xl bg-[#0b1222] border border-slate-800 space-y-2">
          <div className="flex items-center justify-between">
            <span className="text-[10px] uppercase tracking-wider text-cyan-300">Output</span>
            <button
              onClick={() => {
                navigator.clipboard?.writeText(output);
                setCopied(true);
                setTimeout(() => setCopied(false), 1500);
              }}
              className="flex items-center gap-1 text-xs text-slate-400 hover:text-cyan-300"
            >
              {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
              Copy
            </button>
          </div>
          <textarea
            readOnly
            value={output}
            rows={10}
            className="w-full p-3 rounded-lg bg-[#050912] border border-slate-700 text-xs font-mono text-emerald-300 focus:outline-none"
          />
          {error && <div className="text-xs text-rose-400">{error}</div>}
        </div>
      </div>
    </section>
  );
}

