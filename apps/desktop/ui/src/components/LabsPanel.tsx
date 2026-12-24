import React, { useState } from "react";
import { FlaskConical, CheckCircle2, Circle, BookOpen, ExternalLink, ShieldCheck } from "lucide-react";
import {
  buildLabScope,
  computeLabProgress,
  GUIDED_LABS,
  type GuidedLab,
  type LabTargetScreen
} from "../data/labs";
import { createScopeViaBridge } from "../ipcBridge";

interface LabsPanelProps {
  completedItems: Record<string, boolean>;
  onToggleItem: (itemId: string) => void;
  onStartLab: (url: string, allowPrivate: boolean) => void;
  onOpenScreen: (screen: LabTargetScreen) => void;
}

export function LabsPanel({
  completedItems,
  onToggleItem,
  onStartLab,
  onOpenScreen
}: LabsPanelProps) {
  const [selectedLabId, setSelectedLabId] = useState<GuidedLab["id"]>("juice-shop");
  const [labUrls, setLabUrls] = useState<Record<string, string>>({
    "juice-shop": "http://127.0.0.1:3000",
    dvwa: "http://127.0.0.1:8080",
    webgoat: "http://127.0.0.1:8080/WebGoat"
  });
  const [activeNoteId, setActiveNoteId] = useState<string | null>(null);
  const [status, setStatus] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const selectedLab = GUIDED_LABS.find((l) => l.id === selectedLabId) || GUIDED_LABS[0];
  const progress = computeLabProgress(selectedLab, completedItems);

  const handleLaunchLabScope = async (lab: GuidedLab) => {
    setError(null);
    setStatus(null);
    try {
      const targetUrl = (labUrls[lab.id] || lab.defaultUrl).trim();
      const scopeInput = buildLabScope(lab, targetUrl);
      const res = await createScopeViaBridge(scopeInput);
      if (res.error || !res.scope) {
        setError(res.error || "Could not create local lab scope.");
        return;
      }
      setStatus(
        `Created private-lab scope for ${res.scope.origin}${res.scope.pathPrefix} (allowPrivate=true only for this lab).`
      );
      onStartLab(targetUrl, true);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Invalid lab URL.");
    }
  };

  return (
    <section className="space-y-5">
      <div>
        <h1 className="text-2xl font-bold flex items-center gap-2">
          <FlaskConical className="w-6 h-6 text-cyan-400" /> Guided Security Labs
        </h1>
        <p className="text-xs text-slate-400 mt-0.5">
          Practice on authorized local training apps. Private/loopback IP access is enabled only for the specific lab scope you create.
        </p>
      </div>

      {/* Lab Selector Cards */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        {GUIDED_LABS.map((lab) => {
          const p = computeLabProgress(lab, completedItems);
          const active = lab.id === selectedLabId;
          return (
            <button
              key={lab.id}
              onClick={() => setSelectedLabId(lab.id)}
              className={`text-left p-4 rounded-xl border transition space-y-2 ${
                active
                  ? "bg-gradient-to-br from-cyan-500/15 to-purple-500/10 border-cyan-500/40"
                  : "bg-[#0b1222] border-slate-800 hover:border-slate-700"
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold text-sm text-slate-100">{lab.name}</span>
                <span className="text-[11px] font-mono text-cyan-300">{p.percent}%</span>
              </div>
              <p className="text-xs text-slate-400">{lab.tagline}</p>
              <div className="w-full h-1.5 bg-slate-800 rounded-full overflow-hidden">
                <div
                  className="h-full bg-gradient-to-r from-cyan-400 to-emerald-400 transition-all"
                  style={{ width: `${p.percent}%` }}
                />
              </div>
              <div className="text-[11px] font-mono text-slate-300">{p.label}</div>
            </button>
          );
        })}
      </div>

      {/* Active Lab Scope Bar */}
      <div className="p-4 rounded-xl bg-[#0b1222] border border-slate-800 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-lg font-semibold text-cyan-300">{selectedLab.name}</h2>
            <p className="text-xs text-slate-400">{progress.label}</p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <input
              aria-label={`${selectedLab.name} URL`}
              value={labUrls[selectedLab.id] || selectedLab.defaultUrl}
              onChange={(e) => setLabUrls((prev) => ({ ...prev, [selectedLab.id]: e.target.value }))}
              className="bg-[#050912] border border-slate-700 rounded-lg px-3 py-1.5 text-xs font-mono text-slate-200 w-64"
            />
            <button
              onClick={() => handleLaunchLabScope(selectedLab)}
              className="flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-xs font-semibold text-white"
            >
              <ShieldCheck className="w-3.5 h-3.5" /> Create Lab Scope &amp; Scan
            </button>
          </div>
        </div>
        {status && (
          <div className="text-xs p-2.5 rounded-lg bg-emerald-500/15 border border-emerald-500/30 text-emerald-300">
            {status}
          </div>
        )}
        {error && (
          <div className="text-xs p-2.5 rounded-lg bg-rose-500/15 border border-rose-500/30 text-rose-300">
            {error}
          </div>
        )}
      </div>

      {/* Guided Checklist */}
      <div className="space-y-2.5">
        {selectedLab.items.map((item) => {
          const done = Boolean(completedItems[item.id]);
          const noteOpen = activeNoteId === item.id;
          return (
            <div
              key={item.id}
              className={`p-4 rounded-xl bg-[#0b1222] border transition space-y-2 ${
                done ? "border-emerald-500/30" : "border-slate-800"
              }`}
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <button
                  onClick={() => onToggleItem(item.id)}
                  className="flex items-center gap-2.5 text-left min-w-0"
                >
                  {done ? (
                    <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                  ) : (
                    <Circle className="w-4 h-4 text-slate-500 shrink-0" />
                  )}
                  <span className={`text-sm font-medium ${done ? "text-emerald-300 line-through" : "text-slate-100"}`}>
                    {item.title}
                  </span>
                  <span className="text-[10px] uppercase px-1.5 py-0.5 rounded bg-slate-800 text-slate-400">
                    {item.category}
                  </span>
                </button>
                <div className="flex items-center gap-2 shrink-0">
                  <button
                    onClick={() => setActiveNoteId(noteOpen ? null : item.id)}
                    className="flex items-center gap-1 px-2.5 py-1 rounded-md bg-purple-500/15 hover:bg-purple-500/25 border border-purple-500/30 text-xs text-purple-300"
                  >
                    <BookOpen className="w-3 h-3" /> Learning Note
                  </button>
                  <button
                    onClick={() => onOpenScreen(item.suggestedScreen)}
                    className="flex items-center gap-1 px-2.5 py-1 rounded-md bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-cyan-300"
                  >
                    <ExternalLink className="w-3 h-3" /> Open Tool
                  </button>
                </div>
              </div>
              <p className="text-xs text-slate-400 pl-6">{item.hint}</p>
              {noteOpen && (
                <div className="ml-6 p-3 rounded-lg bg-[#050912] border border-purple-500/30 text-xs text-slate-200 leading-relaxed">
                  <strong className="text-purple-300">Learning Note:</strong> {item.learningNote}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </section>
  );
}

