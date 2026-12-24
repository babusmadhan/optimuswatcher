import React, { useMemo, useState } from "react";
import { BookOpen, Compass, GraduationCap, Search, ExternalLink, CheckCircle2 } from "lucide-react";
import { TAB_CONCEPTS, TUTORIALS, type LearnScreenId } from "../data/learn";

interface LearnPanelProps {
  onOpenScreen: (screen: LearnScreenId) => void;
  onStartTour: () => void;
  completedTutorials?: Record<string, boolean>;
  onToggleTutorial?: (id: string) => void;
}

export function LearnPanel({
  onOpenScreen,
  onStartTour,
  completedTutorials: externalCompleted,
  onToggleTutorial
}: LearnPanelProps) {
  const [tab, setTab] = useState<"tutorials" | "concepts">("tutorials");
  const [search, setSearch] = useState("");
  const [localCompleted, setLocalCompleted] = useState<Record<string, boolean>>({});
  const completedTutorials = externalCompleted ?? localCompleted;
  const toggleTutorial = (id: string) => {
    if (onToggleTutorial) {
      onToggleTutorial(id);
    } else {
      setLocalCompleted((prev) => ({ ...prev, [id]: !prev[id] }));
    }
  };

  const filteredConcepts = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return TAB_CONCEPTS;
    return TAB_CONCEPTS.filter(
      (c) =>
        c.title.toLowerCase().includes(q) ||
        c.group.toLowerCase().includes(q) ||
        c.whatItIs.toLowerCase().includes(q) ||
        c.whyItMatters.toLowerCase().includes(q)
    );
  }, [search]);

  return (
    <section className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold flex items-center gap-2">
            <GraduationCap className="w-6 h-6 text-cyan-400" /> Learn Optimus Watcher
          </h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Step-by-step tutorials and plain-language explanations for every tab and security concept.
          </p>
        </div>
        <button
          onClick={onStartTour}
          className="flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-gradient-to-r from-cyan-600 to-purple-600 hover:from-cyan-500 hover:to-purple-500 text-xs font-semibold text-white"
        >
          <Compass className="w-4 h-4" /> Start Interactive Tour
        </button>
      </div>

      {/* Sub-tabs */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 pb-3">
        <div className="flex gap-2">
          <button
            onClick={() => setTab("tutorials")}
            className={`px-3.5 py-1.5 rounded-lg text-xs font-medium border transition ${
              tab === "tutorials"
                ? "bg-cyan-500/20 border-cyan-500/40 text-cyan-200"
                : "bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200"
            }`}
          >
            Tutorials ({TUTORIALS.length})
          </button>
          <button
            onClick={() => setTab("concepts")}
            className={`px-3.5 py-1.5 rounded-lg text-xs font-medium border transition ${
              tab === "concepts"
                ? "bg-cyan-500/20 border-cyan-500/40 text-cyan-200"
                : "bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200"
            }`}
          >
            Tab Guide ({TAB_CONCEPTS.length})
          </button>
        </div>
        {tab === "concepts" && (
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-2" />
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search tabs or concepts..."
              className="pl-8 pr-3 py-1.5 rounded-lg bg-[#0b1222] border border-slate-700 text-xs focus:outline-none focus:border-cyan-500"
            />
          </div>
        )}
      </div>

      {/* Tutorials View */}
      {tab === "tutorials" && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {TUTORIALS.map((tut) => {
            const done = Boolean(completedTutorials[tut.id]);
            return (
              <div
                key={tut.id}
                className={`p-5 rounded-xl bg-[#0b1222] border space-y-3 transition ${
                  done ? "border-emerald-500/40" : "border-slate-800"
                }`}
              >
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="text-[10px] uppercase font-bold px-2 py-0.5 rounded bg-purple-500/15 text-purple-300 border border-purple-500/30">
                        {tut.level}
                      </span>
                      <span className="text-[11px] font-mono text-slate-500">{tut.duration}</span>
                    </div>
                    <h2 className="text-base font-semibold text-slate-100 mt-1.5">{tut.title}</h2>
                  </div>
                  <button
                    onClick={() => toggleTutorial(tut.id)}
                    className={`p-1 rounded-md transition ${
                      done ? "text-emerald-400" : "text-slate-500 hover:text-slate-300"
                    }`}
                    title={done ? "Completed" : "Mark tutorial complete"}
                  >
                    <CheckCircle2 className="w-5 h-5" />
                  </button>
                </div>
                <p className="text-xs text-slate-400">{tut.goal}</p>
                <ol className="list-decimal list-inside space-y-1.5 text-xs text-slate-300 bg-[#050912] border border-slate-800 rounded-lg p-3">
                  {tut.steps.map((step, i) => (
                    <li key={i}>{step}</li>
                  ))}
                </ol>
                <button
                  onClick={() => onOpenScreen(tut.targetScreen)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-cyan-600/25 border border-slate-700 text-xs font-medium text-cyan-300"
                >
                  <ExternalLink className="w-3.5 h-3.5" /> Try It Now
                </button>
              </div>
            );
          })}
        </div>
      )}

      {/* Tab Concepts View */}
      {tab === "concepts" && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {filteredConcepts.map((c) => (
            <div
              key={c.id}
              className="p-4 rounded-xl bg-[#0b1222] border border-slate-800 space-y-2.5"
            >
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <BookOpen className="w-4 h-4 text-cyan-400 shrink-0" />
                  <h3 className="font-semibold text-sm text-slate-100">{c.title}</h3>
                  <span className="text-[10px] uppercase px-1.5 py-0.5 rounded bg-slate-800 text-slate-400">
                    {c.group}
                  </span>
                </div>
                <button
                  onClick={() => onOpenScreen(c.id)}
                  className="text-[11px] text-cyan-400 hover:text-cyan-300 shrink-0"
                >
                  Open →
                </button>
              </div>
              <div className="text-xs text-slate-300">
                <strong className="text-cyan-300">What it is:</strong> {c.whatItIs}
              </div>
              <div className="text-xs text-slate-300">
                <strong className="text-purple-300">Why it matters:</strong> {c.whyItMatters}
              </div>
              <ul className="list-disc list-inside text-[11px] text-slate-400 bg-[#050912] border border-slate-800 rounded-lg p-2.5 space-y-1">
                {c.howToUse.map((tip, idx) => (
                  <li key={idx}>{tip}</li>
                ))}
              </ul>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}

