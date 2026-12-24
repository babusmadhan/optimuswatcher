import React from "react";
import { Compass, X, ArrowLeft, ArrowRight, Check } from "lucide-react";
import { TOUR_STEPS } from "../data/learn";

interface TourModalProps {
  stepIndex: number;
  onStepChange: (index: number) => void;
  onClose: () => void;
}

export function TourModal({ stepIndex, onStepChange, onClose }: TourModalProps) {
  const step = TOUR_STEPS[stepIndex] || TOUR_STEPS[0];
  const total = TOUR_STEPS.length;
  const isFirst = stepIndex <= 0;
  const isLast = stepIndex >= total - 1;
  const percent = Math.round(((stepIndex + 1) / total) * 100);

  return (
    <div
      role="dialog"
      aria-modal="false"
      aria-label="Optimus Watcher Guided Tour"
      className="fixed bottom-5 right-5 z-50 w-96 max-w-[calc(100vw-2rem)] rounded-2xl bg-[#0e1729] border border-cyan-500/40 shadow-2xl shadow-black/60 p-5 space-y-3"
    >
      <div className="flex items-start justify-between gap-2">
        <div className="flex items-center gap-2 text-cyan-300">
          <Compass className="w-5 h-5 shrink-0" />
          <span className="text-xs font-bold uppercase tracking-wider">Guided Tour</span>
        </div>
        <button
          onClick={onClose}
          aria-label="Close tour"
          className="text-slate-400 hover:text-slate-200 p-0.5"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      <div className="w-full h-1.5 bg-slate-800 rounded-full overflow-hidden">
        <div
          className="h-full bg-gradient-to-r from-cyan-400 to-purple-400 transition-all duration-300"
          style={{ width: `${percent}%` }}
        />
      </div>

      <div className="space-y-1.5">
        <h3 className="text-sm font-bold text-slate-100">{step.title}</h3>
        <p className="text-xs text-slate-300 leading-relaxed">{step.summary}</p>
        <p className="text-[11px] text-purple-300 bg-[#050912] border border-purple-500/30 rounded-lg p-2">
          <strong>Tip:</strong> {step.tip}
        </p>
      </div>

      <div className="flex items-center justify-between pt-1">
        <span className="text-[11px] font-mono text-slate-500">
          Step {stepIndex + 1} / {total}
        </span>
        <div className="flex items-center gap-2">
          {!isFirst && (
            <button
              onClick={() => onStepChange(stepIndex - 1)}
              className="flex items-center gap-1 px-2.5 py-1 rounded-md bg-slate-800 hover:bg-slate-700 text-xs text-slate-200"
            >
              <ArrowLeft className="w-3.5 h-3.5" /> Back
            </button>
          )}
          {isLast ? (
            <button
              onClick={onClose}
              className="flex items-center gap-1 px-3 py-1 rounded-md bg-emerald-600 hover:bg-emerald-500 text-xs font-semibold text-white"
            >
              <Check className="w-3.5 h-3.5" /> Finish
            </button>
          ) : (
            <button
              onClick={() => onStepChange(stepIndex + 1)}
              className="flex items-center gap-1 px-3 py-1 rounded-md bg-cyan-600 hover:bg-cyan-500 text-xs font-semibold text-white"
            >
              Next <ArrowRight className="w-3.5 h-3.5" />
            </button>
          )}
        </div>
      </div>
    </div>
  );
}

