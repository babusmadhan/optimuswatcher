import React from "react";

interface RiskGaugeProps {
  score: number;
  band: "Low" | "Moderate" | "High" | "Critical";
}

export function RiskGauge({ score, band }: RiskGaugeProps) {
  const radius = 52;
  const circumference = 2 * Math.PI * radius;
  const clamped = Math.max(0, Math.min(100, score));
  const offset = circumference - (clamped / 100) * circumference;

  const colorMap = {
    Low: { stroke: "#10b981", text: "text-emerald-400", badge: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30" },
    Moderate: { stroke: "#f59e0b", text: "text-amber-400", badge: "bg-amber-500/15 text-amber-300 border-amber-500/30" },
    High: { stroke: "#f97316", text: "text-orange-400", badge: "bg-orange-500/15 text-orange-300 border-orange-500/30" },
    Critical: { stroke: "#f43f5e", text: "text-rose-400", badge: "bg-rose-500/15 text-rose-300 border-rose-500/30" }
  };
  const style = colorMap[band];

  return (
    <div className="flex flex-col items-center justify-center">
      <div className="relative w-36 h-36 flex items-center justify-center">
        <svg className="w-36 h-36 -rotate-90" viewBox="0 0 128 128">
          <circle
            cx="64"
            cy="64"
            r={radius}
            fill="none"
            stroke="#1e293b"
            strokeWidth="10"
          />
          <circle
            cx="64"
            cy="64"
            r={radius}
            fill="none"
            stroke={style.stroke}
            strokeWidth="10"
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={offset}
            className="transition-all duration-700 ease-out"
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className={`text-3xl font-bold tracking-tight ${style.text}`}>{clamped}</span>
          <span className="text-[10px] uppercase tracking-widest text-slate-400">/ 100 Risk</span>
        </div>
      </div>
      <span className={`mt-2 text-xs font-semibold px-2.5 py-0.5 rounded-full border ${style.badge}`}>
        {band} Exposure
      </span>
    </div>
  );
}

