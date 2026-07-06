import { SEV } from "../api.js";

export function SeverityBadge({ sev }) {
  const s = SEV[sev] || SEV.info;
  return (
    <span
      className="chip"
      style={{ color: s.c, borderColor: `${s.c}55`, background: `${s.c}14` }}
    >
      <span className="h-1.5 w-1.5 rounded-full" style={{ background: s.c }} />
      {s.label}
    </span>
  );
}

export function GradePill({ grade, score }) {
  const color =
    grade === "A" ? "#39ff88" :
    grade === "B" ? "#a3e635" :
    grade === "C" ? "#ffb020" :
    grade === "D" ? "#ff7a45" : "#ff2d55";
  return (
    <span
      className="inline-flex items-center gap-2 rounded-lg px-2.5 py-1 font-display font-700"
      style={{ color, background: `${color}14`, border: `1px solid ${color}44` }}
    >
      <span className="text-lg leading-none">{grade}</span>
      {score != null && <span className="text-xs font-mono opacity-70">{score}/100</span>}
    </span>
  );
}

export function RiskGauge({ score = 0, grade = "?", size = 180 }) {
  const r = size / 2 - 14;
  const c = 2 * Math.PI * r;
  const pct = Math.max(0, Math.min(100, score)) / 100;
  const dash = c * pct;
  const color =
    score < 25 ? "#39ff88" : score < 45 ? "#ffb020" : score < 70 ? "#ff7a45" : "#ff2d55";
  return (
    <div className="relative" style={{ width: size, height: size }}>
      <svg width={size} height={size} className="-rotate-90">
        <circle cx={size / 2} cy={size / 2} r={r} stroke="#1e1e33" strokeWidth="12" fill="none" />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={r}
          stroke={color}
          strokeWidth="12"
          fill="none"
          strokeLinecap="round"
          strokeDasharray={`${dash} ${c}`}
          style={{ filter: `drop-shadow(0 0 8px ${color}aa)`, transition: "stroke-dasharray .8s ease" }}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <div className="font-display text-4xl font-700" style={{ color }}>
          {grade}
        </div>
        <div className="font-mono text-xs text-mute mt-1">{score}/100 risk</div>
      </div>
    </div>
  );
}

export function Stat({ label, value, accent = "#e7e7f2", sub }) {
  return (
    <div className="card p-4">
      <div className="label">{label}</div>
      <div className="mt-1.5 font-display text-2xl font-700" style={{ color: accent }}>
        {value}
      </div>
      {sub && <div className="text-xs text-mute mt-0.5 font-mono">{sub}</div>}
    </div>
  );
}

export function SectionTitle({ kicker, title, right }) {
  return (
    <div className="flex items-end justify-between mb-4">
      <div>
        {kicker && <div className="label mb-1">{kicker}</div>}
        <h2 className="font-display text-xl font-600 text-ink">{title}</h2>
      </div>
      {right}
    </div>
  );
}
