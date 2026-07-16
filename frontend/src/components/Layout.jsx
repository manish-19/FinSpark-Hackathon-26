import { useEffect, useState } from "react";
import { NavLink, Outlet, Link } from "react-router-dom";
import { api } from "../api.js";

function Logo() {
  return (
    <Link to="/" className="flex items-center gap-3 group">
      <div className="relative h-9 w-9 shrink-0">
        <svg viewBox="0 0 40 40" className="h-9 w-9">
          <defs>
            <linearGradient id="lg" x1="0" y1="0" x2="1" y2="1">
              <stop offset="0" stopColor="#ff2d55" />
              <stop offset="1" stopColor="#a855f7" />
            </linearGradient>
          </defs>
          <circle cx="8" cy="20" r="4" fill="url(#lg)" />
          <circle cx="20" cy="9" r="4" fill="#00e5ff" />
          <circle cx="20" cy="31" r="4" fill="#00e5ff" />
          <circle cx="32" cy="20" r="4.5" fill="#ff2d55" />
          <path
            d="M11 18 L18 11 M11 22 L18 29 M23 11 L29 18 M23 29 L29 22"
            stroke="#ff5c78"
            strokeWidth="1.6"
            fill="none"
            className="animate-pulseline"
          />
        </svg>
      </div>
      <div className="leading-none">
        <div className="font-display text-lg font-700 tracking-tight text-ink">
          Causal<span className="text-crimson">Red</span>
        </div>
        <div className="label mt-1">provable defense</div>
      </div>
    </Link>
  );
}

const NAV = [
  { to: "/", label: "Command Center", icon: "◇" },
  { to: "/code", label: "Code Audit", icon: "⧉" },
];

export default function Layout() {
  const [health, setHealth] = useState(null);
  useEffect(() => {
    api.health().then(setHealth).catch(() => setHealth({ status: "down" }));
  }, []);

  return (
    <div className="min-h-screen flex">
      {/* Sidebar */}
      <aside className="w-64 shrink-0 border-r border-edge bg-panel/60 backdrop-blur-md flex flex-col">
        <div className="px-5 py-5 border-b border-edge">
          <Logo />
        </div>
        <nav className="flex-1 px-3 py-4 space-y-1">
          {NAV.map((n) => (
            <NavLink
              key={n.to}
              to={n.to}
              end
              className={({ isActive }) =>
                `flex items-center gap-3 rounded-xl px-3 py-2.5 text-sm font-medium transition-colors ${
                  isActive
                    ? "bg-crimson/10 text-crimson-soft border border-crimson/30"
                    : "text-mute hover:text-ink hover:bg-panel2"
                }`
              }
            >
              <span className="text-base">{n.icon}</span>
              {n.label}
            </NavLink>
          ))}
        </nav>
        <div className="px-4 py-4 border-t border-edge space-y-2">
          <div className="label">engine status</div>
          {health?.engines ? (
            <ul className="space-y-1.5 text-xs font-mono text-mute">
              {Object.entries(health.engines).map(([k, v]) => (
                <li key={k} className="flex items-center gap-2">
                  <span className="h-1.5 w-1.5 rounded-full bg-lime shadow-[0_0_6px_#39ff88]" />
                  <span className="text-ink/80 w-16">{k}</span>
                  <span className="truncate">{v}</span>
                </li>
              ))}
            </ul>
          ) : (
            <div className="text-xs font-mono text-amber">connecting…</div>
          )}
        </div>
      </aside>

      {/* Main */}
      <main className="flex-1 min-w-0 grid-bg">
        <div className="max-w-[1200px] mx-auto px-8 py-8">
          <Outlet />
        </div>
      </main>
    </div>
  );
}
