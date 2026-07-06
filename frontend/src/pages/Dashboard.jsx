import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { api } from "../api.js";
import { GradePill, SectionTitle, Stat } from "../components/ui.jsx";
import ThreatTicker from "../components/ThreatTicker.jsx";

function AttachBar({ onAttached }) {
  const [url, setUrl] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [mode, setMode] = useState("passive");
  const [authorized, setAuthorized] = useState(false);
  const nav = useNavigate();

  const activeReady = mode === "passive" || authorized;

  async function submit(e) {
    e.preventDefault();
    if (!url.trim() || !activeReady) return;
    setBusy(true);
    setErr("");
    try {
      const site = await api.attachSite(url.trim());
      const scan = await api.startScan(site.url, site.id, { mode, authorized });
      onAttached?.();
      nav(`/scan/${scan.id}`);
    } catch (e) {
      setErr(String(e.message || e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-3">
      <form onSubmit={submit} className="card p-1.5 flex items-center gap-2 shadow-glow">
        <span className="pl-3 pr-1 text-crimson font-mono text-sm">https://</span>
        <input
          value={url}
          onChange={(e) => setUrl(e.target.value)}
          placeholder="attach a company website to safeguard…"
          className="flex-1 bg-transparent outline-none py-2.5 font-mono text-sm text-ink placeholder:text-mute"
        />
        <button className="btn-primary" disabled={busy || !activeReady}>
          {busy ? "Deploying…" : mode === "active" ? "Attach & Attack" : "Attach & Scan"}
        </button>
      </form>

      {/* mode selector */}
      <div className="flex flex-wrap items-center gap-3">
        <div className="inline-flex rounded-xl border border-edge overflow-hidden text-sm">
          {[
            ["passive", "◇ Passive", "safe recon"],
            ["active", "⚡ Active", "intrusive"],
          ].map(([m, label, sub]) => (
            <button
              key={m}
              type="button"
              onClick={() => setMode(m)}
              className={`px-3.5 py-2 font-medium transition-colors ${
                mode === m
                  ? m === "active"
                    ? "bg-crimson/15 text-crimson-soft"
                    : "bg-neon/10 text-neon"
                  : "text-mute hover:text-ink"
              }`}
              title={sub}
            >
              {label}
            </button>
          ))}
        </div>

        {mode === "active" ? (
          <label className="flex items-center gap-2 text-xs text-mute cursor-pointer select-none">
            <input
              type="checkbox"
              checked={authorized}
              onChange={(e) => setAuthorized(e.target.checked)}
              className="accent-crimson h-4 w-4"
            />
            <span className={authorized ? "text-amber" : ""}>
              I am authorized to actively test this target (owner / written permission).
            </span>
          </label>
        ) : (
          <span className="text-xs text-mute font-mono">
            Passive mode sends only browser-like GETs — non-intrusive.
          </span>
        )}
      </div>

      {mode === "active" && (
        <div className="text-[11px] font-mono text-mute/80 leading-relaxed">
          ⚡ Active mode sends crafted, <span className="text-amber">non-destructive</span> probes
          (reflected-XSS canaries, error-based SQLi, read-only path-traversal, open-redirect, CORS,
          HTTP-method &amp; sensitive-file checks). Rate-limited &amp; budget-capped. Only permitted on
          attached sites you own.
        </div>
      )}
      {err && <div className="text-xs text-crimson font-mono">{err}</div>}
    </div>
  );
}

function SiteCard({ site, onScan, onRemove }) {
  return (
    <div className="card p-4 hover:border-crimson/40 transition-colors group">
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="font-display font-600 text-ink truncate">{site.label}</div>
          <div className="font-mono text-xs text-mute truncate mt-0.5">{site.url}</div>
        </div>
        {site.last_scan_id ? (
          <GradePill grade={site.last_grade} score={site.last_risk_score} />
        ) : (
          <span className="chip text-mute border-edge">unscanned</span>
        )}
      </div>
      <div className="mt-4 flex items-center gap-2">
        <button className="btn-ghost text-sm py-1.5 flex-1" onClick={() => onScan(site)}>
          Re-scan
        </button>
        {site.last_scan_id && (
          <button
            className="btn-ghost text-sm py-1.5"
            onClick={() => onScan(site, site.last_scan_id)}
          >
            View
          </button>
        )}
        <button
          className="btn text-sm py-1.5 px-3 text-mute hover:text-crimson"
          onClick={() => onRemove(site.id)}
          title="Detach"
        >
          ✕
        </button>
      </div>
    </div>
  );
}

export default function Dashboard() {
  const [sites, setSites] = useState([]);
  const [loading, setLoading] = useState(true);
  const nav = useNavigate();

  const refresh = () =>
    api.listSites().then((s) => { setSites(s); setLoading(false); }).catch(() => setLoading(false));

  useEffect(() => { refresh(); }, []);

  async function scan(site, existing) {
    if (existing) return nav(`/scan/${existing}`);
    const s = await api.startScan(site.url, site.id);
    nav(`/scan/${s.id}`);
  }
  async function remove(id) {
    await api.detachSite(id);
    refresh();
  }

  const scanned = sites.filter((s) => s.last_scan_id);
  const avg = scanned.length
    ? Math.round(scanned.reduce((a, s) => a + s.last_risk_score, 0) / scanned.length)
    : 0;
  const atRisk = scanned.filter((s) => s.last_risk_score >= 45).length;

  return (
    <div className="space-y-8">
      <ThreatTicker />

      {/* Hero */}
      <div className="card p-7 relative overflow-hidden">
        <div className="absolute -right-16 -top-16 h-56 w-56 rounded-full bg-crimson/10 blur-3xl" />
        <div className="relative">
          <div className="label mb-2">neuro-symbolic · causal · formally verified</div>
          <h1 className="font-display text-3xl font-700 tracking-tight leading-tight">
            Don't just detect attacks.{" "}
            <span className="text-crimson">Prove</span> why they work — and prove the fix.
          </h1>
          <p className="text-mute mt-2 max-w-2xl">
            Attach a website. CausalRed maps its live attack surface, builds a causal
            model of <em>why</em> each attack chain is exploitable, and machine-checks the
            result with the Z3 theorem prover.
          </p>
          <div className="mt-5 max-w-2xl">
            <AttachBar onAttached={refresh} />
          </div>
        </div>
      </div>

      {/* Fleet stats */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        <Stat label="Attached sites" value={sites.length} accent="#00e5ff" />
        <Stat label="Assessed" value={scanned.length} />
        <Stat label="Fleet risk (avg)" value={`${avg}`} accent={avg >= 45 ? "#ff2d55" : "#39ff88"} sub="0–100" />
        <Stat label="At risk" value={atRisk} accent={atRisk ? "#ff7a45" : "#39ff88"} sub="risk ≥ 45" />
      </div>

      {/* Fleet */}
      <div>
        <SectionTitle kicker="protected fleet" title="Safeguarded Websites" />
        {loading ? (
          <div className="text-mute font-mono text-sm">loading fleet…</div>
        ) : sites.length === 0 ? (
          <div className="card p-10 text-center">
            <div className="text-4xl mb-3 opacity-40">◇</div>
            <div className="font-display text-lg text-ink">No sites attached yet</div>
            <div className="text-mute text-sm mt-1">
              Paste a domain above to run your first provable assessment.
            </div>
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            {sites.map((s) => (
              <SiteCard key={s.id} site={s} onScan={scan} onRemove={remove} />
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
