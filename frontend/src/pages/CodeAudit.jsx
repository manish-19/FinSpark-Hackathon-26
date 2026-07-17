import { useRef, useState } from "react";
import { api } from "../api.js";
import { OwaspGrid } from "../components/Report.jsx";
import { RiskGauge, SectionTitle, SeverityBadge, Stat } from "../components/ui.jsx";

const CONF_COLOR = { high: "#ff2d55", medium: "#ffb020", low: "#8a8aa8" };

function FindingRow({ f }) {
  return (
    <div className="p-4 flex flex-wrap items-start gap-3">
      <SeverityBadge sev={f.severity} />
      <div className="min-w-0 flex-1">
        <div className="font-medium text-ink">{f.title}</div>
        <div className="font-mono text-xs text-neon/80 mt-0.5">
          {f.file}:{f.line}
        </div>
        {f.snippet && (
          <pre className="mt-1.5 text-[11px] font-mono text-mute bg-void/60 border border-edge rounded-lg px-2.5 py-1.5 overflow-x-auto">
            {f.snippet}
          </pre>
        )}
        {f.exploit_impact && (
          <div className="text-sm text-crimson-soft mt-1.5">⚔ Exploit impact: {f.exploit_impact}</div>
        )}
        <div className="text-sm text-lime/70 mt-1.5">↳ {f.remediation}</div>
      </div>
      <div className="flex flex-col items-end gap-1.5">
        <div className="flex gap-1.5">
          {f.cwe && (
            <a
              href={`https://cwe.mitre.org/data/definitions/${f.cwe.replace("CWE-", "")}.html`}
              target="_blank"
              rel="noreferrer"
              className="chip border-crimson/40 text-crimson-soft"
            >
              {f.cwe}
            </a>
          )}
          {f.owasp && <span className="chip border-volt/40 text-volt bg-volt/10">{f.owasp}</span>}
        </div>
        <span className="text-[10px] font-mono" style={{ color: CONF_COLOR[f.confidence] }}>
          {f.confidence} confidence
        </span>
      </div>
    </div>
  );
}

export default function CodeAudit() {
  const [url, setUrl] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [result, setResult] = useState(null);
  const fileRef = useRef(null);

  async function run(withFile) {
    setBusy(true);
    setErr("");
    setResult(null);
    try {
      const fd = new FormData();
      if (withFile && fileRef.current?.files?.[0]) {
        fd.append("file", fileRef.current.files[0]);
      } else if (url.trim()) {
        fd.append("github_url", url.trim());
      } else {
        setErr("Enter a GitHub URL or choose a file.");
        setBusy(false);
        return;
      }
      const r = await api.codeScan(fd);
      setResult(r);
      if (r.error) setErr(r.error);
    } catch (e) {
      setErr(String(e.message || e));
    } finally {
      setBusy(false);
    }
  }

  const sev = result?.summary || {};

  return (
    <div className="space-y-8">
      {/* Hero / input */}
      <div className="card p-7 relative overflow-hidden">
        <div className="absolute -right-16 -top-16 h-56 w-56 rounded-full bg-volt/10 blur-3xl" />
        <div className="relative">
          <div className="label mb-2">static analysis · SAST · deterministic</div>
          <h1 className="font-display text-3xl font-700 tracking-tight leading-tight">
            Audit a codebase like a <span className="text-crimson">security engineer</span>.
          </h1>
          <p className="text-mute mt-2 max-w-2xl">
            Point at a public GitHub repo or upload an archive. CausalRed scans for secrets,
            injection, weak crypto, insecure deserialization, IaC misconfig and risky
            dependencies — every finding mapped to CWE + OWASP. Code is read in memory and
            never executed.
          </p>

          <div className="mt-5 max-w-2xl space-y-3">
            <form
              onSubmit={(e) => {
                e.preventDefault();
                run(false);
              }}
              className="card p-1.5 flex items-center gap-2 shadow-glow"
            >
              <span className="pl-3 pr-1 text-crimson font-mono text-sm">github.com/</span>
              <input
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder="owner/repository"
                className="flex-1 bg-transparent outline-none py-2.5 font-mono text-sm text-ink placeholder:text-mute"
              />
              <button className="btn-primary" disabled={busy}>
                {busy ? "Auditing…" : "Audit repo"}
              </button>
            </form>

            <div className="flex items-center gap-3">
              <span className="text-xs text-mute font-mono">or upload a .zip / source file:</span>
              <input
                ref={fileRef}
                type="file"
                accept=".zip,.py,.js,.ts,.java,.go,.php,.rb,.yml,.yaml,.tf"
                className="text-xs text-mute file:mr-2 file:rounded-lg file:border file:border-edge file:bg-panel2 file:text-ink file:px-3 file:py-1.5 file:cursor-pointer"
              />
              <button className="btn-ghost text-sm py-1.5" onClick={() => run(true)} disabled={busy}>
                Audit file
              </button>
            </div>
            {err && <div className="text-xs text-crimson font-mono">{err}</div>}
          </div>
        </div>
      </div>

      {busy && (
        <div className="card p-8 text-center text-mute font-mono text-sm">
          cloning & analyzing source…
        </div>
      )}

      {result && !result.error && (
        <>
          {/* Header */}
          <div className="flex flex-wrap items-center gap-6">
            <RiskGauge score={result.risk_score} grade={result.grade} />
            <div className="min-w-0 flex-1">
              <div className="label mb-1">code audit report</div>
              <h2 className="font-display text-2xl font-700 truncate">{result.source}</h2>
              <div className="flex flex-wrap gap-2 mt-3">
                <span className="chip border-edge text-mute">
                  {result.files_scanned} files scanned
                </span>
                {Object.entries(result.languages || {}).map(([l, n]) => (
                  <span key={l} className="chip border-neon/30 text-neon">
                    {l} · {n}
                  </span>
                ))}
              </div>
            </div>
          </div>

          {/* Severity stats */}
          <div className="grid grid-cols-3 md:grid-cols-6 gap-3">
            <Stat label="Findings" value={result.findings.length} accent="#00e5ff" />
            <Stat label="Critical" value={sev.critical || 0} accent="#ff2d55" />
            <Stat label="High" value={sev.high || 0} accent="#ff7a45" />
            <Stat label="Medium" value={sev.medium || 0} accent="#ffb020" />
            <Stat label="Low" value={sev.low || 0} accent="#00e5ff" />
            <Stat
              label="OWASP at risk"
              value={(result.owasp || []).filter((o) => o.status === "at_risk").length}
              accent="#a855f7"
            />
          </div>

          {/* OWASP coverage */}
          <div>
            <SectionTitle kicker="compliance" title="OWASP Top 10 Coverage" />
            <OwaspGrid items={result.owasp} />
          </div>

          {/* Findings */}
          <div>
            <SectionTitle
              kicker="static analysis"
              title="Findings"
              right={<span className="text-xs font-mono text-mute">{result.findings.length} total</span>}
            />
            {result.findings.length ? (
              <div className="card divide-y divide-edge max-h-[38rem] overflow-y-auto">
                {result.findings.map((f) => (
                  <FindingRow key={f.id} f={f} />
                ))}
              </div>
            ) : (
              <div className="card p-8 text-center text-lime/80 font-mono text-sm">
                No security issues detected by the rule set. ✓
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
}
