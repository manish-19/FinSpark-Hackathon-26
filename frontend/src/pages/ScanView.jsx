import { useEffect, useRef, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api } from "../api.js";
import CausalGraph from "../components/CausalGraph.jsx";
import ThreatTicker from "../components/ThreatTicker.jsx";
import { OwaspGrid, CvePanel, ApiInventory, ActiveProbes, NetworkPorts, AiExposure, VendorRisk } from "../components/Report.jsx";
import { RiskGauge, SectionTitle, SeverityBadge, Stat } from "../components/ui.jsx";

const STAGES = [
  "Passive recon — fetching headers & TLS",
  "Compiling structural causal model",
  "Discharging Z3 proof obligations",
  "Mapping MITRE ATT&CK techniques",
];

function Scanning({ url }) {
  const [stage, setStage] = useState(0);
  useEffect(() => {
    const t = setInterval(() => setStage((s) => Math.min(s + 1, STAGES.length - 1)), 900);
    return () => clearInterval(t);
  }, []);
  return (
    <div className="card p-10 relative overflow-hidden">
      <div className="absolute inset-x-0 top-0 h-24 bg-gradient-to-b from-crimson/20 to-transparent animate-scan" />
      <div className="relative">
        <div className="label mb-2">live assessment</div>
        <div className="font-display text-2xl font-700">
          Scanning <span className="text-crimson font-mono text-lg">{url}</span>
        </div>
        <ul className="mt-6 space-y-3 max-w-lg">
          {STAGES.map((s, i) => (
            <li key={i} className="flex items-center gap-3">
              <span
                className={`h-5 w-5 rounded-full grid place-items-center text-[10px] font-mono ${
                  i < stage
                    ? "bg-lime/20 text-lime"
                    : i === stage
                    ? "bg-crimson/20 text-crimson animate-pulseline"
                    : "bg-panel2 text-mute"
                }`}
              >
                {i < stage ? "✓" : i + 1}
              </span>
              <span className={i <= stage ? "text-ink" : "text-mute"}>{s}</span>
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
}

function ProofCard({ p }) {
  const exploit = p.verdict === "exploitable";
  return (
    <div
      className="card p-4"
      style={{ borderColor: exploit ? "#ff2d5544" : "#39ff8844" }}
    >
      <div className="flex items-center justify-between">
        <div className="font-display font-600 text-ink">{p.goal}</div>
        <span
          className="chip"
          style={
            exploit
              ? { color: "#ff2d55", borderColor: "#ff2d5555", background: "#ff2d5514" }
              : { color: "#39ff88", borderColor: "#39ff8855", background: "#39ff8814" }
          }
        >
          {exploit ? "⊢ EXPLOITABLE" : "⊬ NOT EXPLOITABLE"}
        </span>
      </div>
      <p className="text-sm text-mute mt-2 leading-relaxed">{p.explanation}</p>
      {p.ai_explanation && (
        <div className="mt-2 rounded-lg bg-volt/5 border border-volt/20 p-2.5">
          <div className="label text-volt/80 mb-1">✦ plain-English (AI)</div>
          <div className="text-sm text-ink leading-relaxed">{p.ai_explanation}</div>
        </div>
      )}
      {p.mitigating_assumption && (
        <div className="mt-3 rounded-lg bg-lime/5 border border-lime/20 p-2.5">
          <div className="label text-lime/80 mb-1">Z3-proven mitigation (UNSAT)</div>
          <div className="text-sm text-ink">{p.mitigating_assumption}</div>
        </div>
      )}
      {Object.keys(p.model || {}).length > 0 && (
        <details className="mt-2">
          <summary className="text-xs font-mono text-mute cursor-pointer hover:text-neon">
            satisfying model
          </summary>
          <pre className="text-[11px] font-mono text-neon/80 mt-1 overflow-x-auto">
            {JSON.stringify(p.model, null, 1)}
          </pre>
        </details>
      )}
    </div>
  );
}

export default function ScanView() {
  const { id } = useParams();
  const [scan, setScan] = useState(null);
  const [redteam, setRedteam] = useState(null);
  const timer = useRef(null);

  useEffect(() => {
    let alive = true;
    async function poll() {
      try {
        const s = await api.getScan(id);
        if (!alive) return;
        setScan(s);
        if (s.status === "complete" || s.status === "error") {
          clearInterval(timer.current);
          if (s.status === "complete") api.redTeam(id).then(setRedteam).catch(() => {});
        }
      } catch { /* keep polling */ }
    }
    poll();
    timer.current = setInterval(poll, 1200);
    return () => { alive = false; clearInterval(timer.current); };
  }, [id]);

  if (!scan) return <div className="text-mute font-mono">loading scan…</div>;

  if (scan.status === "queued" || scan.status === "scanning")
    return (
      <div className="space-y-4">
        <Back />
        <Scanning url={scan.url} />
      </div>
    );

  if (scan.status === "error")
    return (
      <div className="space-y-4">
        <Back />
        <div className="card p-8 border-crimson/40">
          <div className="font-display text-xl text-crimson">Assessment failed</div>
          <div className="text-mute mt-2 font-mono text-sm">{scan.error}</div>
        </div>
      </div>
    );

  const sev = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  scan.findings.forEach((f) => (sev[f.severity] += 1));
  const goals = scan.causal.nodes.filter((n) => n.kind === "goal");
  const exploitable = scan.proofs.filter((p) => p.verdict === "exploitable").length;

  return (
    <div className="space-y-8">
      <Back />
      <ThreatTicker />

      {/* Header */}
      <div className="flex flex-wrap items-center gap-6">
        <RiskGauge score={scan.risk_score} grade={scan.grade} />
        <div className="min-w-0 flex-1">
          <div className="label mb-1">assessment report</div>
          <h1 className="font-display text-3xl font-700 truncate">{scan.url}</h1>
          <div className="flex flex-wrap gap-2 mt-3">
            <span
              className="chip"
              style={
                scan.mode === "active"
                  ? { color: "#ff2d55", borderColor: "#ff2d5555", background: "#ff2d5514" }
                  : { color: "#00e5ff", borderColor: "#00e5ff44", background: "#00e5ff14" }
              }
            >
              {scan.mode === "active" ? "⚡ active scan" : "◇ passive scan"}
            </span>
            <span className="chip border-edge text-mute">
              TLS {scan.tls?.version || "n/a"}
            </span>
            <span className="chip border-edge text-mute">
              {scan.tls?.cipher || "no cipher"}
            </span>
            <span className="chip border-crimson/40 text-crimson-soft">
              {exploitable} proven attack chains
            </span>
            {scan.alert_sent && (
              <span
                className="chip"
                style={{ color: "#ffb020", borderColor: "#ffb02055", background: "#ffb02014" }}
                title={scan.alert_note}
              >
                🔔 alert dispatched
              </span>
            )}
          </div>
        </div>
      </div>

      {/* Severity stats */}
      <div className="grid grid-cols-3 md:grid-cols-4 lg:grid-cols-8 gap-3">
        <Stat label="Findings" value={scan.findings.length} accent="#00e5ff" />
        <Stat label="Critical" value={sev.critical} accent="#ff2d55" />
        <Stat label="High" value={sev.high} accent="#ff7a45" />
        <Stat label="Medium" value={sev.medium} accent="#ffb020" />
        <Stat label="Attack goals" value={goals.length} accent="#a855f7" />
        <Stat label="CVEs" value={scan.cves.length} accent={scan.cves.length ? "#ff2d55" : "#39ff88"} />
        <Stat label="APIs found" value={scan.apis.length} accent="#00e5ff" />
        <Stat label="MITRE tech" value={scan.mitre.length} />
      </div>

      {/* Causal graph */}
      <div>
        <SectionTitle
          kicker="the 'why' engine"
          title="Causal Attack Graph"
          right={
            <span className="text-xs font-mono text-mute">
              observation → <span className="text-volt">condition</span> →{" "}
              <span className="text-crimson">goal</span>
            </span>
          }
        />
        <CausalGraph graph={scan.causal} />
      </div>

      {/* Proofs + Interventions */}
      <div className="grid lg:grid-cols-2 gap-8">
        <div>
          <SectionTitle kicker="Z3 SMT solver" title="Formal Verification" />
          <div className="space-y-3">
            {scan.proofs.length ? (
              scan.proofs.map((p, i) => <ProofCard key={i} p={p} />)
            ) : (
              <div className="card p-6 text-mute text-sm">No proof obligations generated.</div>
            )}
          </div>
        </div>

        <div>
          <SectionTitle kicker="do()-calculus" title="Recommended Interventions" />
          <div className="space-y-3">
            {scan.causal.interventions.map((iv, i) => {
              const goal = goals.find((g) => g.id === iv.target_goal);
              return (
                <div key={i} className="card p-4">
                  <div className="flex items-center justify-between">
                    <div className="font-display font-600 text-ink">
                      {goal?.label || iv.target_goal}
                    </div>
                    <span className="chip text-lime border-lime/40 bg-lime/10">
                      residual {Math.round(iv.residual_risk * 100)}%
                    </span>
                  </div>
                  <div className="text-sm text-mute mt-2">
                    <span className="text-neon font-mono text-xs">do():</span> {iv.action}
                  </div>
                </div>
              );
            })}
          </div>

          {redteam?.next_actions?.length > 0 && (
            <div className="mt-6">
              <SectionTitle kicker="RL red-team (heuristic)" title="Adversary Next Moves" />
              <ul className="space-y-2">
                {redteam.next_actions.map((a, i) => (
                  <li key={i} className="card p-3 text-sm text-ink flex gap-2">
                    <span className="text-crimson font-mono">▸</span> {a}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      </div>

      {/* Active probe results (intrusive) */}
      {(scan.mode === "active" || scan.active_probes.length > 0) && (
        <div>
          <SectionTitle
            kicker="intrusive · authorized"
            title="Active Exploitation Probes"
            right={
              <span className="text-xs font-mono text-mute">
                <span className="text-crimson">
                  {scan.active_probes.filter((p) => p.result === "vulnerable").length} confirmed
                </span>{" "}
                / {scan.active_probes.length} probes
              </span>
            }
          />
          <ActiveProbes probes={scan.active_probes} note={scan.active_note} />
        </div>
      )}

      {/* Network exposure (active+authorized only) */}
      {scan.network?.length > 0 && (
        <div>
          <SectionTitle
            kicker="nmap-style · authorized"
            title="Network Exposure"
            right={<span className="text-xs font-mono text-mute">{scan.network.length} open ports</span>}
          />
          <NetworkPorts ports={scan.network} />
        </div>
      )}

      {/* OWASP Top 10 scorecard */}
      <div>
        <SectionTitle
          kicker="compliance"
          title="OWASP Top 10 (2021) Coverage"
          right={
            <span className="text-xs font-mono text-mute">
              {scan.owasp.filter((o) => o.status === "at_risk").length}/10 categories at risk
            </span>
          }
        />
        <OwaspGrid items={scan.owasp} />
      </div>

      {/* CVEs */}
      <div>
        <SectionTitle
          kicker="documented vulnerabilities"
          title="CVE Correlation"
          right={
            <span className="text-xs font-mono text-mute">
              <span className="text-crimson">
                {scan.cves.filter((c) => c.status === "detected").length} detected
              </span>{" "}
              ·{" "}
              <span className="text-amber">
                {scan.cves.filter((c) => c.status === "potential").length} potential
              </span>
            </span>
          }
        />
        <CvePanel cves={scan.cves} />
      </div>

      {/* Third-party / supply-chain vendor risk */}
      {scan.vendors?.length > 0 && (
        <div>
          <SectionTitle
            kicker="supply chain"
            title="Third-Party Vendor Risk"
            right={<span className="text-xs font-mono text-mute">{scan.vendors.length} detected</span>}
          />
          <VendorRisk vendors={scan.vendors} />
        </div>
      )}

      {/* AI-crawler exposure */}
      {scan.ai_exposure?.length > 0 && (
        <div>
          <SectionTitle
            kicker="data governance"
            title="AI Exposure"
            right={
              <span className="text-xs font-mono text-mute">
                {scan.ai_exposure.filter((c) => c.status === "exposed").length} exposed ·{" "}
                {scan.ai_exposure.length} checks
              </span>
            }
          />
          <AiExposure checks={scan.ai_exposure} />
        </div>
      )}

      {/* API inventory */}
      <div>
        <SectionTitle
          kicker="all detected apis"
          title="API Attack Surface"
          right={
            <span className="text-xs font-mono text-mute">OWASP API Security Top 10 · 2023</span>
          }
        />
        <ApiInventory apis={scan.apis} />
      </div>

      {/* Findings + MITRE */}
      <div>
        <SectionTitle
          kicker="raw evidence"
          title="Findings"
          right={<span className="text-xs font-mono text-mute">{scan.findings.length} total</span>}
        />
        <div className="card divide-y divide-edge max-h-[30rem] overflow-y-auto">
          {scan.findings.map((f) => (
            <div key={f.id} className="p-4 flex flex-wrap items-start gap-3">
              <SeverityBadge sev={f.severity} />
              <div className="min-w-0 flex-1">
                <div className="font-medium text-ink">{f.title}</div>
                <div className="text-sm text-mute mt-0.5 font-mono">{f.evidence}</div>
                <div className="text-sm text-lime/70 mt-1">↳ {f.remediation}</div>
              </div>
              <div className="flex gap-1.5">
                {f.mitre.map((m) => (
                  <span key={m} className="chip border-volt/40 text-volt bg-volt/10">
                    {m}
                  </span>
                ))}
              </div>
            </div>
          ))}
        </div>
      </div>

      {scan.mitre.length > 0 && (
        <div>
          <SectionTitle kicker="knowledge graph" title="MITRE ATT&CK Coverage" />
          <div className="flex flex-wrap gap-2">
            {scan.mitre.map((t) => (
              <a
                key={t.id}
                href={t.url}
                target="_blank"
                rel="noreferrer"
                className="card px-3 py-2 hover:border-volt/50 transition-colors"
              >
                <div className="font-mono text-xs text-volt">{t.id}</div>
                <div className="text-sm text-ink">{t.name}</div>
                <div className="text-[11px] text-mute">{t.tactic}</div>
              </a>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

function Back() {
  return (
    <Link to="/" className="text-mute hover:text-crimson font-mono text-sm inline-flex items-center gap-1">
      ← command center
    </Link>
  );
}
