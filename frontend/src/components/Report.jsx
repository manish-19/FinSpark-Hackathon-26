import { SeverityBadge } from "./ui.jsx";

/* ---------------- OWASP Top 10 scorecard ---------------- */
export function OwaspGrid({ items }) {
  if (!items?.length) return null;
  return (
    <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-3">
      {items.map((o) => {
        const risk = o.status === "at_risk";
        return (
          <div
            key={o.id}
            className="card p-3.5"
            style={{
              borderColor: risk ? "#ff2d5544" : "#39ff8822",
              background: risk ? "rgba(255,45,85,0.05)" : undefined,
            }}
          >
            <div className="flex items-center justify-between">
              <span
                className="font-display font-700 text-sm"
                style={{ color: risk ? "#ff5c78" : "#39ff88" }}
              >
                {o.id}
              </span>
              <span
                className="h-2 w-2 rounded-full"
                style={{
                  background: risk ? "#ff2d55" : "#39ff88",
                  boxShadow: `0 0 8px ${risk ? "#ff2d55" : "#39ff88"}`,
                }}
              />
            </div>
            <div className="text-xs text-ink mt-1.5 leading-snug min-h-[2.4em]">{o.name}</div>
            <div className="text-[10px] font-mono text-mute mt-1.5">
              {risk ? `⚠ ${o.finding_ids.length} signal(s)` : "clear"}
            </div>
          </div>
        );
      })}
    </div>
  );
}

/* ---------------- CVE correlation ---------------- */
function CveRow({ c }) {
  const detected = c.status === "detected";
  const sevColor =
    c.cvss >= 9 ? "#ff2d55" : c.cvss >= 7 ? "#ff7a45" : c.cvss >= 4 ? "#ffb020" : "#00e5ff";
  return (
    <a
      href={c.url}
      target="_blank"
      rel="noreferrer"
      className="p-4 flex flex-wrap items-start gap-3 hover:bg-panel2/60 transition-colors"
    >
      <div
        className="font-mono text-xs px-2 py-1 rounded-lg shrink-0"
        style={{ color: sevColor, background: `${sevColor}18`, border: `1px solid ${sevColor}44` }}
      >
        CVSS {c.cvss.toFixed(1)}
      </div>
      <div className="min-w-0 flex-1">
        <div className="flex items-center gap-2">
          <span className="font-mono text-sm text-ink">{c.id}</span>
          <span className="text-xs text-mute font-mono">
            {c.product}
            {c.version_seen ? ` ${c.version_seen}` : ""}
          </span>
        </div>
        <div className="text-sm text-mute mt-0.5">{c.summary}</div>
        <div className="flex flex-wrap gap-1.5 mt-1.5">
          {c.confirmed && (
            <span className="chip text-[10px]" style={{ color: "#ff2d55", borderColor: "#ff2d5566", background: "#ff2d5514" }}>
              ✓ confirmed exploitable
            </span>
          )}
          {c.source === "fingerprint" && !c.confirmed && (
            <span className="chip text-[10px]" style={{ color: "#a855f7", borderColor: "#a855f755", background: "#a855f714" }}>
              stack-applicable
            </span>
          )}
          {c.ransomware_linked && (
            <span className="chip text-[10px]" style={{ color: "#ff2d55", borderColor: "#ff2d5566", background: "#ff2d5514" }}>
              🔒 ransomware-linked
            </span>
          )}
          {c.in_kev && (
            <span className="chip text-[10px]" style={{ color: "#ff7a45", borderColor: "#ff7a4555", background: "#ff7a4514" }}>
              CISA KEV · actively exploited
            </span>
          )}
        </div>
      </div>
      <span
        className="chip shrink-0"
        style={
          detected
            ? { color: "#ff2d55", borderColor: "#ff2d5555", background: "#ff2d5514" }
            : { color: "#ffb020", borderColor: "#ffb02055", background: "#ffb02014" }
        }
      >
        {detected ? "● detected" : "○ potential"}
      </span>
    </a>
  );
}

export function CvePanel({ cves }) {
  if (!cves?.length) {
    return (
      <div className="card p-6 text-sm text-mute">
        No CVEs correlated. Either no version-bearing components were disclosed, or the
        disclosed versions are patched against our knowledge base.
        <div className="text-xs font-mono text-mute/70 mt-2">
          Note: hidden versions are reported as “potential” when a vulnerable product family
          is present but the version cannot be confirmed.
        </div>
      </div>
    );
  }
  return <div className="card divide-y divide-edge">{cves.map((c) => <CveRow key={c.id} c={c} />)}</div>;
}

/* ---------------- Active probe results ---------------- */
const PROBE_STYLE = {
  vulnerable: { c: "#ff2d55", tag: "VULNERABLE" },
  not_vulnerable: { c: "#39ff88", tag: "SAFE" },
  inconclusive: { c: "#ffb020", tag: "INCONCLUSIVE" },
  skipped: { c: "#8a8aa8", tag: "SKIPPED" },
};

export function ActiveProbes({ probes, note }) {
  if (!probes?.length) {
    return (
      <div className="card p-6 text-sm text-mute">
        {note ||
          "No active probes ran. Active mode is intrusive and only runs on an attached site with authorization."}
      </div>
    );
  }
  const vuln = probes.filter((p) => p.result === "vulnerable");
  return (
    <div className="space-y-3">
      {note && (
        <div className="card p-3 text-xs font-mono text-amber border-amber/30 bg-amber/5">
          ⚡ {note}
        </div>
      )}
      <div className="card divide-y divide-edge max-h-[30rem] overflow-y-auto">
        {[...vuln, ...probes.filter((p) => p.result !== "vulnerable")].map((p) => {
          const s = PROBE_STYLE[p.result] || PROBE_STYLE.skipped;
          return (
            <div key={p.id} className="p-4 flex flex-wrap items-start gap-3">
              <span
                className="chip shrink-0"
                style={{ color: s.c, borderColor: `${s.c}55`, background: `${s.c}14` }}
              >
                {s.tag}
              </span>
              <div className="min-w-0 flex-1">
                <div className="font-medium text-ink">{p.technique}</div>
                <div className="text-xs text-mute font-mono mt-0.5 truncate">{p.target}</div>
                {p.evidence && <div className="text-sm text-mute mt-1">{p.evidence}</div>}
                {p.result === "vulnerable" && p.payload && (
                  <div className="text-[11px] font-mono text-neon/70 mt-1">
                    payload: <span className="text-neon">{p.payload}</span>
                  </div>
                )}
                {p.findings?.map((f) => (
                  <div key={f.id} className="text-sm text-lime/70 mt-1">↳ {f.remediation}</div>
                ))}
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}

/* ---------------- AI-crawler exposure ---------------- */
const AI_STATUS = {
  exposed: { c: "#ff7a45", tag: "exposed" },
  protected: { c: "#39ff88", tag: "protected" },
  info: { c: "#8a8aa8", tag: "info" },
};

export function AiExposure({ checks }) {
  if (!checks?.length) return null;
  const exposed = checks.filter((c) => c.status === "exposed").length;
  return (
    <div className="card p-2">
      <div className="grid sm:grid-cols-2 gap-1">
        {checks.map((c) => {
          const s = AI_STATUS[c.status] || AI_STATUS.info;
          return (
            <div key={c.id} className="flex items-start gap-2.5 p-2 rounded-lg hover:bg-panel2/50">
              <span
                className="mt-1 h-2 w-2 rounded-full shrink-0"
                style={{ background: s.c, boxShadow: `0 0 6px ${s.c}` }}
              />
              <div className="min-w-0">
                <div className="text-sm text-ink">{c.label}</div>
                <div className="text-xs text-mute">{c.detail}</div>
              </div>
            </div>
          );
        })}
      </div>
      {exposed > 0 && (
        <div className="text-[11px] font-mono text-amber px-2 py-1.5">
          {exposed} exposure(s) — your content is being ingested by AI engines outside your governance boundary.
        </div>
      )}
    </div>
  );
}

/* ---------------- Third-party / supply-chain vendors ---------------- */
const RISK_COLOR = { critical: "#ff2d55", high: "#ff7a45", medium: "#ffb020", low: "#00e5ff", info: "#8a8aa8" };

export function VendorRisk({ vendors }) {
  if (!vendors?.length) return null;
  return (
    <div className="space-y-2">
      {vendors.map((v) => {
        const c = RISK_COLOR[v.risk] || "#8a8aa8";
        return (
          <div key={v.name} className="card p-3.5">
            <div className="flex flex-wrap items-center gap-2">
              <span className="chip" style={{ color: c, borderColor: `${c}55`, background: `${c}14` }}>
                {v.risk}
              </span>
              <span className="font-display font-600 text-ink">{v.name}</span>
              <span className="text-xs font-mono text-mute">{v.category}</span>
              <span className="text-[10px] font-mono text-mute ml-auto">via {v.detected_via}</span>
            </div>
            {v.notes && <div className="text-sm text-mute mt-1.5">{v.notes}</div>}
            {v.cves?.length > 0 && (
              <div className="flex gap-1.5 mt-1.5">
                {v.cves.map((id) => (
                  <span key={id} className="chip border-crimson/40 text-crimson-soft text-[10px]">{id}</span>
                ))}
              </div>
            )}
          </div>
        );
      })}
    </div>
  );
}

/* ---------------- Network exposure (open ports) ---------------- */
const RISKY = new Set([
  "telnet", "smb", "rdp", "mysql", "postgres", "mssql", "oracle", "mongodb",
  "redis", "elasticsearch", "docker", "vnc", "ftp", "memcached", "nfs",
]);

export function NetworkPorts({ ports }) {
  if (!ports?.length) return null;
  return (
    <div className="card p-4">
      <div className="flex flex-wrap gap-2">
        {ports.map((p) => {
          const risky = RISKY.has(p.service);
          const c = risky ? "#ff2d55" : "#00e5ff";
          return (
            <span
              key={p.port}
              className="chip font-mono"
              style={{ color: c, borderColor: `${c}44`, background: `${c}12` }}
              title={p.banner || ""}
            >
              {p.port}/{p.service}
            </span>
          );
        })}
      </div>
    </div>
  );
}

/* ---------------- API inventory ---------------- */
export function ApiInventory({ apis }) {
  if (!apis?.length) {
    return (
      <div className="card p-6 text-sm text-mute">
        No conventional API endpoints responded to passive discovery (probed OpenAPI/Swagger,
        GraphQL, <span className="font-mono">/api/*</span>, and well-known descriptors).
      </div>
    );
  }
  const kindColor = { "openapi-doc": "#a855f7", graphql: "#ff2d55", rest: "#00e5ff", meta: "#8a8aa8" };
  return (
    <div className="space-y-3">
      {apis.map((a) => (
        <div key={a.path} className="card p-4">
          <div className="flex flex-wrap items-center gap-3">
            <span
              className="chip"
              style={{ color: kindColor[a.kind], borderColor: `${kindColor[a.kind]}55`, background: `${kindColor[a.kind]}14` }}
            >
              {a.kind}
            </span>
            <span className="font-mono text-sm text-ink">{a.method} {a.path}</span>
            <span className="font-mono text-xs text-mute">→ {a.status_code}</span>
            <div className="flex gap-1 ml-auto">
              {a.owasp_api.map((o) => (
                <span key={o} className="chip border-volt/40 text-volt bg-volt/10 text-[10px]">
                  {o}
                </span>
              ))}
            </div>
          </div>
          {a.findings.length > 0 && (
            <div className="mt-3 space-y-2 border-t border-edge pt-3">
              {a.findings.map((f) => (
                <div key={f.id} className="flex items-start gap-2">
                  <SeverityBadge sev={f.severity} />
                  <div className="min-w-0">
                    <div className="text-sm text-ink">{f.title}</div>
                    <div className="text-xs text-lime/70 mt-0.5">↳ {f.remediation}</div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      ))}
    </div>
  );
}
