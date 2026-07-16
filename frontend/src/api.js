const BASE = "/api";

async function j(res) {
  if (!res.ok) {
    const text = await res.text().catch(() => "");
    throw new Error(`${res.status} ${res.statusText} ${text}`.trim());
  }
  return res.status === 204 ? null : res.json();
}

export const api = {
  health: () => fetch(`${BASE}/health`).then(j),
  listSites: () => fetch(`${BASE}/sites`).then(j),
  attachSite: (url, label) =>
    fetch(`${BASE}/sites`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url, label }),
    }).then(j),
  detachSite: (id) => fetch(`${BASE}/sites/${id}`, { method: "DELETE" }).then(j),
  startScan: (url, label, opts = {}) =>
    fetch(`${BASE}/scans`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url,
        label,
        mode: opts.mode || "passive",
        authorized: !!opts.authorized,
      }),
    }).then(j),
  getScan: (id) => fetch(`${BASE}/scans/${id}`).then(j),
  redTeam: (id) => fetch(`${BASE}/scans/${id}/redteam`).then(j),
  threatFeed: (limit = 24) => fetch(`${BASE}/threatfeed?limit=${limit}`).then(j),
  codeScan: (formData) => fetch(`${BASE}/codescan`, { method: "POST", body: formData }).then(j),
};

export const SEV = {
  critical: { c: "#ff2d55", label: "Critical" },
  high: { c: "#ff7a45", label: "High" },
  medium: { c: "#ffb020", label: "Medium" },
  low: { c: "#00e5ff", label: "Low" },
  info: { c: "#8a8aa8", label: "Info" },
};
