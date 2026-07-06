import { useEffect, useState } from "react";
import { api } from "../api.js";

const SEV_COLOR = { critical: "#ff2d55", high: "#ff7a45", medium: "#ffb020" };

export default function ThreatTicker() {
  const [items, setItems] = useState([]);
  const [source, setSource] = useState("");

  useEffect(() => {
    let alive = true;
    function load() {
      api
        .threatFeed(24)
        .then((d) => {
          if (!alive) return;
          setItems(d.items || []);
          setSource(d.source || "");
        })
        .catch(() => {});
    }
    load();
    const t = setInterval(load, 5 * 60 * 1000); // refresh every 5 min
    return () => { alive = false; clearInterval(t); };
  }, []);

  if (!items.length) return null;
  // duplicate the list so the marquee loops seamlessly
  const loop = [...items, ...items];

  return (
    <div className="card overflow-hidden relative">
      <div className="flex items-center">
        <div className="shrink-0 flex items-center gap-2 px-4 py-2.5 bg-crimson/15 border-r border-crimson/30">
          <span className="relative flex h-2 w-2">
            <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-crimson opacity-75" />
            <span className="relative inline-flex rounded-full h-2 w-2 bg-crimson" />
          </span>
          <span className="label !text-crimson-soft whitespace-nowrap">live threat feed</span>
        </div>

        <div className="marquee-mask flex-1 overflow-hidden">
          <div className="marquee flex items-center gap-8 py-2.5 whitespace-nowrap">
            {loop.map((it, i) => (
              <a
                key={i}
                href={it.url}
                target="_blank"
                rel="noreferrer"
                className="inline-flex items-center gap-2 text-sm hover:opacity-80 transition-opacity"
              >
                <span
                  className="font-mono text-xs px-1.5 py-0.5 rounded"
                  style={{
                    color: SEV_COLOR[it.severity] || "#8a8aa8",
                    background: `${SEV_COLOR[it.severity] || "#8a8aa8"}1a`,
                  }}
                >
                  {it.id}
                </span>
                <span className="text-ink/90">{it.title}</span>
                <span className="text-mute text-xs font-mono">{it.date}</span>
                <span className="text-edge">◆</span>
              </a>
            ))}
          </div>
        </div>

        <div className="shrink-0 px-3 py-2.5 hidden md:block">
          <span className="label whitespace-nowrap">{source}</span>
        </div>
      </div>
    </div>
  );
}
