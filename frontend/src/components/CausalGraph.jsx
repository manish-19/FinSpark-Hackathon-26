import { useMemo } from "react";
import ReactFlow, { Background, Controls, Handle, Position } from "reactflow";

const KIND = {
  observation: { col: 0, accent: "#ff7a45", tag: "OBSERVED" },
  condition: { col: 1, accent: "#a855f7", tag: "CONDITION" },
  goal: { col: 2, accent: "#ff2d55", tag: "ATTACK GOAL" },
};

function CNode({ data }) {
  const k = KIND[data.kind];
  return (
    <div
      className="rounded-xl border bg-panel2/95 px-3 py-2 w-[210px] shadow-lg"
      style={{ borderColor: `${k.accent}66`, boxShadow: `0 0 18px -8px ${k.accent}` }}
    >
      <Handle type="target" position={Position.Left} style={{ background: k.accent, border: "none" }} />
      <div className="text-[9px] font-mono tracking-wider mb-1" style={{ color: k.accent }}>
        {k.tag}
      </div>
      <div className="text-[12px] font-medium text-ink leading-snug">{data.label}</div>
      {data.detail && (
        <div className="text-[10px] text-mute mt-1 leading-snug line-clamp-3">{data.detail}</div>
      )}
      <Handle type="source" position={Position.Right} style={{ background: k.accent, border: "none" }} />
    </div>
  );
}

const nodeTypes = { causal: CNode };

export default function CausalGraph({ graph }) {
  const { nodes, edges } = useMemo(() => {
    const colCount = { 0: 0, 1: 0, 2: 0 };
    const nodes = graph.nodes.map((n) => {
      const k = KIND[n.kind];
      const idx = colCount[k.col]++;
      return {
        id: n.id,
        type: "causal",
        position: { x: k.col * 320, y: idx * 108 },
        data: { label: n.label, detail: n.detail, kind: n.kind },
      };
    });
    const edges = graph.edges.map((e, i) => ({
      id: `e${i}`,
      source: e.source,
      target: e.target,
      label: `p=${e.probability}`,
      animated: true,
      style: { stroke: "#00e5ff", strokeWidth: 1.4, opacity: 0.7 },
      labelStyle: { fill: "#8a8aa8", fontSize: 9 },
      labelBgStyle: { fill: "#0d0d17", fillOpacity: 0.8 },
    }));
    return { nodes, edges };
  }, [graph]);

  if (!graph.nodes.length) {
    return (
      <div className="card p-10 text-center text-mute font-mono text-sm">
        No causal pathways — attack surface looks clean. ✓
      </div>
    );
  }

  return (
    <div className="card overflow-hidden" style={{ height: 460 }}>
      <ReactFlow
        nodes={nodes}
        edges={edges}
        nodeTypes={nodeTypes}
        fitView
        fitViewOptions={{ padding: 0.2 }}
        proOptions={{ hideAttribution: true }}
        nodesDraggable
        minZoom={0.4}
        maxZoom={1.6}
      >
        <Background color="#1e1e33" gap={22} />
        <Controls className="!bg-panel2 !border-edge" showInteractive={false} />
      </ReactFlow>
    </div>
  );
}
