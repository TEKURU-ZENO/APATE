"use client";

import { useMemo, useState } from "react";
import {
  Background,
  Controls,
  MiniMap,
  ReactFlow,
  type Edge,
  type Node,
} from "@xyflow/react";
import type { GraphEdgeData, GraphNodeData } from "@/lib/types";

function nodeBorderColor(node: GraphNodeData): string {
  if (node.highlighted) return "#38bdf8";
  if (node.severity === "critical") return "#f43f5e";
  if (node.severity === "high") return "#f97316";
  if (node.nodeType === "asset") return "#10b981";
  return "#475569";
}

export function AttackGraphExplorer({
  graphNodes,
  graphEdges,
}: {
  graphNodes: GraphNodeData[];
  graphEdges: GraphEdgeData[];
}) {
  const [highlightOnly, setHighlightOnly] = useState(false);
  const [selectedId, setSelectedId] = useState<string | null>(graphNodes[3]?.id ?? null);

  const flowNodes: Node[] = useMemo(
    () =>
      graphNodes
        .filter((n) => !highlightOnly || n.highlighted)
        .map((n) => ({
          id: n.id,
          position: { x: n.x, y: n.y },
          data: { label: `${n.label} (${Math.round(n.confidence * 100)}%)` },
          style: {
            background: "#0f172a",
            color: "#f8fafc",
            border: `2px solid ${nodeBorderColor(n)}`,
            borderRadius: "10px",
            fontSize: "11px",
            padding: "8px 10px",
            width: 210,
            boxShadow: n.highlighted ? "0 0 18px rgba(56,189,248,0.28)" : "none",
          },
        })),
    [graphNodes, highlightOnly],
  );

  const flowEdges: Edge[] = useMemo(
    () =>
      graphEdges
        .filter((e) => !highlightOnly || e.highlighted)
        .map((e) => ({
          id: e.id,
          source: e.source,
          target: e.target,
          label: `${e.label} (${Math.round(e.confidence * 100)}%)`,
          animated: e.highlighted,
          style: {
            stroke: e.highlighted ? "#38bdf8" : "#64748b",
            strokeWidth: e.highlighted ? 2.5 : 1.5,
          },
          labelStyle: { fill: "#cbd5e1", fontSize: 10 },
          labelBgStyle: { fill: "#0f172a", fillOpacity: 0.85 },
        })),
    [graphEdges, highlightOnly],
  );

  const selectedNode = graphNodes.find((n) => n.id === selectedId) ?? null;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
            Interactive Attack Graph Explorer (React Flow)
          </h2>
          <p className="text-xs text-slate-400">
            Click any node to inspect trust zone, severity, validation status &amp; confidence
          </p>
        </div>
        <button
          onClick={() => setHighlightOnly((v) => !v)}
          className={`rounded-lg px-3 py-1.5 text-xs font-medium transition ${
            highlightOnly
              ? "bg-sky-500 text-slate-950"
              : "border border-slate-700 bg-slate-900 text-slate-200 hover:border-sky-500"
          }`}
        >
          {highlightOnly ? "Showing Top Attack Path Only" : "Isolate Top Ranked Path"}
        </button>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-4">
        <div className="h-[440px] rounded-xl border border-slate-800 bg-slate-950 lg:col-span-3 overflow-hidden">
          <ReactFlow
            nodes={flowNodes}
            edges={flowEdges}
            onNodeClick={(_evt, node) => setSelectedId(node.id)}
            fitView
          >
            <Background color="#1e293b" gap={20} />
            <MiniMap
              nodeColor="#38bdf8"
              maskColor="rgba(7,11,20,0.7)"
              style={{ background: "#0f172a" }}
            />
            <Controls />
          </ReactFlow>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-4 space-y-3">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
            Node Inspector
          </h3>
          {selectedNode ? (
            <div className="space-y-2 text-xs">
              <div className="font-mono text-[11px] text-sky-400">{selectedNode.id}</div>
              <div className="text-sm font-semibold text-slate-100">{selectedNode.label}</div>
              <div className="flex justify-between border-t border-slate-800 pt-2">
                <span className="text-slate-400">Node Type</span>
                <span className="font-mono text-slate-200">{selectedNode.nodeType}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-400">Severity</span>
                <span className="font-mono uppercase text-amber-300">{selectedNode.severity}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-400">Confidence</span>
                <span className="font-mono text-emerald-300">
                  {(selectedNode.confidence * 100).toFixed(0)}%
                </span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-400">Validated</span>
                <span className="font-mono text-slate-200">
                  {selectedNode.validated ? "Yes (Receipt Verified)" : "Pending"}
                </span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-400">On Primary Path</span>
                <span className="font-mono text-sky-300">
                  {selectedNode.highlighted ? "Yes" : "No"}
                </span>
              </div>
            </div>
          ) : (
            <p className="text-xs text-slate-400">Select a node on the canvas to inspect.</p>
          )}
        </div>
      </div>
    </div>
  );
}
