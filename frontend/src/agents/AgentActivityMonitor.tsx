"use client";

import { Bot, CheckCircle2, Clock, ShieldAlert } from "lucide-react";
import type { AgentActivityItem } from "@/lib/types";

export function AgentActivityMonitor({
  agents,
  onApproveAgent,
}: {
  agents: AgentActivityItem[];
  onApproveAgent: (role: string) => void;
}) {
  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
          Multi-Agent Activity &amp; Collaboration Monitor
        </h2>
        <span className="text-xs text-slate-400">Layer A Cognitive + Layer B Specialists</span>
      </div>

      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        {agents.map((ag) => (
          <div
            key={ag.agentRole}
            className="rounded-xl border border-slate-800 bg-slate-900/80 p-4 space-y-2.5"
          >
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Bot className="h-4 w-4 text-sky-400" />
                <span className="font-semibold text-slate-100">{ag.agentRole}</span>
                <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                  Layer {ag.layer}
                </span>
              </div>
              <span
                className={`flex items-center gap-1 rounded-full px-2.5 py-0.5 text-xs font-medium ${
                  ag.status === "completed"
                    ? "bg-emerald-500/15 text-emerald-300"
                    : ag.status === "awaiting_approval"
                      ? "bg-amber-500/15 text-amber-300"
                      : "bg-sky-500/15 text-sky-300"
                }`}
              >
                {ag.status === "completed" ? (
                  <CheckCircle2 className="h-3 w-3" />
                ) : ag.status === "awaiting_approval" ? (
                  <ShieldAlert className="h-3 w-3" />
                ) : (
                  <Clock className="h-3 w-3" />
                )}
                {ag.status.replace("_", " ")}
              </span>
            </div>

            <p className="text-xs text-slate-300">{ag.currentTask}</p>
            <p className="rounded bg-slate-950/70 p-2 text-xs text-slate-400">{ag.outputSummary}</p>

            <div className="flex flex-wrap items-center justify-between gap-2 pt-1 font-mono text-[11px] text-slate-400">
              <span>Model: {ag.modelId}</span>
              <span>
                {ag.durationMs}ms · Tools: {ag.toolCalls} · Conf:{" "}
                {(ag.confidence * 100).toFixed(0)}%
              </span>
            </div>

            {ag.status === "awaiting_approval" && (
              <button
                onClick={() => onApproveAgent(ag.agentRole)}
                className="mt-1 w-full rounded-lg bg-amber-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-amber-400 transition"
              >
                Approve Bounded Lab Validation Step
              </button>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}
