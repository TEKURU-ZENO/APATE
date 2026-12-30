"use client";

import { useEffect, useState } from "react";
import { Shield } from "lucide-react";
import {
  BENCHMARK_METRICS,
  CALIBRATION_POINTS,
  INITIAL_AGENTS,
  INITIAL_ASSESSMENTS,
  INITIAL_ASSETS,
  INITIAL_DISAGREEMENTS,
  INITIAL_FINDINGS,
  INITIAL_GRAPH_EDGES,
  INITIAL_GRAPH_NODES,
  INITIAL_RECEIPTS,
  INITIAL_TIMELINE,
  checkBackendHealth,
  fetchLabReadiness,
  fetchResearchLedger,
} from "@/lib/api";
import type {
  AgentActivityItem,
  AssessmentItem,
  BenchmarkMetricPoint,
  CalibrationPoint,
} from "@/lib/types";
import { OverviewPanel } from "@/dashboard/OverviewPanel";
import { AssetExplorer } from "@/dashboard/AssetExplorer";
import { VulnerabilityExplorer } from "@/dashboard/VulnerabilityExplorer";
import { AgentActivityMonitor } from "@/agents/AgentActivityMonitor";
import { DisagreementViewer } from "@/agents/DisagreementViewer";
import { ExecutionReplayTimeline } from "@/agents/ExecutionReplayTimeline";
import { AttackGraphExplorer } from "@/attack_graph/AttackGraphExplorer";
import { BenchmarkAnalyticsD3 } from "@/attack_graph/BenchmarkAnalyticsD3";
import { EvidenceProvenanceViewer } from "@/evidence/EvidenceProvenanceViewer";
import { ReportViewer } from "@/reports/ReportViewer";

type TabId =
  | "overview"
  | "agents"
  | "attack_graph"
  | "findings"
  | "evidence"
  | "reports";

const TABS: Array<{ id: TabId; label: string }> = [
  { id: "overview", label: "Dashboard & Scope" },
  { id: "agents", label: "Agents, Replay & Critic" },
  { id: "attack_graph", label: "Attack Graph & Benchmarks" },
  { id: "findings", label: "Assets & Vulnerabilities" },
  { id: "evidence", label: "Evidence Provenance" },
  { id: "reports", label: "Assessment Reports" },
];

export default function ApateDashboardPage() {
  const [activeTab, setActiveTab] = useState<TabId>("overview");
  const [assessments, setAssessments] = useState<AssessmentItem[]>(INITIAL_ASSESSMENTS);
  const [agents, setAgents] = useState<AgentActivityItem[]>(INITIAL_AGENTS);
  const [backendOnline, setBackendOnline] = useState(false);
  const [labReady, setLabReady] = useState(false);
  const [liveMetrics, setLiveMetrics] = useState<BenchmarkMetricPoint[]>(BENCHMARK_METRICS);
  const [liveCalibration, setLiveCalibration] = useState<CalibrationPoint[]>(CALIBRATION_POINTS);

  useEffect(() => {
    void checkBackendHealth().then(setBackendOnline);
    void fetchLabReadiness().then((res) => setLabReady(Boolean(res?.ready_for_live_runs)));
    void fetchResearchLedger().then((ledger) => {
      const latest = ledger?.live_experiments?.[ledger.live_experiments.length - 1];
      if (latest?.metrics) setLiveMetrics(latest.metrics);
      if (latest?.calibration) setLiveCalibration(latest.calibration);
    });
  }, []);

  const handleCreateAssessment = (item: AssessmentItem) => {
    setAssessments((prev) => [item, ...prev]);
  };

  const handleApproveAgent = (role: string) => {
    setAgents((prev) =>
      prev.map((a) =>
        a.agentRole === role
          ? { ...a, status: "completed", requiresApproval: false }
          : a,
      ),
    );
  };

  return (
    <div className="min-h-screen bg-[#070b14] text-slate-100">
      <header className="sticky top-0 z-20 border-b border-slate-800/80 bg-[#070b14]/90 backdrop-blur">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-6 py-4">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-sky-500/15 border border-sky-500/30">
              <Shield className="h-5 w-5 text-sky-400" />
            </div>
            <div>
              <h1 className="text-base font-bold tracking-wide text-slate-100">
                APATE <span className="font-mono text-xs text-sky-400">v0.9-live-prep</span>
              </h1>
              <p className="text-xs text-slate-400">
                Intelligence Behind the Unknown · Lab Docker:{" "}
                <span className={labReady ? "text-emerald-400" : "text-amber-400"}>
                  {labReady ? "ready" : "offline"}
                </span>
              </p>
            </div>
          </div>

          <nav className="flex flex-wrap gap-1.5">
            {TABS.map((tab) => (
              <button
                key={tab.id}
                onClick={() => setActiveTab(tab.id)}
                className={`rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                  activeTab === tab.id
                    ? "bg-sky-500 text-slate-950 font-semibold"
                    : "text-slate-300 hover:bg-slate-800/80"
                }`}
              >
                {tab.label}
              </button>
            ))}
          </nav>
        </div>
      </header>

      <main className="mx-auto max-w-7xl px-6 py-6 space-y-6">
        {activeTab === "overview" && (
          <OverviewPanel
            assessments={assessments}
            onCreateAssessment={handleCreateAssessment}
            backendOnline={backendOnline}
          />
        )}

        {activeTab === "agents" && (
          <div className="space-y-6">
            <AgentActivityMonitor agents={agents} onApproveAgent={handleApproveAgent} />
            <ExecutionReplayTimeline events={INITIAL_TIMELINE} />
            <DisagreementViewer items={INITIAL_DISAGREEMENTS} />
          </div>
        )}

        {activeTab === "attack_graph" && (
          <div className="space-y-6">
            <AttackGraphExplorer
              graphNodes={INITIAL_GRAPH_NODES}
              graphEdges={INITIAL_GRAPH_EDGES}
            />
            <BenchmarkAnalyticsD3
              metrics={liveMetrics}
              calibration={liveCalibration}
            />
          </div>
        )}

        {activeTab === "findings" && (
          <div className="space-y-6">
            <AssetExplorer assets={INITIAL_ASSETS} />
            <VulnerabilityExplorer findings={INITIAL_FINDINGS} />
          </div>
        )}

        {activeTab === "evidence" && <EvidenceProvenanceViewer receipts={INITIAL_RECEIPTS} />}

        {activeTab === "reports" && <ReportViewer findings={INITIAL_FINDINGS} />}
      </main>
    </div>
  );
}
