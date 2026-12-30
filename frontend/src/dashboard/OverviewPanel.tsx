"use client";

import { useState } from "react";
import { ShieldCheck, Play, Plus, Activity, CheckCircle2, AlertTriangle } from "lucide-react";
import type { AssessmentItem, OperatingMode } from "@/lib/types";

interface OverviewPanelProps {
  assessments: AssessmentItem[];
  onCreateAssessment: (item: AssessmentItem) => void;
  backendOnline: boolean;
}

export function OverviewPanel({
  assessments,
  onCreateAssessment,
  backendOnline,
}: OverviewPanelProps) {
  const [name, setName] = useState("");
  const [target, setTarget] = useState("http://juice-shop:3000");
  const [authRef, setAuthRef] = useState("LAB-SIM-2026-NEW");
  const [mode, setMode] = useState<OperatingMode>("research_simulation");
  const [requireApproval, setRequireApproval] = useState(false);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!name.trim() || !target.trim() || !authRef.trim()) return;
    onCreateAssessment({
      id: `asm-${Date.now().toString(36)}`,
      name: name.trim(),
      operatingMode: mode,
      status: requireApproval ? "awaiting_approval" : "running",
      allowedTargets: [target.trim()],
      authorizationReference: authRef.trim(),
      stepsUsed: 1,
      maxSteps: 50,
      tokensUsed: 120,
      createdAt: new Date().toISOString(),
    });
    setName("");
  };

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 gap-4 md:grid-cols-4">
        <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-4">
          <div className="flex items-center justify-between text-xs uppercase tracking-wider text-slate-400">
            <span>Assessments</span>
            <Activity className="h-4 w-4 text-sky-400" />
          </div>
          <div className="mt-2 text-3xl font-bold text-slate-100">{assessments.length}</div>
          <div className="mt-1 text-xs text-slate-400">Scope-governed sessions</div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-4">
          <div className="flex items-center justify-between text-xs uppercase tracking-wider text-slate-400">
            <span>Validated Findings</span>
            <CheckCircle2 className="h-4 w-4 text-emerald-400" />
          </div>
          <div className="mt-2 text-3xl font-bold text-emerald-400">3</div>
          <div className="mt-1 text-xs text-slate-400">2/2 reproducible lab checks</div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-4">
          <div className="flex items-center justify-between text-xs uppercase tracking-wider text-slate-400">
            <span>FP Filtered by Critic</span>
            <ShieldCheck className="h-4 w-4 text-amber-400" />
          </div>
          <div className="mt-2 text-3xl font-bold text-amber-400">1</div>
          <div className="mt-1 text-xs text-slate-400">Hallucination &amp; version gate</div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-4">
          <div className="flex items-center justify-between text-xs uppercase tracking-wider text-slate-400">
            <span>API Gateway</span>
            <AlertTriangle
              className={`h-4 w-4 ${backendOnline ? "text-emerald-400" : "text-sky-400"}`}
            />
          </div>
          <div className="mt-2 text-lg font-semibold text-slate-100">
            {backendOnline ? "FastAPI Live" : "Research Snapshot"}
          </div>
          <div className="mt-1 text-xs text-slate-400">
            {backendOnline ? "Connected to /api/v1" : "Isolated demo dataset active"}
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <form
          onSubmit={handleSubmit}
          className="rounded-xl border border-slate-800 bg-slate-900/80 p-5 space-y-4"
        >
          <div className="flex items-center gap-2">
            <Plus className="h-4 w-4 text-sky-400" />
            <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
              Create Authorized Assessment
            </h2>
          </div>

          <div className="space-y-3 text-sm">
            <label className="block">
              <span className="text-xs text-slate-400">Assessment Name</span>
              <input
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="e.g., WebGoat Authz Simulation"
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100 focus:border-sky-500 focus:outline-none"
                required
              />
            </label>

            <label className="block">
              <span className="text-xs text-slate-400">Authorized Lab Target Allowlist</span>
              <input
                value={target}
                onChange={(e) => setTarget(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 focus:border-sky-500 focus:outline-none"
                required
              />
            </label>

            <div className="grid grid-cols-2 gap-3">
              <label className="block">
                <span className="text-xs text-slate-400">Operating Mode</span>
                <select
                  value={mode}
                  onChange={(e) => setMode(e.target.value as OperatingMode)}
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-2 py-2 text-xs text-slate-100"
                >
                  <option value="research_simulation">Research Simulation</option>
                  <option value="supervised_autonomous">Supervised Autonomous</option>
                  <option value="assisted">Assisted Mode</option>
                </select>
              </label>

              <label className="block">
                <span className="text-xs text-slate-400">Authorization Ref</span>
                <input
                  value={authRef}
                  onChange={(e) => setAuthRef(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-2 py-2 font-mono text-xs text-slate-100"
                  required
                />
              </label>
            </div>

            <label className="flex items-center gap-2 text-xs text-slate-300">
              <input
                type="checkbox"
                checked={requireApproval}
                onChange={(e) => setRequireApproval(e.target.checked)}
                className="rounded border-slate-700 bg-slate-950"
              />
              Require human approval gate before active validation
            </label>

            <button
              type="submit"
              className="flex w-full items-center justify-center gap-2 rounded-lg bg-sky-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-sky-400 transition"
            >
              <Play className="h-4 w-4" /> Launch Bounded Assessment
            </button>
          </div>
        </form>

        <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-5 lg:col-span-2">
          <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-200 mb-4">
            Active &amp; Recent Assessment Sessions
          </h2>
          <div className="space-y-3">
            {assessments.map((asm) => (
              <div
                key={asm.id}
                className="rounded-lg border border-slate-800 bg-slate-950/70 p-4 flex flex-col gap-2 md:flex-row md:items-center md:justify-between"
              >
                <div>
                  <div className="flex items-center gap-2">
                    <span className="font-medium text-slate-100">{asm.name}</span>
                    <span className="rounded-full bg-slate-800 px-2.5 py-0.5 text-[11px] font-mono text-sky-300">
                      {asm.operatingMode}
                    </span>
                  </div>
                  <div className="mt-1 text-xs font-mono text-slate-400">
                    Scope: {asm.allowedTargets.join(", ")} · Auth: {asm.authorizationReference}
                  </div>
                </div>
                <div className="flex items-center gap-4 text-xs">
                  <span className="text-slate-400">
                    Steps {asm.stepsUsed}/{asm.maxSteps}
                  </span>
                  <span
                    className={`rounded-full px-2.5 py-1 font-semibold uppercase ${
                      asm.status === "completed"
                        ? "bg-emerald-500/15 text-emerald-300"
                        : asm.status === "awaiting_approval"
                          ? "bg-amber-500/15 text-amber-300"
                          : "bg-sky-500/15 text-sky-300"
                    }`}
                  >
                    {asm.status.replace("_", " ")}
                  </span>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
