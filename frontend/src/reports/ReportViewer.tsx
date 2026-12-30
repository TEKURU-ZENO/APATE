"use client";

import { Download, FileText } from "lucide-react";
import type { FindingItem } from "@/lib/types";

export function ReportViewer({ findings }: { findings: FindingItem[] }) {
  const active = findings.filter((f) => f.status !== "rejected");
  const validatedCount = active.filter((f) => f.status === "validated").length;

  const downloadJson = () => {
    const blob = new Blob(
      [
        JSON.stringify(
          {
            apate_version: "0.9.0",
            generated_at: new Date().toISOString(),
            validated_findings: validatedCount,
            technical_findings: active,
          },
          null,
          2,
        ),
      ],
      { type: "application/json" },
    );
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "apate-assessment-report.json";
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-5 space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <FileText className="h-4 w-4 text-sky-400" />
          <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
            Evidence-Backed Technical Assessment Report
          </h2>
        </div>
        <div className="flex gap-2">
          <button
            onClick={downloadJson}
            className="flex items-center gap-1.5 rounded-lg bg-sky-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-sky-400 transition"
          >
            <Download className="h-3.5 w-3.5" /> Export JSON
          </button>
          <button
            onClick={() => window.print()}
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-sky-500 transition"
          >
            Print / Save PDF
          </button>
        </div>
      </div>

      <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-4 text-sm text-slate-300">
        <div className="text-xs font-semibold uppercase text-sky-400 mb-1">Executive Summary</div>
        APATE evaluated authorized isolated laboratory assets, reproducibly validating{" "}
        <strong>{validatedCount}</strong> security findings via non-destructive adapters while
        independently filtering false positives through the Critic verification layer.
      </div>

      <div className="space-y-3">
        {active.map((f) => (
          <div key={f.id} className="rounded-lg border border-slate-800 bg-slate-950/60 p-4 space-y-1.5 text-xs">
            <div className="flex flex-wrap justify-between gap-2">
              <span className="text-sm font-semibold text-slate-100">{f.title}</span>
              <span className="font-mono text-amber-300 uppercase">
                {f.severity} · CVSS {f.cvssScore.toFixed(1)} · Conf {(f.evidenceConfidence * 100).toFixed(0)}%
              </span>
            </div>
            <p className="text-slate-300">
              <strong>Validation:</strong> {f.validationOutcome}
            </p>
            <p className="text-slate-300">
              <strong>Impact:</strong> {f.demonstratedImpact}
            </p>
            <p className="text-emerald-300/90">
              <strong>Remediation:</strong> {f.remediation}
            </p>
          </div>
        ))}
      </div>
    </div>
  );
}
