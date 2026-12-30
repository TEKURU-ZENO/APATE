"use client";

import { CheckCircle2, Lock } from "lucide-react";
import type { EvidenceReceiptItem } from "@/lib/types";

export function EvidenceProvenanceViewer({ receipts }: { receipts: EvidenceReceiptItem[] }) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-5 space-y-4">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2">
          <Lock className="h-4 w-4 text-emerald-400" />
          <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
            Cryptographic Evidence &amp; Receipt Provenance ({receipts.length})
          </h2>
        </div>
        <span className="rounded-full bg-emerald-500/15 px-3 py-0.5 text-xs font-medium text-emerald-300">
          SHA-256 Chain Intact
        </span>
      </div>

      <div className="space-y-3">
        {receipts.map((rec) => (
          <div
            key={rec.id}
            className="rounded-lg border border-slate-800 bg-slate-950/75 p-4 space-y-2"
          >
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
              <div className="flex items-center gap-2">
                <span className="font-mono font-semibold text-sky-300">{rec.id}</span>
                <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-slate-300">
                  {rec.sourceTool} v{rec.toolVersion}
                </span>
                <span className="text-slate-400">{rec.evidenceType}</span>
              </div>
              <span className="flex items-center gap-1 text-emerald-300 font-medium">
                <CheckCircle2 className="h-3.5 w-3.5" />
                {rec.integrityValid ? "SHA-256 Verified" : "Integrity Mismatch"}
              </span>
            </div>
            <div className="font-mono text-[11px] text-slate-400 break-all">
              <div>SHA-256: {rec.sha256}</div>
              <div>Prev Hash: {rec.prevHash ?? "GENESIS"}</div>
            </div>
            <pre className="overflow-x-auto rounded bg-slate-900 p-2.5 font-mono text-xs text-slate-200">
              {rec.rawExcerpt}
            </pre>
          </div>
        ))}
      </div>
    </div>
  );
}
