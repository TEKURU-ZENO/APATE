"use client";

import type { DisagreementItem } from "@/lib/types";

export function DisagreementViewer({ items }: { items: DisagreementItem[] }) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-5 space-y-3">
      <div className="flex items-center justify-between">
        <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
          Agent vs. Independent Critic Disagreement Log ({items.length})
        </h2>
        <span className="text-xs text-slate-400">Deterministic evidence &amp; hallucination audit</span>
      </div>

      {items.map((item) => (
        <div
          key={item.id}
          className="rounded-lg border border-slate-800 bg-slate-950/70 p-4 space-y-2"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="font-medium text-slate-100">{item.findingTitle}</span>
            <span
              className={`rounded-full px-2.5 py-0.5 text-xs font-semibold uppercase ${
                item.resolution === "rejected"
                  ? "bg-rose-500/15 text-rose-300"
                  : "bg-amber-500/15 text-amber-300"
              }`}
            >
              {item.resolution}
            </span>
          </div>
          <div className="text-xs text-slate-400">
            Proposing Agent: <span className="text-slate-200">{item.proposingAgent}</span>
          </div>
          <p className="text-xs text-slate-300">{item.criticChallenge}</p>
          <ul className="list-disc pl-5 text-xs text-rose-300/90">
            {item.issues.map((iss) => (
              <li key={iss}>{iss}</li>
            ))}
          </ul>
        </div>
      ))}
    </div>
  );
}
