"use client";

import type { AssetItem } from "@/lib/types";

export function AssetExplorer({ assets }: { assets: AssetItem[] }) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-5">
      <div className="mb-4 flex items-center justify-between">
        <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
          Normalized Asset Inventory ({assets.length})
        </h2>
        <span className="text-xs text-slate-400">Deduplicated across Nmap, DNS, httpx &amp; WhatWeb</span>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full text-left text-sm">
          <thead>
            <tr className="border-b border-slate-800 text-xs uppercase text-slate-400">
              <th className="py-2.5 pr-4">Hostname / IP</th>
              <th className="py-2.5 pr-4">Type</th>
              <th className="py-2.5 pr-4">Services</th>
              <th className="py-2.5 pr-4">Technology Stack</th>
              <th className="py-2.5 pr-4">Confidence</th>
              <th className="py-2.5">Scope</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {assets.map((a) => (
              <tr key={a.id} className="hover:bg-slate-800/30">
                <td className="py-3 pr-4">
                  <div className="font-mono text-slate-100">{a.hostname}</div>
                  <div className="font-mono text-xs text-slate-400">{a.ip}</div>
                </td>
                <td className="py-3 pr-4">
                  <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-xs text-sky-300">
                    {a.assetType}
                  </span>
                </td>
                <td className="py-3 pr-4 font-mono text-xs text-slate-300">
                  {a.services.join(", ")}
                </td>
                <td className="py-3 pr-4">
                  <div className="flex flex-wrap gap-1.5">
                    {a.technologies.map((t) => (
                      <span
                        key={t}
                        className="rounded-md border border-slate-700 bg-slate-950 px-2 py-0.5 text-xs text-slate-300"
                      >
                        {t}
                      </span>
                    ))}
                  </div>
                </td>
                <td className="py-3 pr-4 font-mono text-xs text-emerald-300">
                  {(a.confidence * 100).toFixed(0)}%
                </td>
                <td className="py-3">
                  <span className="rounded-full bg-emerald-500/15 px-2.5 py-0.5 text-xs text-emerald-300">
                    {a.scopeStatus}
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
