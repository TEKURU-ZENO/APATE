"use client";

import * as d3 from "d3";
import type { BenchmarkMetricPoint, CalibrationPoint } from "@/lib/types";

export function BenchmarkAnalyticsD3({
  metrics,
  calibration,
}: {
  metrics: BenchmarkMetricPoint[];
  calibration: CalibrationPoint[];
}) {
  const width = 460;
  const height = 220;
  const margin = { top: 18, right: 16, bottom: 48, left: 42 };
  const innerW = width - margin.left - margin.right;
  const innerH = height - margin.top - margin.bottom;

  const xScale = d3
    .scaleBand()
    .domain(metrics.map((m) => m.system))
    .range([0, innerW])
    .padding(0.28);

  const yScale = d3.scaleLinear().domain([0, 1]).range([innerH, 0]);

  const calX = d3.scaleLinear().domain([0, 1]).range([0, innerW]);
  const calY = d3.scaleLinear().domain([0, 1]).range([innerH, 0]);
  const calLine = d3
    .line<CalibrationPoint>()
    .x((d) => calX(d.binConfidence))
    .y((d) => calY(d.observedAccuracy));

  return (
    <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
      <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-5">
        <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-200 mb-1">
          Baseline Ablation Comparison (D3.js — F1 vs. False-Positive Rate)
        </h3>
        <p className="text-xs text-slate-400 mb-4">
          Sourced strictly from verified live runs in <code>/api/v1/research/ledger</code>
        </p>
        {metrics.length === 0 ? (
          <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 p-4 text-xs text-amber-200">
            No verified live benchmark experiments recorded yet. Synthetic simulation baselines are
            excluded under APATE Phase 13 scientific integrity rules. Run live Docker baselines
            (B1–B5) against <code>APATE-GT-v2</code> to populate this chart.
          </div>
        ) : (
          <svg viewBox={`0 0 ${width} ${height}`} className="w-full h-auto">
            <g transform={`translate(${margin.left},${margin.top})`}>
              {[0, 0.25, 0.5, 0.75, 1].map((tick) => (
                <g key={tick} transform={`translate(0,${yScale(tick)})`}>
                  <line x1={0} x2={innerW} stroke="#1e293b" strokeDasharray="3,3" />
                  <text x={-8} dy="0.32em" textAnchor="end" fill="#94a3b8" fontSize={10}>
                    {(tick * 100).toFixed(0)}%
                  </text>
                </g>
              ))}

              {metrics.map((m) => {
                const bx = xScale(m.system) ?? 0;
                const bw = xScale.bandwidth();
                return (
                  <g key={m.system} transform={`translate(${bx},0)`}>
                    <rect
                      x={0}
                      y={yScale(m.f1)}
                      width={bw * 0.46}
                      height={innerH - yScale(m.f1)}
                      fill="#38bdf8"
                      rx={3}
                    />
                    <rect
                      x={bw * 0.52}
                      y={yScale(m.falsePositiveRate)}
                      width={bw * 0.46}
                      height={innerH - yScale(m.falsePositiveRate)}
                      fill="#f43f5e"
                      rx={3}
                    />
                    <text
                      x={bw / 2}
                      y={innerH + 16}
                      textAnchor="middle"
                      fill="#cbd5e1"
                      fontSize={9}
                    >
                      {m.system.replace("Conventional ", "")}
                    </text>
                  </g>
                );
              })}
            </g>
          </svg>
        )}
      </div>

      <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-5">
        <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-200 mb-1">
          Evidence Confidence Calibration Plot (D3.js)
        </h3>
        <p className="text-xs text-slate-400 mb-4">
          Dashed diagonal = ideal calibration · Emerald = held-out live calibration curve
        </p>
        {calibration.length === 0 ? (
          <div className="rounded-lg border border-slate-700 bg-slate-800/60 p-4 text-xs text-slate-300">
            Awaiting held-out calibration points from verified live validation runs.
          </div>
        ) : (
          <svg viewBox={`0 0 ${width} ${height}`} className="w-full h-auto">
            <g transform={`translate(${margin.left},${margin.top})`}>
              <line
                x1={calX(0)}
                y1={calY(0)}
                x2={calX(1)}
                y2={calY(1)}
                stroke="#475569"
                strokeDasharray="4,4"
              />
              <path
                d={calLine(calibration) ?? ""}
                fill="none"
                stroke="#10b981"
                strokeWidth={2.5}
              />
              {calibration.map((pt) => (
                <circle
                  key={pt.binConfidence}
                  cx={calX(pt.binConfidence)}
                  cy={calY(pt.observedAccuracy)}
                  r={4.5}
                  fill="#10b981"
                  stroke="#070b14"
                  strokeWidth={1.5}
                />
              ))}
              <text
                x={innerW / 2}
                y={innerH + 28}
                textAnchor="middle"
                fill="#94a3b8"
                fontSize={10}
              >
                Predicted Evidence Confidence
              </text>
            </g>
          </svg>
        )}
      </div>
    </div>
  );
}
