"use client";

import { useState } from "react";
import type { TimelineEventItem } from "@/lib/types";

export function ExecutionReplayTimeline({ events }: { events: TimelineEventItem[] }) {
  const [cursor, setCursor] = useState(events.length);
  const visible = events.slice(0, cursor);

  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-5 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
            Live Execution Timeline &amp; Assessment Replay
          </h2>
          <p className="text-xs text-slate-400">
            Scrub supersteps to replay decision history ({cursor}/{events.length})
          </p>
        </div>
        <div className="flex items-center gap-3">
          <input
            type="range"
            min={1}
            max={Math.max(1, events.length)}
            value={cursor}
            onChange={(e) => setCursor(Number(e.target.value))}
            className="w-40 accent-sky-400"
          />
        </div>
      </div>

      <ol className="space-y-2.5 border-l border-slate-800 pl-4">
        {visible.map((ev) => (
          <li key={ev.step} className="relative rounded-lg bg-slate-950/70 p-3">
            <span className="absolute -left-[21px] top-4 h-2.5 w-2.5 rounded-full bg-sky-400" />
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
              <span className="font-semibold text-slate-100">
                Step {ev.step} · {ev.actor}
              </span>
              <span className="font-mono text-slate-400">
                {ev.timestamp} · {ev.eventType} · conf {(ev.confidence * 100).toFixed(0)}%
              </span>
            </div>
            <p className="mt-1 text-xs text-slate-300">{ev.detail}</p>
          </li>
        ))}
      </ol>
    </div>
  );
}
