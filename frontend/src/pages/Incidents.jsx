import { useState } from "react";
import { severityTone, titleCase } from "../utils/format.js";

const groups = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];

export default function Incidents({ events = [] }) {
  const [filter, setFilter] = useState("ALL");
  const matches = group => group === "ALL" ? events : events.filter(e => e.severity?.toUpperCase() === group);
  const visible = matches(filter);
  return <div className="space-y-5">
    <div>
      <div className="metric-label">Incidents</div>
      <h2 className="mt-1 text-2xl font-bold">Security Event Center</h2>
    </div>
    <div className="grid grid-cols-2 gap-3 lg:grid-cols-6" aria-label="Filter recent events">
      {["ALL", ...groups].map(group => <button key={group} aria-pressed={filter === group}
        className={"panel focus-ring p-4 text-left hover:bg-violet-50 " + (filter === group ? "ring-2 ring-violet-600" : "")}
        onClick={() => setFilter(group)}>
        <span className={"text-xs font-bold " + severityTone(group)}>{group}</span>
        <strong className="mt-1 block text-2xl">{matches(group).length}</strong>
      </button>)}
    </div>
    <section className="panel divide-y divide-sentinel-border">
      <h3 className="p-4 font-bold">Recent events</h3>
      {!visible.length && <p role="status" className="p-5 text-sm text-slate-600">
        {filter === "ALL" ? "No recent events recorded." : "No recent events at this severity. "}
        {filter !== "ALL" && <button onClick={() => setFilter("ALL")} className="text-violet-800 underline">Show all events</button>}
      </p>}
      {visible.map(event => <article key={event.id} className="grid items-center gap-2 p-4 text-sm lg:grid-cols-[6rem_1fr_auto]">
        <strong className={severityTone(event.severity)}>{event.severity}</strong>
        <div className="min-w-0 break-words"><strong>{titleCase(event.event_type)}</strong>
          <p className="text-slate-600">{event.description}</p></div>
        <time className="text-xs text-slate-600">{new Date(event.timestamp).toLocaleString()}</time>
      </article>)}
    </section>
  </div>;
}
