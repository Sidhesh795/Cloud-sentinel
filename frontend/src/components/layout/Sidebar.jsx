import { CreditCard, Activity, Building2, ClipboardList, Cloud, KeyRound, Laptop, LayoutDashboard, ShieldAlert, Users, Workflow } from "lucide-react";

const items = [
  ["Overview", LayoutDashboard],
  ["Organization", Building2],
  ["Users", Users],
  ["Devices", Laptop],
  ["Security Posture", ShieldAlert],
  ["How It Works", Workflow],
  ["Resources", Cloud],
  ["Incidents", Activity],
  ["Audit Logs", ClipboardList],
  ["Account Security", KeyRound]
];

export default function Sidebar({ admin, current, operator, onNavigate }) {
  const visible = operator ? [...items, ["Agent Enrollment", Laptop], ["Host Mapping", Cloud], ["Behavior Review", Activity]] : items;
  if (admin && operator) visible.splice(2, 0, ["Billing", CreditCard]);
  return (
    <aside className="flex h-screen overflow-y-auto w-64 shrink-0 flex-col border-r border-sentinel-border bg-sentinel-panel2 px-4 py-5">
      <div className="mb-8">
        <div className="flex items-center gap-2 text-xl font-bold text-slate-900"><img src="/cloudsentinel-mark.svg" alt="" width="30" height="30" />CloudSentinel</div>
        <div className="mt-1 text-xs uppercase tracking-[0.18em] text-violet-700">Zero Trust Control</div>
      </div>
      <nav className="space-y-1">
        {visible.map(([label, Icon]) => (
          <button
            key={label}
            onClick={() => onNavigate(label)}
            className={`focus-visible:ring-2 focus-visible:ring-violet-600 flex w-full items-center gap-3 rounded-md px-3 py-2.5 text-left text-sm transition ${
              current === label
                ? "bg-violet-100 font-semibold text-violet-900 shadow-[inset_3px_0_0_#7c3aed]"
                : "text-slate-700 hover:bg-violet-50 hover:text-violet-900"
            }`}
          >
            <Icon className="h-4 w-4" />
            {label}
          </button>
        ))}
      </nav>
      <div className="mt-auto rounded-lg border border-emerald-200 bg-emerald-50 p-3">
        <div className="text-xs font-semibold uppercase tracking-wider text-slate-700">System Status</div>
        <div className="mt-2 flex items-center gap-2 text-sm font-semibold text-emerald-800">
          <span className="h-2 w-2 rounded-full bg-emerald-600" />
          Operational
        </div>
      </div>
    </aside>
  );
}
