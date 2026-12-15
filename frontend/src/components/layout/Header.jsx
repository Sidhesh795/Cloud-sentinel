import { ShieldCheck } from "lucide-react";

export default function Header({ applications = [], organization }) {
  const clouds = new Set(applications.map((item) => item.cloud_provider)).size;
  return (
    <header className="flex h-20 items-center justify-between border-b border-sentinel-border bg-white px-6">
      <div>
        <h1 className="text-xl font-bold text-slate-900">CloudSentinel</h1>
        <p className="text-sm text-slate-600">Organization: {organization?.name || "Organization unavailable"}</p>
      </div>
      <div className="flex items-center gap-4 text-xs font-bold uppercase tracking-[0.12em] text-slate-700">
        <span className="flex items-center gap-2 rounded-md border border-emerald-400/25 bg-emerald-500/10 px-3 py-2 text-emerald-800">
          <ShieldCheck className="h-4 w-4" />
          System Protected
        </span>
        <span>{clouds || 0} Clouds</span>
        <span>{applications.length} Applications</span>
      </div>
    </header>
  );
}
