import { Badge } from "../components/common/Badge.jsx";

export default function Organization({ data, onSetup }) {
  const org = data.organization;
  return (
    <section className="grid gap-4 max-w-2xl">
      {org && onSetup && <div className="panel space-y-3 p-5">
        <h2 className="text-xl font-bold">Workspace setup</h2>
        <p className="text-sm text-slate-600">Invite employees, enroll devices and connect applications.</p>
        <button className="focus-ring rounded-md bg-violet-700 px-4 py-2 font-semibold text-white" onClick={onSetup}>
          {org.setup_step === "finished" ? "Review setup" : org.setup_step ? "Resume setup" : "Start setup"}
        </button>
      </div>}
      {onSetup && <div className="panel space-y-2 p-5">
        <a href="/?signup=start" className="focus-ring inline-block font-semibold text-blue-800 underline">Add organization</a>
        <p className="text-sm text-slate-600">{import.meta.env.VITE_WORKSPACE_SIGNUP_ENABLED === "true"
          ? "Register a separate workspace with a new administrator email."
          : "New workspace registration is paused until verification emails are available."}</p>
      </div>}
      <div className="panel p-5">
        <div className="metric-label">Organization</div>
        <h2 className="mt-1 text-2xl font-bold text-slate-900">{org?.name || "Organization unavailable"}</h2>
        <div className="mt-5 grid gap-3 text-sm">
          <div className="flex justify-between border-b border-sentinel-border/70 pb-2">
            <span className="text-slate-600">Slug</span>
            <span className="font-semibold text-slate-900">{org?.slug || "Unavailable"}</span>
          </div>
          <div className="flex justify-between border-b border-sentinel-border/70 pb-2">
            <span className="text-slate-600">Status</span>
            <Badge className="border-emerald-400/30 bg-emerald-500/10 text-emerald-800">{org?.status || "Unavailable"}</Badge>
          </div>
          <div className="flex justify-between">
            <span className="text-slate-600">Environment</span>
            <Badge className="border-violet-400/30 bg-violet-500/10 text-violet-800">{org?.environment || "Unavailable"}</Badge>
          </div>
        </div>
      </div>
    </section>
  );
}
