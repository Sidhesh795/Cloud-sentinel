import { Badge } from "../components/common/Badge.jsx";
import { decisionTone, titleCase } from "../utils/format.js";

export default function Resources({ data }) {
  const decisions = new Map(data.matrix.map(item => [item.application_id, item.decision]));
  const providers = [...new Set(data.applications.map(app => app.cloud_provider))];
  return <div className="space-y-5">
    <div>
      <div className="metric-label">Resources</div>
      <h2 className="mt-1 text-2xl font-bold">Multi-Cloud Resource Inventory</h2>
      <p className="mt-2 text-sm text-slate-600">
        {data.telemetry.length ? "Read access for " : "Waiting for device telemetry from "}{data.selected.username}
      </p>
    </div>
    {!providers.length && <p className="panel p-5">No applications are available in this workspace.</p>}
    <div className="grid gap-5 xl:grid-cols-2">
      {providers.map(cloud => {
        const apps = data.applications.filter(app => app.cloud_provider === cloud);
        return <section key={cloud} className="panel p-5">
          <div className="mb-4 flex items-center justify-between">
            <h3 className="text-lg font-black tracking-wider text-violet-800">{cloud}</h3>
            <span className="text-xs text-slate-600">{apps.length} {apps.length === 1 ? "resource" : "resources"}</span>
          </div>
          <div className="space-y-3">
            {apps.map(app => {
              const decision = decisions.get(app.id);
              return <div key={app.id} className="panel-soft flex flex-wrap items-center justify-between gap-3 p-4">
                <div><strong>{app.name}</strong>
                  <div className="text-xs text-slate-600">{app.organization_id == null ? "Shared" : "Workspace"} · Sensitivity {app.sensitivity} / 100</div>
                </div>
                {decision ? <Badge className={decisionTone(decision)}>{titleCase(decision)}</Badge>
                  : <span className="text-xs text-slate-600">Not evaluated</span>}
              </div>;
            })}
          </div>
        </section>;
      })}
    </div>
  </div>;
}
