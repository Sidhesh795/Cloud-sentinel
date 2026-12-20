import { Badge } from "../components/common/Badge.jsx";
import { decisionTone, titleCase } from "../utils/format.js";

export default function Resources({ data }) {
  const matrix = data.matrix || [];
  const providers = [...new Set(["AWS", "AZURE", "GCP", ...data.applications.map(app => app.cloud_provider)])];
  return (
    <div className="space-y-5">
      <div>
        <div className="metric-label">Resources</div>
        <h2 className="mt-1 text-2xl font-bold text-slate-900">Multi-Cloud Resource Inventory</h2>
      </div>
      {!matrix.length && <section className="panel space-y-3 p-5">
        <p>Access decisions appear after the selected user sends telemetry.</p>
        {data.applications.map(app => <div key={app.id} className="flex justify-between">
          <strong>{app.name}</strong><span>{app.cloud_provider} · Sensitivity {app.sensitivity}</span>
        </div>)}
      </section>}
      <div className="grid gap-5 lg:grid-cols-3">
        {matrix.length > 0 && providers.map((cloud) => (
          <section key={cloud} className="panel p-5">
            <div className="mb-4 flex items-center justify-between">
              <h3 className="text-lg font-black tracking-[0.14em] text-violet-800">{cloud}</h3>
              <span className="text-xs text-slate-600">{matrix.filter((item) => item.cloud === cloud).length} resources</span>
            </div>
            <div className="space-y-3">
              {matrix.filter((item) => item.cloud === cloud).map((item) => (
                <div key={item.application_id} className="panel-soft p-3">
                  <div className="flex items-start justify-between gap-3">
                    <div>
                      <div className="font-semibold text-slate-900">{item.application}</div>
                      <div className="text-xs text-slate-600">Sensitivity {item.sensitivity} / 100</div>
                    </div>
                    <Badge className={decisionTone(item.decision)}>{titleCase(item.decision)}</Badge>
                  </div>
                </div>
              ))}
            </div>
          </section>
        ))}
      </div>
    </div>
  );
}
