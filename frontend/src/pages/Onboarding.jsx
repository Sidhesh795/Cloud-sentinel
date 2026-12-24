import { HomeLink, Logout } from "../components/layout/Session.jsx";
import { useEffect, useState } from "react";
import { ArrowRight, Download, X } from "lucide-react";
import { api } from "../services/api";
import { AccountForm } from "./AccountLinks.jsx";
import { Enrollment, HostMappings } from "./Operations.jsx";

const steps = [
  ["profile", "Organization", "Set up your workspace"],
  ["team", "Team", "Bring your team on board"],
  ["agent", "Agent", "Prepare a Windows test device"],
  ["device", "Enrollment", "Enroll your first device"],
  ["application", "Application", "Connect an application"],
  ["policy", "Policy", "Review access rules"],
  ["summary", "Dashboard", "Your workspace at a glance"]
];
const path = "/api/organization/setup";
const primary = "focus-ring inline-flex items-center justify-center gap-2 rounded-md bg-violet-700 px-4 py-2.5 font-semibold text-white hover:bg-violet-800 disabled:opacity-50";
const secondary = "focus-ring rounded-md border border-sentinel-border bg-white px-4 py-2.5 font-semibold text-violet-800 disabled:opacity-50";
const input = "focus-ring mt-1 block w-full rounded-md border border-sentinel-border bg-white px-3 py-2";
const detail = err => typeof err.response?.data?.detail === "string" ? err.response.data.detail : "Unable to save. Check your entries and try again.";

function ApplicationSetup({ apps, refresh }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function register(e) {
    e.preventDefault();
    const form = e.currentTarget;
    const values = Object.fromEntries(new FormData(form));
    setBusy(true);
    setError("");
    try {
      await api.post(path + "/applications", { ...values, sensitivity: Number(values.sensitivity) });
      form.reset();
      await refresh();
    } catch (err) { setError(detail(err)); }
    finally { setBusy(false); }
  }
  return <>
    <p>Register an application your organization owns. Map its hostname below, then configure your reverse proxy to forward access checks to CloudSentinel. A saved mapping alone does not enforce access.</p>
    <form onSubmit={register} className="panel grid gap-4 p-5 sm:grid-cols-2">
      <label className="sm:col-span-2">Application name<input name="name" className={input} required maxLength={120} placeholder="Finance portal" /></label>
      <label>Cloud provider<select className={input} name="provider">{["AWS","AZURE","GCP","OTHER"].map(p => <option key={p}>{p}</option>)}</select></label>
      <label>Sensitivity<select className={input} name="sensitivity" defaultValue="65">
        <option value="20">Low</option><option value="45">Medium</option><option value="65">High</option><option value="90">Critical</option>
      </select></label>
      {error && <p role="alert">{error}</p>}
      <button className={primary} disabled={busy}>Register application</button>
    </form>
    {apps.length > 0 && <HostMappings applications={apps} onSaved={refresh} />}
  </>;
}

function AgentDownload() {
  const [error, setError] = useState(false);
  async function download() {
    setError(false);
    try {
      const res = await api.get(path + "/agent", { responseType: "blob" });
      const a = document.createElement("a");
      a.href = URL.createObjectURL(res.data);
      a.download = "cloudsentinel-agent.zip";
      a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 30000);
    } catch { setError(true); }
  }
  return <>
    <p>This Python package runs in a terminal and collects device security information. Windows service builds are distributed separately.</p>
    <button className={primary} onClick={download}><Download size={16}/>Download Python agent</button>
    {error && <p role="alert">Download failed. Check your session and try again.</p>}
    <ol className="list-decimal space-y-3 pl-5">
      <li>Use a fresh Windows test device with Python 3.12 installed.</li>
      <li>Extract the ZIP. Open PowerShell as administrator in the folder containing the agent directory.</li>
      <li>Run <code>py -m agent once</code> to preview posture data locally. Continue to enrollment when ready.</li>
    </ol>
  </>;
}

export default function Onboarding({ data, refresh, exit, bookmark, onStep }) {
  const org = data.organization;
  const index = Math.max(0, steps.findIndex(([id]) => id === (bookmark ?? "profile")));
  const [name, setName] = useState(org.name);
  const [stats, setStats] = useState(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [step,, title] = steps[index];
  const apps = data.applications.filter(app => app.organization_id === org.id);
  const active = data.users.filter(u => u.is_active && u.status === "ACTIVE");
  useEffect(() => {
    let current = true;
    api.get(path).then(r => { if (current) setStats(r.data); })
      .catch(() => { if (current) setStats(null); });
    return () => { current = false; };
  }, [index, data]);

  async function move(next, close = false) {
    setError("");
    setBusy(true);
    try {
      const update = { step: steps[next]?.[0] ?? "finished" };
      if (step === "profile" && !close) update.name = name.trim();
      const saved = await api.patch(path, update);
      if (close) exit(saved.data);
      else {
        if (step === "profile") await refresh();
        onStep(steps[next][0]);
        window.scrollTo(0, 0);
      }
    } catch (err) { setError(detail(err)); }
    finally { setBusy(false); }
  }

  return <main className="min-h-screen bg-sentinel-bg px-4 py-6 text-sm text-slate-900 sm:py-12">
    <div className="mx-auto max-w-4xl">
      <header className="mb-6 flex flex-wrap items-center justify-between gap-4">
        <HomeLink/><Logout/>
        <a href="/quickstart.html" target="_blank" rel="noreferrer" className="font-semibold text-violet-800 underline">Customer quickstart (opens a new tab)</a>
        <button className="flex items-center gap-1 font-semibold text-violet-800" disabled={busy} onClick={() => move(index, true)}>Resume later <X size={16}/></button>
      </header>
      <section className="panel overflow-hidden">
        <div className="bg-violet-50 p-5 sm:p-8">
          <div className="metric-label">Workspace setup · Step {index + 1} of {steps.length}</div>
          <h1 className="mt-2 text-2xl font-bold sm:text-3xl">{title}</h1>
          <nav aria-label="Setup steps" className="mt-6 grid grid-cols-7 gap-2">
            {steps.map(([id,label],i) => <button key={id} aria-label={label} aria-current={index === i ? "step" : undefined}
              disabled={busy || (step === "profile" && !name.trim())} onClick={() => move(i)}
              className={"border-t-4 pt-2 text-left text-xs font-semibold " + (i === index ? "border-violet-700 text-violet-800" : "border-violet-200 text-slate-600")}>
              <span className="sm:hidden">{i+1}</span><span className="hidden sm:inline">{label}</span>
            </button>)}
          </nav>
        </div>
        <div className="space-y-5 p-5 leading-relaxed sm:p-8">
          {step === "profile" && <>
            <p>Confirm the name your team will see. You can skip optional steps and return from Organization.</p>
            <label className="block font-semibold">Organization name<input className={input} maxLength={120} value={name} onChange={e => setName(e.target.value)} /></label>
            <p>Workspace administrator · {data.currentUser.display_name}</p>
          </>}
          {step === "team" && <>
            <p>{active.length} active members. Invitations grant employee access only.</p>
            {import.meta.env.VITE_WORKSPACE_SIGNUP_ENABLED === "true" ? <AccountForm mode="invite"/> : <p>Email invitations are paused. Select Continue to enroll a device for an existing active member.</p>}
          </>}
          {step === "agent" && <AgentDownload/>}
          {step === "device" && <>
            <p>Choose the device owner. Copy the token privately and paste it at the PowerShell prompt. On Windows, credentials are encrypted with DPAPI in the protected ProgramData folder.</p>
            <Enrollment users={data.users}/>
            <pre className="whitespace-pre-wrap break-all rounded-lg bg-slate-900 p-4 text-white">py -m agent enroll --server {api.defaults.baseURL}{"\n"}py -m agent run</pre>
            <p>Keep the terminal open to send posture updates. Check Devices → Last Seen for a recent heartbeat. Enrolled devices · {stats?.enrolled ?? "Checking…"}</p>
          </>}
          {step === "device" && <button className={secondary} onClick={refresh}>Refresh workspace</button>}
          {step === "application" && <ApplicationSetup apps={apps} refresh={refresh}/>}
          {step === "policy" && <>
            <p>Base policy for employees by risk and resource sensitivity. Device posture, security tags and the requested action can change the final decision. Administrators use separate rules.</p>
            {stats ? <div className="overflow-x-auto"><table className="w-full text-left text-xs">
              <thead><tr><th className="p-2">Risk</th>{Object.keys(stats.policy.LOW).map(level => <th className="p-2" key={level}>{level}</th>)}</tr></thead>
              <tbody>{Object.entries(stats.policy).map(([risk,row]) => <tr className="border-t" key={risk}><th className="p-2">{risk}</th>{Object.keys(stats.policy.LOW).map(level => <td className="p-2" key={level}>{row[level].replaceAll("_"," ")}</td>)}</tr>)}</tbody>
            </table></div> : <p>Policy data unavailable. Refresh to retry.</p>}
            <button className={secondary} onClick={refresh}>Refresh workspace</button>
          </>}
          {step === "summary" && <>
            <p>Review your current setup. Select any row to return to that step.</p>
            {[[1,"Active members",active.length],[1,"Pending invitation links",stats?.pending],[3,"Enrolled devices",stats?.enrolled],[4,"Workspace applications",apps.length],[4,"Mapped hosts",apps.filter(a => a.upstream_host).length]].map(([i,label,count]) =>
              <button key={label} className="flex w-full justify-between border-b pb-2 text-left hover:text-violet-700" disabled={busy} onClick={() => move(i)}>{label}<strong>{count ?? "Unavailable"}</strong></button>)}
            {!data.telemetry.length && <p>Open Security Posture for a user with device telemetry to review their risk.</p>}
          </>}
          {error && <p role="alert" className="text-red-800">{error}</p>}
          <footer className="flex flex-wrap items-center justify-between gap-3 border-t pt-5">
            <button className={secondary} disabled={busy || !index} onClick={() => move(index-1)}>Back</button>
            <button className={primary} disabled={busy || (index === 0 && !name.trim())} onClick={() => move(index+1, step === "summary")}>
              {step === "summary" ? "Open dashboard" : index === 0 ? "Save and continue" : "Continue"} <ArrowRight size={16}/>
            </button>
          </footer>
        </div>
      </section>
    </div>
  </main>;
}
