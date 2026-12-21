import { useEffect, useState } from "react";
import { ArrowUpRight, Check, RefreshCw } from "lucide-react";
import { api } from "../services/api";

const choice = "focus-ring inline-flex items-center justify-center gap-2 rounded-lg bg-violet-700 px-4 py-3 text-sm font-semibold text-white hover:bg-violet-800 disabled:opacity-50";
const quiet = "focus-ring inline-flex items-center justify-center gap-2 rounded-lg border border-sentinel-border bg-white px-4 py-3 text-sm font-semibold text-violet-800 disabled:opacity-50";
const names = { free: "Free", starter: "Starter", team: "Team", business: "Business" };
const description = { free: "Evaluate access policies with a small group.", starter: "Protect your first team of up to 15 people.", team: "Roll out device checks to one team.", business: "Bring several teams into a single workspace." };
const price = new Intl.NumberFormat("en-IN", { style: "currency", currency: "INR", maximumFractionDigits: 0 });

export function Pricing({ account, busy, checkout }) {
  const [plans, setPlans] = useState(null);
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    api.get("/api/billing/plans").then(r => setPlans(r.data)).catch(() => setFailed(true));
  }, []);
  return <section id="pricing" className="mx-auto max-w-5xl space-y-5 py-8 text-slate-900">
    {!account && <div>
      <div className="metric-label text-violet-700">Preview pricing</div>
      <h2 className="mt-2 text-3xl font-bold">One price per workspace</h2>
      <p className="mt-2 text-slate-600">Start free. Each active member, including an administrator, uses one seat.</p>
    </div>}
    {failed ? <p role="alert">Pricing is temporarily unavailable.</p> : !plans ? <p>Loading plans…</p> :
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {Object.entries(plans).map(([id,plan]) => {
          const current = account?.tier === id;
          return <article key={id} className={"panel flex flex-col gap-4 p-6 " + (current || (!account && id === "team") ? "ring-2 ring-violet-600" : "")}>
            <div className="flex flex-wrap items-center justify-between gap-1">
              <h3 className="text-xl font-bold">{names[id]}</h3>
              {current && <span className="rounded-full bg-violet-100 px-3 py-1 text-xs font-semibold text-violet-800">Current plan</span>}
            </div>
            <div><strong className="text-3xl tracking-tight">{price.format(plan.price)}</strong><span className="text-sm text-slate-500"> / month</span></div>
            <p className="flex-1 text-sm text-slate-600">{description[id]}</p>
            <p className="flex items-center gap-2 text-sm font-semibold"><Check size={16} className="text-violet-700"/>Up to {plan.seats} active members</p>
            {!account ? <a className={id === "team" ? choice : quiet} href="/?signup=start">Start free</a> :
              checkout && id !== "free" && !current && <button className={choice} disabled={busy || !account.checkout_enabled || account.used > plan.seats}
                onClick={() => checkout(id)}>Choose {names[id]}</button>}
          </article>;
        })}
      </div>}
    <p><strong>Enterprise</strong> · Contact sales for custom workspace pricing.</p>
    <p className="text-sm text-slate-600">Test pricing in INR. Paid plans run for up to 12 monthly cycles. No real payments are collected.</p>
  </section>;
}

export default function Billing() {
  const [account, setAccount] = useState(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [confirm, setConfirm] = useState(false);

  async function run(action, tier) {
    setBusy(true);
    setError("");
    try {
      const response = action ? await api.post("/api/billing/" + action, tier ? {tier} : {}, {timeout:30000})
                              : await api.get("/api/billing");
      setAccount(response.data);
      setConfirm(false);
    } catch (e) {
      const detail = e.response?.data?.detail;
      setError(typeof detail === "string" ? detail : "Could not confirm billing status. Refresh before trying again.");
    } finally { setBusy(false); }
  }
  useEffect(() => { run(); }, []);
  const open = account && !["free","cancelled","completed","expired"].includes(account.status);
  const paid = account?.tier !== "free";
  return <div className="mx-auto max-w-5xl space-y-5">
    <div className="flex flex-wrap items-center justify-between gap-3">
      <div><div className="metric-label">Organization · Test mode</div><h2 className="text-3xl font-bold">Billing</h2></div>
      <button className={quiet} disabled={busy} onClick={() => run(open && account.checkout_enabled ? "refresh" : null)}><RefreshCw size={15}/>Refresh status</button>
    </div>
    {error && <p role="alert" className="rounded-lg bg-red-50 p-4 text-red-800">{error}</p>}
    {!account && busy && <p>Loading billing details…</p>}
    {account && <>
      <section className="panel space-y-4 p-6">
        <div className="flex flex-wrap justify-between gap-4">
          <div><h3 className="text-xl font-bold">{names[account.tier]} workspace</h3>
            <p className="text-sm text-slate-600">{account.used} of {account.seats} active seats{!account.limits_enabled && " · Preview only"}</p></div>
          <div className="text-sm">
            <strong>{open ? names[account.subscription] + " · " : ""}{account.cancel_requested && open ? "Cancellation requested" : account.status}</strong>
            {paid && account.period_end && <p>Current period ends {new Date(account.period_end*1000).toLocaleDateString()}</p>}
          </div>
        </div>
        <progress className="h-2 w-full accent-violet-700" aria-label="Seat usage" max={account.seats} value={Math.min(account.used,account.seats)}/>
        {account.used >= account.seats && account.limits_enabled && <p>Existing members keep access. Free a seat or upgrade before adding members.</p>}
        {!account.checkout_enabled && <p className="rounded-lg bg-amber-50 p-4 text-sm text-amber-900">Razorpay test checkout is unavailable until the server is configured.</p>}
        {account.checkout_url && <div className="space-y-3">
          <a className={choice} href={account.checkout_url} target="_blank" rel="noopener noreferrer">Open Razorpay test checkout <ArrowUpRight size={16}/></a>
          <p className="text-sm">Use test payment details only. Return here and refresh status after checkout. Your plan changes once Razorpay confirms payment.</p>
        </div>}
        {open && account.checkout_enabled && !account.cancel_requested && (confirm ?
          <div className="space-y-3"><p>{account.status === "active" ? "Stop renewal at the end of this billing period?" : "Cancel this subscription immediately?"}</p>
            <button disabled={busy} className={quiet} onClick={() => setConfirm(false)}>Keep subscription</button>{" "}
            <button disabled={busy} className={choice} onClick={() => run("cancel")}>Confirm cancellation</button>
          </div> : <button disabled={busy} className="text-sm text-red-800 underline" onClick={() => setConfirm(true)}>Cancel subscription</button>)}
      </section>
      <Pricing account={account} busy={busy} checkout={!open && !paid ? tier => run("checkout", tier) : null}/>
    </>}
  </div>;
}
