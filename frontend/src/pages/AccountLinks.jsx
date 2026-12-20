import { useEffect, useState } from "react";
import { api, setToken } from "../services/api";

const flows = {
  forgot: ["Forgot your password?", "Enter your account email to request a reset link.", "Send reset link"],
  reset: ["Reset your password", "Use at least 12 characters. You’ll need to sign in again on all devices.", "Update password"],
  invite: ["Invite an employee", "They’ll receive a link to join this workspace and choose their own password.", "Send invitation"],
  accept: ["Join your workspace", "Choose your employee username and a password with at least 12 characters.", "Accept invitation"]
};

export function AccountForm({ mode }) {
  const [title, description, action] = flows[mode];
  const credentials = mode === "reset" || mode === "accept";
  const [token] = useState(() => new URLSearchParams(location.hash.slice(1)).get("token"));
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  useEffect(() => {
    if (credentials && token) history.replaceState(null, "", location.pathname + location.search);
  }, [credentials, token]);

  async function submit(event) {
    event.preventDefault();
    const fields = Object.fromEntries(new FormData(event.currentTarget));
    if (credentials) {
      if (fields.password !== fields.confirm) return setError("The passwords don’t match.");
      delete fields.confirm;
      fields.token = token;
    }
    setBusy(true);
    setError("");
    try {
      const { data } = await api.post("/api/account/" + mode, fields);
      if (credentials) setToken(null);
      setMessage(data.message);
    } catch (err) {
      const detail = err.response?.data?.detail;
      setError(typeof detail === "string" ? detail : "Check your entries and try again.");
    } finally {
      setBusy(false);
    }
  }

  const field = "focus-ring mt-1 block w-full rounded-md border border-sentinel-border bg-sentinel-panel2 px-3 py-2.5";
  return <section className="panel space-y-4 p-5 text-sm text-slate-900">
    <h2 className="text-2xl font-bold">{title}</h2>
    {message ? <>
      <p role="status" className="rounded-md bg-emerald-50 p-3 text-emerald-900">{message}</p>
      {mode === "invite" && <button className="underline" onClick={() => setMessage("")}>Invite another employee</button>}
    </> : credentials && !token ? <p role="alert">Open the complete link from your email to continue.</p> :
      <form onSubmit={submit} className="grid gap-4">
        <p className="text-slate-600">{description}</p>
        {!credentials && <label>Work email<input className={field} type="email" name="email" autoComplete={mode === "invite" ? "off" : "email"} required maxLength={255} /></label>}
        {mode === "accept" && <label>Username<input name="username" className={field} autoComplete="username" required minLength={3} maxLength={64} pattern="[a-z0-9][a-z0-9.\-]+" />
          <span className="text-xs text-slate-600">Use lowercase letters, numbers, dots or hyphens. Start with a letter or number.</span></label>}
        {credentials && ["password", "confirm"].map(name => <label key={name}>{name === "password" ? "New password" : "Confirm password"}
          <input className={field} type="password" name={name} autoComplete="new-password" required minLength={12} maxLength={72} /></label>)}
        {error && <p role="alert" className="text-red-800">{error}</p>}
        <button disabled={busy} className="focus-ring rounded-md bg-violet-700 px-4 py-3 font-semibold text-white hover:bg-violet-800 disabled:opacity-60">{busy ? "Please wait…" : action}</button>
      </form>}
    {mode === "reset" && !message && <a className="block underline" href="/?account=forgot">Request another link</a>}
    {mode !== "invite" && <a href="/?signin" className="block font-semibold text-violet-800 underline">Sign in</a>}
  </section>;
}

export default function AccountLinks({ mode }) {
  return <main className="mx-auto max-w-lg space-y-6 px-5 py-16">
    <a className="block font-bold text-violet-800" href="/">CloudSentinel</a>
    <AccountForm mode={mode} />
  </main>;
}
