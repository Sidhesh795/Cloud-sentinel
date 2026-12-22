import { useEffect, useState } from "react";
import { api } from "../services/api";

export default function WorkspaceSignup() {
  const verifying = new URLSearchParams(location.search).get("signup") === "verify";
  const [token] = useState(() => new URLSearchParams(location.hash.slice(1)).get("token"));
  const [done, setDone] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    if (token) history.replaceState(null, "", location.pathname + location.search);
  }, [token]);

  async function submit(event) {
    event.preventDefault();
    const fields = Object.fromEntries(new FormData(event.currentTarget));
    setBusy(true);
    setError("");
    try {
      if (verifying) await api.post("/api/signup/complete", { ...fields, token });
      else await api.post("/api/signup/request", fields);
      setDone(true);
    } catch (err) {
      const detail = err.response?.data?.detail;
      setError(typeof detail === "string" ? detail : "Check your entries and try again.");
    } finally {
      setBusy(false);
    }
  }
  if (!verifying && import.meta.env.VITE_WORKSPACE_SIGNUP_ENABLED !== "true") {
    return <main className="mx-auto max-w-lg px-5 py-16 text-slate-900">
      <a href="/" className="font-bold text-violet-800">CloudSentinel</a>
      <section className="panel mt-6 space-y-5 p-7">
        <h1 className="text-3xl font-bold">Workspace signup opens soon</h1>
        <p>Early access is free. New organisations can register once verification emails are available.</p>
        <a className="block font-semibold text-violet-800 underline" href="/?signin">Sign in to an existing workspace</a>
        <a className="block text-violet-800 underline" href="/quickstart.html">Read the customer quickstart</a>
      </section>
    </main>;
  }
  const field = "mt-1 block w-full rounded border border-sentinel-border bg-white p-3";
  return <main className="mx-auto max-w-lg px-5 py-16 text-slate-900">
    <a href="/product.html" className="font-bold text-violet-800">CloudSentinel</a>
    <section className="panel mt-6 space-y-5 p-7">
      <h1 className="text-3xl font-bold">{done ? (verifying ? "Workspace ready" : "Check your inbox") : verifying ? "Set up your workspace" : "Create a workspace"}</h1>
      {done ? <p role="status">{verifying ? <a href="/?signin" className="underline">Sign in as your workspace administrator</a> : <>Open the email from CloudSentinel within 20 minutes. <a href="/?signup=start" className="underline">Request another link</a> if needed.</>}</p>
      : verifying && !token ? <p>Open your verification link from the email, or <a href="/?signup=start" className="underline">request a new link</a>.</p>
      : <form onSubmit={submit} className="space-y-4">
        {verifying ? <>
          <label className="block">Organization name<input className={field} name="organization" required maxLength={120} autoComplete="organization" /></label>
          <label className="block">Admin username<input className={field} name="username" required minLength={3} maxLength={64} pattern="[a-z0-9][a-z0-9.\-]+" autoComplete="username" /></label>
          <p className="text-sm">Use lowercase letters, numbers, periods or hyphens.</p>
          <label className="block">Password (at least 12 characters)<input className={field} name="password" type="password" required minLength={12} maxLength={72} autoComplete="new-password" /></label>
        </> : <><p>Verify your email, then choose a workspace name and admin credentials.</p>
          <label className="block">Work email<input className={field} name="email" type="email" required maxLength={255} autoComplete="email" /></label></>}
        {error && <p role="alert" className="text-red-700">{error}</p>}
        <button disabled={busy} className="w-full rounded bg-violet-700 p-3 font-semibold text-white">{busy ? "Please wait…" : verifying ? "Create workspace" : "Send verification email"}</button>
      </form>}
      {!done && <a href="/?signin" className="block text-sm underline">Already registered? Sign in</a>}
    </section>
  </main>;
}
