import { ShieldCheck, UserCheck, KeyRound } from "lucide-react";
import { useEffect, useState } from "react";
import { Api } from "../services/api.js";

export default function Login({ onLogin, onMfaVerify }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [demo, setDemo] = useState(false);
  const [mfaToken, setMfaToken] = useState("");
  const [code, setCode] = useState("");

  useEffect(() => {
    Api.health().then((h) => {
      if (!h?.demo_mode) return;
      setDemo(true);
      setUsername((u) => u || "developer01");
      setPassword((p) => p || "CloudDemo123!");
    }).catch(() => {});
  }, []);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  async function submit(event) {
    event.preventDefault();
    setLoading(true);
    setError("");
    try {
      const result = mfaToken ? await onMfaVerify(mfaToken, code.trim()) : await onLogin(username.trim(), password);
      if (result?.mfa_required) {
        setMfaToken(result.mfa_token);
        setCode("");
      }
    } catch (err) {
      if (!err?.response) {
        setError("Cannot connect to backend server. Make sure VITE_API_BASE_URL is set in Vercel to your Render service URL.");
      } else {
        const detail = err?.response?.data?.detail;
        if (mfaToken && err?.response?.status === 401 && /expired/i.test(detail || "")) setMfaToken("");
        setError(detail || "Login failed");
      }
    } finally {
      setLoading(false);
    }
  }

  function setDemoCredentials(user) {
    setUsername(user);
    setPassword("CloudDemo123!");
    setError("");
  }

  return (
    <div className="flex min-h-screen items-center justify-center px-4">
      <form onSubmit={submit} className="panel w-full max-w-md p-7">
        <div className="mb-7 flex items-center gap-3">
          <div className="rounded-lg border border-violet-300/25 bg-violet-400/10 p-3 text-violet-800">
            <ShieldCheck className="h-6 w-6" />
          </div>
          <div>
            <h1 className="text-2xl font-black tracking-[0.12em] text-slate-900">CloudSentinel</h1>
            <p className="text-sm text-slate-600">AI-Powered Adaptive Zero Trust</p>
          </div>
        </div>

        {demo && !mfaToken && <div className="mb-5 rounded-md border border-violet-500/20 bg-violet-500/10 p-3 text-xs text-violet-800">
          <div className="font-semibold mb-1 flex items-center gap-1.5 text-violet-800">
            <UserCheck className="h-3.5 w-3.5" />
            Quick Demo Profiles
          </div>
          <div className="mt-2 flex gap-2">
            <button
              type="button"
              onClick={() => setDemoCredentials("developer01")}
              className={`rounded px-2.5 py-1 text-xs font-medium transition ${
                username === "developer01"
                  ? "bg-violet-600 text-white font-bold"
                  : "bg-violet-100 text-violet-800 hover:bg-violet-100 border border-violet-400/30"
              }`}
            >
              developer01 (Nina Patel)
            </button>
            <button
              type="button"
              onClick={() => setDemoCredentials("admin01")}
              className={`rounded px-2.5 py-1 text-xs font-medium transition ${
                username === "admin01"
                  ? "bg-violet-600 text-white font-bold"
                  : "bg-violet-100 text-violet-800 hover:bg-violet-100 border border-violet-400/30"
              }`}
            >
              admin01 (Avery Shah)
            </button>
          </div>
        </div>}

        {mfaToken ? (
          <>
            <label className="metric-label" htmlFor="code">Verification code</label>
            <input
              id="code"
              value={code}
              onChange={(e) => setCode(e.target.value)}
              autoComplete="one-time-code"
              autoFocus
              placeholder="6-digit code or recovery code"
              className="focus-ring mt-2 w-full rounded-md border border-sentinel-border bg-sentinel-panel2 px-3 py-2.5 text-sm text-slate-900"
            />
          </>
        ) : (
          <>
        <label className="metric-label" htmlFor="username">Username</label>
        <input
          id="username"
          value={username}
          onChange={(e) => setUsername(e.target.value)}
          className="focus-ring mt-2 w-full rounded-md border border-sentinel-border bg-sentinel-panel2 px-3 py-2.5 text-sm text-slate-900"
        />
        <label className="metric-label mt-4 block" htmlFor="password">Password</label>
        <input
          id="password"
          type="password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          className="focus-ring mt-2 w-full rounded-md border border-sentinel-border bg-sentinel-panel2 px-3 py-2.5 text-sm text-slate-900"
        />
          </>
        )}
        {error && <div className="mt-4 rounded-md border border-red-400/25 bg-red-500/10 px-3 py-2 text-sm text-red-800">{error}</div>}
        <button
          disabled={loading}
          className="focus-ring mt-6 w-full rounded-md bg-violet-600 px-4 py-2.5 text-sm font-bold text-white transition hover:bg-violet-700 disabled:opacity-60"
        >
          {loading ? "Authenticating" : mfaToken ? "Verify" : "Enter Control Center"}
        </button>
        {!demo && !mfaToken && <a href="/?account=forgot" className="mt-4 block text-center text-sm font-semibold text-violet-800 underline">Forgot password?</a>}
        {demo && !mfaToken && <p className="mt-4 text-xs text-slate-500 flex items-center gap-1.5">
          <KeyRound className="h-3 w-3" /> Password for all demo accounts: <code className="text-slate-700">CloudDemo123!</code>
        </p>}
      </form>
    </div>
  );
}
