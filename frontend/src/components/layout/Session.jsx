import { useState } from "react";
import { LogOut } from "lucide-react";
import { api, getToken, setToken } from "../../services/api";

export function HomeLink() {
  return <a href="/?home" className="workspace-brand" aria-label="CloudSentinel home">
    <img src="/cloudsentinel-mark.svg" alt="" width="36" height="36" />
    <span>CloudSentinel<small>Zero Trust Control</small></span>
  </a>;
}

export function Logout() {
  const [busy, setBusy] = useState(false);
  async function signOut() {
    const token = getToken();
    setBusy(true);
    let confirmed = false;
    try {
      await api.post("/api/auth/logout");
      confirmed = true;
    } catch (error) {
      confirmed = error.response?.status === 401;
    }
    if (getToken() === token) setToken(null);
    window.location.replace(confirmed ? "/" : "/?logout=unconfirmed");
  }
  return <button type="button" className="workspace-logout" onClick={signOut} disabled={busy}>
    <LogOut size={16} aria-hidden="true" /> {busy ? "Signing out..." : "Log out"}
  </button>;
}
